#include <tee_internal_api.h>
#include <tee_internal_api_extensions.h>
#include <string.h>

#include "ota_security_ta.h"
#include "rollback_defense.h"

#define OTA_PENDING_OBJ_ID "ota_pending_update"

struct ota_pending_state {
    uint32_t valid;
    uint32_t version;
    uint32_t patch;
    uint8_t image_hash[OTA_HASH_SIZE];
};
static struct ota_pending_state pending;

/* ---------------------------------------------------------
 * Persistent pending-update state
 * --------------------------------------------------------- */

static void clear_pending_memory(void)
{
    memset(&pending, 0, sizeof(pending));
}

static TEE_Result delete_pending_state(void)
{
    TEE_ObjectHandle obj;
    TEE_Result res;

    res = TEE_OpenPersistentObject(
        TEE_STORAGE_PRIVATE,
        OTA_PENDING_OBJ_ID,
        sizeof(OTA_PENDING_OBJ_ID),
        TEE_DATA_FLAG_ACCESS_WRITE_META,
        &obj);

    if (res == TEE_ERROR_ITEM_NOT_FOUND)
        return TEE_SUCCESS;

    if (res != TEE_SUCCESS)
        return res;

    return TEE_CloseAndDeletePersistentObject1(obj);
}

static TEE_Result save_pending_state(void)
{
    TEE_ObjectHandle obj;
    TEE_Result res;

    res = TEE_CreatePersistentObject(
        TEE_STORAGE_PRIVATE,
        OTA_PENDING_OBJ_ID,
        sizeof(OTA_PENDING_OBJ_ID),
        TEE_DATA_FLAG_ACCESS_WRITE |
        TEE_DATA_FLAG_OVERWRITE,
        TEE_HANDLE_NULL,
        &pending,
        sizeof(pending),
        &obj);

    if (res != TEE_SUCCESS)
        return res;

    TEE_CloseObject(obj);

    return TEE_SUCCESS;
}

static TEE_Result load_pending_state(void)
{
    TEE_ObjectHandle obj;
    TEE_Result res;
    size_t read_bytes = 0;

    clear_pending_memory();

    res = TEE_OpenPersistentObject(
        TEE_STORAGE_PRIVATE,
        OTA_PENDING_OBJ_ID,
        sizeof(OTA_PENDING_OBJ_ID),
        TEE_DATA_FLAG_ACCESS_READ,
        &obj);

    if (res == TEE_ERROR_ITEM_NOT_FOUND) {
        return TEE_SUCCESS;
    }

    if (res != TEE_SUCCESS)
        return res;

    res = TEE_ReadObjectData(
        obj,
        &pending,
        sizeof(pending),
        &read_bytes);

    TEE_CloseObject(obj);

    if (res != TEE_SUCCESS)
        return res;

    if (read_bytes != sizeof(pending)) {
        clear_pending_memory();
        return TEE_ERROR_CORRUPT_OBJECT;
    }

    if (pending.valid != 1) {
        clear_pending_memory();
        return TEE_SUCCESS;
    }

    return TEE_SUCCESS;
}

/* ---------------------------------------------------------
 * CHECK_UPDATE
 * --------------------------------------------------------- */

static TEE_Result cmd_check_update(uint32_t param_types,
                                   TEE_Param params[4])
{
    IMSG("OTA: ENTER CHECK_UPDATE");

    uint32_t expected = TEE_PARAM_TYPES(
        TEE_PARAM_TYPE_MEMREF_INPUT,
        TEE_PARAM_TYPE_MEMREF_OUTPUT,
        TEE_PARAM_TYPE_NONE,
        TEE_PARAM_TYPE_NONE);

    IMSG("OTA: param_types=0x%x expected=0x%x",
         param_types, expected);

    if (param_types != expected) {
        EMSG("OTA: CHECK_UPDATE bad parameters");
        return TEE_ERROR_BAD_PARAMETERS;
    }

    IMSG("OTA: CHECK_UPDATE parameters accepted");

    if (!params[0].memref.buffer ||
        params[0].memref.size < sizeof(struct ota_update_request)) {
        EMSG("OTA: bad request buffer");
        return TEE_ERROR_BAD_PARAMETERS;
    }

    IMSG("OTA: request size=%zu", params[0].memref.size);

    if (!params[1].memref.buffer ||
        params[1].memref.size < sizeof(struct ota_update_result)) {
        EMSG("OTA: bad result buffer size=%zu",
             params[1].memref.size);
        params[1].memref.size = sizeof(struct ota_update_result);
        return TEE_ERROR_SHORT_BUFFER;
    }

    IMSG("OTA: result buffer accepted");

    struct ota_update_request *req =
        (struct ota_update_request *)params[0].memref.buffer;

    struct ota_update_result result;
    memset(&result, 0, sizeof(result));

    uint8_t version_status = 0;
    uint8_t patch_status = 0;
    uint32_t defense_score = 0;

    TEE_Result res = rollback_defense_check(
        req->firmware_version,
        req->patch_level,
        &version_status,
        &patch_status,
        &defense_score);
        IMSG("OTA: rollback_defense_check returned 0x%x", res);
IMSG("OTA: version_status=%u patch_status=%u score=%u",
     version_status,
     patch_status,
     defense_score);
    /*
     * Rollback or active lockout:
     *
     * Do not stage, boot, or commit this update.
     */
    if (res == TEE_ERROR_SECURITY ||
        res == TEE_ERROR_ACCESS_DENIED) {

        result.accepted = 0;
        result.rollback_detected = 1;
        result.signature_valid = 0;
        result.hash_valid = 0;
        result.trusted_version = 0;
        result.trusted_patch_level = 0;

        memcpy(params[1].memref.buffer,
               &result,
               sizeof(result));

        params[1].memref.size = sizeof(result);

        IMSG("OTA: update rejected by rollback defense");

        return TEE_SUCCESS;
    }

    if (res != TEE_SUCCESS)
        return res;

    /*
     * Signature/hash verification will be integrated here.
     *
     * For the current prototype, preserve the existing behavior.
     */
    result.accepted = 1;
    result.rollback_detected = 0;
    result.signature_valid = 0;
    result.hash_valid = 0;

    /*
     * Persist the update authorization.
     *
     * IMPORTANT:
     * Trusted version/patch are NOT committed here.
     */
    pending.valid = 1;
    pending.version = req->firmware_version;
    pending.patch = req->patch_level;

    memcpy(pending.image_hash,
           req->image_hash,
           OTA_HASH_SIZE);

    res = save_pending_state();

    if (res != TEE_SUCCESS) {
        clear_pending_memory();
        EMSG("OTA: failed to persist pending update: 0x%x", res);
        return res;
    }

    memcpy(params[1].memref.buffer,
           &result,
           sizeof(result));

    params[1].memref.size = sizeof(result);

    IMSG("OTA: update accepted and pending state persisted");
    IMSG("OTA: FW=%u patch=%u",
         pending.version,
         pending.patch);

    return TEE_SUCCESS;
}

/* ---------------------------------------------------------
 * TA initialization
 * --------------------------------------------------------- */

TEE_Result TA_CreateEntryPoint(void)
{
    TEE_Result res;

    /*
     * Do NOT clear pending state blindly.
     *
     * A reboot/restart must preserve an authorized update
     * until CONFIRM_BOOT or invalidation.
     */
    res = load_pending_state();

    if (res != TEE_SUCCESS) {
        EMSG("OTA: failed to load pending state: 0x%x", res);
        return res;
    }

    if (pending.valid) {
        IMSG("OTA: recovered pending update FW=%u patch=%u",
             pending.version,
             pending.patch);
    } else {
        IMSG("OTA: no pending update");
    }

    return TEE_SUCCESS;
}

/* ---------------------------------------------------------
 * STAGE_UPDATE
 * --------------------------------------------------------- */

static TEE_Result cmd_stage_update(uint32_t param_types,
                                    TEE_Param params[4])
{
    uint32_t expected = TEE_PARAM_TYPES(
        TEE_PARAM_TYPE_MEMREF_INPUT,
        TEE_PARAM_TYPE_NONE,
        TEE_PARAM_TYPE_NONE,
        TEE_PARAM_TYPE_NONE);

    if (param_types != expected)
        return TEE_ERROR_BAD_PARAMETERS;

    if (!pending.valid)
        return TEE_ERROR_BAD_STATE;

    if (!params[0].memref.buffer ||
        params[0].memref.size != OTA_HASH_SIZE)
        return TEE_ERROR_BAD_PARAMETERS;

    /*
     * params[0] is the second measurement taken immediately
     * before staging.
     */
    const uint8_t *post_check_hash =
        (const uint8_t *)params[0].memref.buffer;

    /*
     * TOCTOU protection:
     *
     * Compare the measurement captured during CHECK_UPDATE
     * with the measurement immediately before staging.
     */
    if (memcmp(pending.image_hash,
               post_check_hash,
               OTA_HASH_SIZE) != 0) {

        EMSG("OTA: TOCTOU detected");
        EMSG("OTA: firmware changed between authorization and staging");

        /*
         * Invalidate the persistent authorization.
         */
        clear_pending_memory();
        (void)delete_pending_state();

        return TEE_ERROR_SECURITY;
    }

    IMSG("OTA: TOCTOU check passed");
    IMSG("OTA: staging pending FW=%u patch=%u",
         pending.version,
         pending.patch);

    /*
     * The update is staged, but the trusted firmware state
     * remains unchanged until CONFIRM_BOOT.
     */
    return TEE_SUCCESS;
}

/* ---------------------------------------------------------
 * CONFIRM_BOOT
 * --------------------------------------------------------- */

static TEE_Result cmd_confirm_boot(uint32_t param_types,
                                   TEE_Param params[4])
{
    TEE_Result res;
    uint32_t committed_version;
    uint32_t committed_patch;

    (void)param_types;
    (void)params;

    IMSG("OTA: ENTER CONFIRM_BOOT");

    res = load_pending_state();
    IMSG("OTA: load_pending_state returned 0x%x", res);

    if (res != TEE_SUCCESS)
        return res;

    if (!pending.valid) {
        EMSG("OTA: no pending update");
        return TEE_ERROR_BAD_STATE;
    }

    committed_version = pending.version;
    committed_patch = pending.patch;

    IMSG("OTA: confirming FW=%u patch=%u",
         committed_version,
         committed_patch);

    res = rollback_defense_commit(
        committed_version,
        committed_patch);

    IMSG("OTA: rollback_defense_commit returned 0x%x", res);

    if (res != TEE_SUCCESS)
        return res;

    IMSG("OTA: trusted state commit successful");

    clear_pending_memory();

    IMSG("OTA: pending RAM state cleared");

    res = delete_pending_state();

    IMSG("OTA: delete_pending_state returned 0x%x", res);

    if (res != TEE_SUCCESS) {
        EMSG("OTA: failed to delete pending state: 0x%x", res);

        /*
         * Trusted firmware state was already committed.
         * Do not report the OTA as failed because of
         * cleanup of the pending marker.
         */
        return TEE_SUCCESS;
    }

    IMSG("OTA: persistent pending state deleted");

    IMSG("OTA: boot confirmed FW=%u patch=%u",
         committed_version,
         committed_patch);

    return TEE_SUCCESS;
}

/* ---------------------------------------------------------
 * GET_STATUS
 * --------------------------------------------------------- */

static TEE_Result cmd_get_status(uint32_t param_types,
                                  TEE_Param params[4])
{
    (void)params;

    uint32_t expected = TEE_PARAM_TYPES(
        TEE_PARAM_TYPE_NONE,
        TEE_PARAM_TYPE_NONE,
        TEE_PARAM_TYPE_NONE,
        TEE_PARAM_TYPE_NONE);

    if (param_types != expected)
        return TEE_ERROR_BAD_PARAMETERS;

    TEE_Result res = load_pending_state();

    if (res != TEE_SUCCESS)
        return res;

    IMSG("OTA: pending=%u version=%u patch=%u",
         pending.valid,
         pending.version,
         pending.patch);

    return TEE_SUCCESS;
}


void TA_DestroyEntryPoint(void)
{
    clear_pending_memory();
}

TEE_Result TA_OpenSessionEntryPoint(uint32_t param_types,
                                    TEE_Param params[4],
                                    void **sess_ctx)
{
    (void)param_types;
    (void)params;

    if (sess_ctx)
        *sess_ctx = NULL;

    return TEE_SUCCESS;
}

void TA_CloseSessionEntryPoint(void *sess_ctx)
{
    (void)sess_ctx;
}

/* ---------------------------------------------------------
 * Command dispatcher
 * --------------------------------------------------------- */

TEE_Result TA_InvokeCommandEntryPoint(void *session_context,
                                       uint32_t cmd_id,
                                       uint32_t param_types,
                                       TEE_Param params[4])
{
    (void)session_context;

    switch (cmd_id) {
    case TA_OTA_CMD_CHECK_UPDATE:
        return cmd_check_update(param_types, params);

    case TA_OTA_CMD_STAGE_UPDATE:
        return cmd_stage_update(param_types, params);

    case TA_OTA_CMD_CONFIRM_BOOT:
        return cmd_confirm_boot(param_types, params);

    case TA_OTA_CMD_GET_STATUS:
        return cmd_get_status(param_types, params);

    default:
        return TEE_ERROR_NOT_SUPPORTED;
    }
}