#include <tee_internal_api.h>
#include <tee_internal_api_extensions.h>
#include <string.h>

#include "ota_security_ta.h"
#include "rollback_defense.h"

static uint32_t pending_version;
static uint32_t pending_patch;
static uint32_t pending_valid;

static TEE_Result cmd_check_update(uint32_t param_types,
                                    TEE_Param params[4])
{
    uint32_t expected = TEE_PARAM_TYPES(
        TEE_PARAM_TYPE_MEMREF_INPUT,
        TEE_PARAM_TYPE_MEMREF_OUTPUT,
        TEE_PARAM_TYPE_NONE,
        TEE_PARAM_TYPE_NONE);

    if (param_types != expected)
        return TEE_ERROR_BAD_PARAMETERS;

    if (params[0].memref.size < sizeof(struct ota_update_request))
        return TEE_ERROR_BAD_PARAMETERS;

    if (params[1].memref.size < sizeof(struct ota_update_result)) {
        params[1].memref.size = sizeof(struct ota_update_result);
        return TEE_ERROR_SHORT_BUFFER;
    }

    struct ota_update_request *req =
        (struct ota_update_request *)params[0].memref.buffer;

    struct ota_update_result result;
    memset(&result, 0, sizeof(result));

    /*
     * Ask the protected rollback state for the update decision.
     *
     * IMPORTANT:
     * A rejected rollback is NOT a rejection of the currently
     * running firmware. We simply refuse this update package.
     */
    uint8_t version_status = 0;
    uint8_t patch_status = 0;
    uint32_t defense_score = 0;

    TEE_Result res = rollback_defense_check(
        req->firmware_version,
        req->patch_level,
        &version_status,
        &patch_status,
        &defense_score);

    /*
     * rollback_defense_check() returns SECURITY when an older
     * firmware/patch was attempted.
     *
     * That means:
     *
     *     DO NOT STAGE
     *     DO NOT BOOT
     *     DO NOT COMMIT
     *
     * The current firmware remains untouched.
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

        /*
         * Return SUCCESS because the OTA decision itself was
         * successfully evaluated.
         */
        return TEE_SUCCESS;
    }

    if (res != TEE_SUCCESS)
        return res;

    /*
     * Version and patch checks passed.
     *
     * Signature/hash verification will be inserted here next.
     */
    result.accepted = 1;
    result.rollback_detected = 0;
    result.signature_valid = 0;
    result.hash_valid = 0;

    /*
     * Remember the update as pending.
     *
     * Do NOT commit the trusted version yet.
     * rollback_defense_check() has already advanced the trusted
     * state for upgrades in the current implementation, so the
     * final OTA implementation should move that commit operation
     * to CONFIRM_BOOT.
     */
    pending_version = req->firmware_version;
    pending_patch = req->patch_level;
    pending_valid = 1;

    memcpy(params[1].memref.buffer,
           &result,
           sizeof(result));

    params[1].memref.size = sizeof(result);

    IMSG("OTA: update accepted for staging FW=%u patch=%u",
         req->firmware_version,
         req->patch_level);

    return TEE_SUCCESS;
}

static TEE_Result cmd_stage_update(uint32_t param_types,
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

    if (!pending_valid)
        return TEE_ERROR_BAD_STATE;

    IMSG("OTA: staging pending FW=%u patch=%u",
         pending_version,
         pending_patch);

    return TEE_SUCCESS;
}

static TEE_Result cmd_confirm_boot(uint32_t param_types,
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

    if (!pending_valid)
        return TEE_ERROR_BAD_STATE;

    /*
     * The firmware has successfully booted and passed the
     * health-check path. Only now is the trusted firmware
     * version allowed to advance.
     */
    TEE_Result res = rollback_defense_commit(
        pending_version,
        pending_patch);

    if (res != TEE_SUCCESS) {
        EMSG("OTA: failed to commit trusted state: 0x%x", res);
        return res;
    }

    IMSG("OTA: boot confirmed FW=%u patch=%u",
         pending_version,
         pending_patch);

    pending_valid = 0;
    pending_version = 0;
    pending_patch = 0;

    return TEE_SUCCESS;
}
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

    IMSG("OTA: pending=%u version=%u patch=%u",
         pending_valid,
         pending_version,
         pending_patch);

    return TEE_SUCCESS;
}

TEE_Result TA_CreateEntryPoint(void)
{
    pending_version = 0;
    pending_patch = 0;
    pending_valid = 0;

    return TEE_SUCCESS;
}

void TA_DestroyEntryPoint(void)
{
}

TEE_Result TA_OpenSessionEntryPoint(uint32_t param_types __unused,
                                    TEE_Param params[4] __unused,
                                    void **sess_ctx __unused)
{
    return TEE_SUCCESS;
}

void TA_CloseSessionEntryPoint(void *sess_ctx __unused)
{
}

TEE_Result TA_InvokeCommandEntryPoint(void *sess_ctx __unused,
                                      uint32_t cmd_id,
                                      uint32_t param_types,
                                      TEE_Param params[4])
{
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
        return TEE_ERROR_BAD_PARAMETERS;
    }
}
