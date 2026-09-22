#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <tee_client_api.h>

#define OTA_TA_UUID \
    { 0x9f5c1a10, 0x2450, 0x11e4, \
      { 0xab, 0xe2, 0x00, 0x02, 0xa5, 0xd5, 0xc5, 0x1b } }

#define TA_OTA_CMD_CHECK_UPDATE  0
#define TA_OTA_CMD_STAGE_UPDATE 1
#define TA_OTA_CMD_CONFIRM_BOOT  2
#define TA_OTA_CMD_GET_STATUS    3

#define OTA_HASH_SIZE 32

struct ota_update_request {
    uint32_t firmware_version;
    uint32_t patch_level;
    uint32_t image_size;
    uint8_t image_hash[OTA_HASH_SIZE];
};

struct ota_update_result {
    uint32_t accepted;
    uint32_t rollback_detected;
    uint32_t signature_valid;
    uint32_t hash_valid;
    uint32_t trusted_version;
    uint32_t trusted_patch_level;
};

static void print_result(const struct ota_update_result *r)
{
    printf("\n=== OTA CHECK RESULT ===\n");
    printf("accepted          : %u\n", r->accepted);
    printf("rollback_detected: %u\n", r->rollback_detected);
    printf("signature_valid  : %u\n", r->signature_valid);
    printf("hash_valid       : %u\n", r->hash_valid);
    printf("trusted_version  : %u\n", r->trusted_version);
    printf("trusted_patch    : %u\n", r->trusted_patch_level);
}

int main(int argc, char **argv)
{
    TEEC_Result res;
    TEEC_Context ctx;
    TEEC_Session sess;
    TEEC_Operation op;
    TEEC_UUID uuid = OTA_TA_UUID;
    uint32_t origin;

    struct ota_update_request req;
    struct ota_update_result result;

        uint32_t version = 1;
    uint32_t patch = 1;
    int stage_only = 0;

    if (argc >= 2)
        version = (uint32_t)strtoul(argv[1], NULL, 10);

    if (argc >= 3)
        patch = (uint32_t)strtoul(argv[2], NULL, 10);

    if (argc >= 4 && strcmp(argv[3], "stagonly") == 0)
        stage_only = 1;

    printf("OTA test client\n");
    printf("Requested FW=%u PATCH=%u%s\n", version, patch,
           stage_only ? " (stage-only, will NOT confirm)" : "");

    memset(&req, 0, sizeof(req));
    memset(&result, 0, sizeof(result));

    req.firmware_version = version;
    req.patch_level = patch;

    res = TEEC_InitializeContext(NULL, &ctx);
    if (res != TEEC_SUCCESS) {
        printf("TEEC_InitializeContext failed: 0x%x\n", res);
        return 1;
    }

    res = TEEC_OpenSession(
        &ctx,
        &sess,
        &uuid,
        TEEC_LOGIN_PUBLIC,
        NULL,
        NULL,
        &origin);

    if (res != TEEC_SUCCESS) {
        printf("TEEC_OpenSession failed: 0x%x origin=0x%x\n",
               res, origin);
        TEEC_FinalizeContext(&ctx);
        return 1;
    }

    /*
     * ---------------------------------------------------------
     * CHECK_UPDATE
     * ---------------------------------------------------------
     */
    memset(&op, 0, sizeof(op));

    op.paramTypes = TEEC_PARAM_TYPES(
        TEEC_MEMREF_TEMP_INPUT,
        TEEC_MEMREF_TEMP_OUTPUT,
        TEEC_NONE,
        TEEC_NONE);

    op.params[0].tmpref.buffer = &req;
    op.params[0].tmpref.size = sizeof(req);

    op.params[1].tmpref.buffer = &result;
    op.params[1].tmpref.size = sizeof(result);

    res = TEEC_InvokeCommand(
        &sess,
        TA_OTA_CMD_CHECK_UPDATE,
        &op,
        &origin);

    printf("\nCHECK_UPDATE result: 0x%x origin=0x%x\n",
           res, origin);

    if (res != TEEC_SUCCESS) {
        TEEC_CloseSession(&sess);
        TEEC_FinalizeContext(&ctx);
        return 1;
    }

    print_result(&result);

    /*
     * Rollback was detected.
     * The TA has evaluated the request successfully,
     * but the update must not be staged.
     */
    if (!result.accepted) {
        printf("\nUPDATE REJECTED\n");

        if (result.rollback_detected)
            printf("Reason: rollback defense rejected the update.\n");

        TEEC_CloseSession(&sess);
        TEEC_FinalizeContext(&ctx);
        return 0;
    }

    /*
     * ---------------------------------------------------------
     * STAGE_UPDATE
     * ---------------------------------------------------------
     */
    memset(&op, 0, sizeof(op));
    op.paramTypes = TEEC_PARAM_TYPES(
        TEEC_NONE,
        TEEC_NONE,
        TEEC_NONE,
        TEEC_NONE);

    res = TEEC_InvokeCommand(
        &sess,
        TA_OTA_CMD_STAGE_UPDATE,
        &op,
        &origin);

    printf("\nSTAGE_UPDATE result: 0x%x origin=0x%x\n",
           res, origin);

    if (res != TEEC_SUCCESS) {
        TEEC_CloseSession(&sess);
        TEEC_FinalizeContext(&ctx);
        return 1;
    }

    printf("Update is pending.\n");

    /*
     * ---------------------------------------------------------
     * CONFIRM_BOOT
     *
     * In the real OTA flow this is called only after:
     *
     *   download -> inactive slot -> reboot ->
     *   health check -> successful boot
     *
     * This test client calls it directly to exercise the
     * trusted-state commit path.
     * ---------------------------------------------------------
     */
        /*
     * ---------------------------------------------------------
     * CONFIRM_BOOT
     * ...
     * ---------------------------------------------------------
     */
    if (stage_only) {
        printf("\nSkipping CONFIRM_BOOT (stage-only mode).\n");
        printf("Update remains PENDING, trusted state NOT committed.\n");
        TEEC_CloseSession(&sess);
        TEEC_FinalizeContext(&ctx);
        return 0;
    }

    memset(&op, 0, sizeof(op));
    op.paramTypes = TEEC_PARAM_TYPES(
        TEEC_NONE,
        TEEC_NONE,
        TEEC_NONE,
        TEEC_NONE);

    res = TEEC_InvokeCommand(
        &sess,
        TA_OTA_CMD_CONFIRM_BOOT,
        &op,
        &origin);

    printf("\nCONFIRM_BOOT result: 0x%x origin=0x%x\n",
           res, origin);

    if (res == TEEC_SUCCESS)
        printf("Trusted firmware state committed.\n");
    else
        printf("Trusted firmware state was NOT committed.\n");

    TEEC_CloseSession(&sess);
    TEEC_FinalizeContext(&ctx);

    return res == TEEC_SUCCESS ? 0 : 1;
}
