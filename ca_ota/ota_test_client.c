#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <tee_client_api.h>
#include <fcntl.h>
#include <unistd.h>
#include <openssl/evp.h>
#include <sys/stat.h>

#define TEE_ERROR_SECURITY 0xFFFF000FULL
#define OTA_IMAGE_PATH "/var/lib/tee/swupdate/downloads/firmware.bin"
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
    uint32_t toctou_detected;
    uint32_t trusted_version;
    uint32_t trusted_patch_level;
};

static int sha256_file(const char *path,
                       uint8_t digest[OTA_HASH_SIZE],
                       uint32_t *size_out)
{
    int fd = -1;
    struct stat st;
    uint8_t buffer[4096];
    ssize_t n;
    EVP_MD_CTX *ctx = NULL;
    unsigned int digest_len = 0;

    fd = open(path, O_RDONLY);
    if (fd < 0)
        return -1;

    if (fstat(fd, &st) != 0)
        goto fail;

    if (st.st_size < 0 || (uint64_t)st.st_size > UINT32_MAX)
        goto fail;

    ctx = EVP_MD_CTX_new();
    if (!ctx)
        goto fail;

    if (EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) != 1)
        goto fail;

    for (;;) {
        n = read(fd, buffer, sizeof(buffer));

        if (n == 0)
            break;

        if (n < 0)
            goto fail;

        if (EVP_DigestUpdate(ctx, buffer, (size_t)n) != 1)
            goto fail;
    }

    if (EVP_DigestFinal_ex(ctx, digest, &digest_len) != 1)
        goto fail;

    if (digest_len != OTA_HASH_SIZE)
        goto fail;

    *size_out = (uint32_t)st.st_size;

    EVP_MD_CTX_free(ctx);
    close(fd);

    return 0;

fail:
    if (ctx)
        EVP_MD_CTX_free(ctx);

    if (fd >= 0)
        close(fd);

    return -1;
}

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

    if (argc >= 4 && strcmp(argv[3], "stage_only") == 0)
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

    if (argc >= 2 && strcmp(argv[1], "confirm") == 0) {
        printf("Executing standalone CONFIRM_BOOT...\n");
        memset(&op, 0, sizeof(op));
        op.paramTypes = TEEC_PARAM_TYPES(TEEC_NONE, TEEC_NONE, TEEC_NONE, TEEC_NONE);
        res = TEEC_InvokeCommand(&sess, TA_OTA_CMD_CONFIRM_BOOT, &op, &origin);
        printf("CONFIRM_BOOT result: 0x%x origin=0x%x\n", res, origin);
        if (res == TEEC_SUCCESS)
            printf("Trusted firmware state committed.\n");
        else
            printf("Trusted firmware state was NOT committed.\n");
        TEEC_CloseSession(&sess);
        TEEC_FinalizeContext(&ctx);
        return res == TEEC_SUCCESS ? 0 : 1;
    }

    if (argc >= 2 && strcmp(argv[1], "status") == 0) {
        printf("Querying OTA Security TA status...\n");
        memset(&op, 0, sizeof(op));
        op.paramTypes = TEEC_PARAM_TYPES(TEEC_NONE, TEEC_NONE, TEEC_NONE, TEEC_NONE);
        res = TEEC_InvokeCommand(&sess, TA_OTA_CMD_GET_STATUS, &op, &origin);
        printf("GET_STATUS result: 0x%x origin=0x%x\n", res, origin);
        TEEC_CloseSession(&sess);
        TEEC_FinalizeContext(&ctx);
        return res == TEEC_SUCCESS ? 0 : 1;
    }

    printf("Calculating T0 firmware measurement...\n");

    if (sha256_file(OTA_IMAGE_PATH,
                    req.image_hash,
                    &req.image_size) != 0) {
        printf("Failed to hash OTA image: %s\n",
            OTA_IMAGE_PATH);
        return 1;
    }

    printf("T0 firmware measurement captured.\n");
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
 * T2 MEASUREMENT
 *
 * Re-measure the firmware immediately before staging.
 * This is the second point in the TOCTOU check.
 * ---------------------------------------------------------
 */

uint8_t post_check_hash[OTA_HASH_SIZE];
uint32_t post_check_size;

printf("\nCalculating T2 firmware measurement...\n");

if (sha256_file(OTA_IMAGE_PATH,
                 post_check_hash,
                 &post_check_size) != 0) {
    printf("Failed to calculate T2 hash.\n");

    TEEC_CloseSession(&sess);
    TEEC_FinalizeContext(&ctx);
    return 1;
}

printf("T2 firmware measurement captured.\n");

/*
 * The image must not have changed size between T0 and T2.
 */
if (post_check_size != req.image_size) {
    printf("\nTOCTOU detected: image size changed.\n");

    TEEC_CloseSession(&sess);
    TEEC_FinalizeContext(&ctx);
    return 0;
}

/*
 * ---------------------------------------------------------
 * STAGE_UPDATE
 *
 * Pass T2 measurement to the secure-world OTA TA.
 * The TA compares T0 against T2.
 * ---------------------------------------------------------
 */

memset(&op, 0, sizeof(op));

op.paramTypes = TEEC_PARAM_TYPES(
    TEEC_MEMREF_TEMP_INPUT,
    TEEC_NONE,
    TEEC_NONE,
    TEEC_NONE);

op.params[0].tmpref.buffer = post_check_hash;
op.params[0].tmpref.size = OTA_HASH_SIZE;

res = TEEC_InvokeCommand(
    &sess,
    TA_OTA_CMD_STAGE_UPDATE,
    &op,
    &origin);

printf("\nSTAGE_UPDATE result: 0x%x origin=0x%x\n",
       res,
       origin);

if (res == TEE_ERROR_SECURITY) {
    printf("\n*** TOCTOU DETECTED ***\n");
    printf("Firmware changed between T0 and T2.\n");
    printf("OTA update rejected.\n");

    TEEC_CloseSession(&sess);
    TEEC_FinalizeContext(&ctx);
    return 0;
}

if (res != TEEC_SUCCESS) {
    printf("STAGE_UPDATE failed.\n");

    TEEC_CloseSession(&sess);
    TEEC_FinalizeContext(&ctx);
    return 1;
}

printf("TOCTOU check passed.\n");
printf("Update is pending.\n");

/*
 * ---------------------------------------------------------
 * STAGE-ONLY MODE
 *
 * The update has passed the TOCTOU check and is pending,
 * but trusted firmware state must NOT be committed yet.
 * ---------------------------------------------------------
 */

if (stage_only) {
    printf("\nSkipping CONFIRM_BOOT (stage-only mode).\n");
    printf("Update remains PENDING, trusted state NOT committed.\n");

    TEEC_CloseSession(&sess);
    TEEC_FinalizeContext(&ctx);
    return 0;
}

/*
 * ---------------------------------------------------------
 * CONFIRM_BOOT
 *
 * In the real OTA flow this happens only after:
 *
 * download -> inactive slot -> reboot ->
 * health check -> successful boot
 *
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
    TA_OTA_CMD_CONFIRM_BOOT,
    &op,
    &origin);

printf("\nCONFIRM_BOOT result: 0x%x origin=0x%x\n",
       res,
       origin);

if (res == TEEC_SUCCESS)
    printf("Trusted firmware state committed.\n");
else
    printf("Trusted firmware state was NOT committed.\n");

TEEC_CloseSession(&sess);
TEEC_FinalizeContext(&ctx);

return res == TEEC_SUCCESS ? 0 : 1;
}
