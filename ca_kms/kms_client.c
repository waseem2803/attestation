#include <stdio.h>
#include <stdint.h>
#include <string.h>

#include <tee_client_api.h>

#include "kms_ta.h"

#define TA_KMS_UUID \
    { 0x6b7e4c20, 0x2450, 0x11e4, \
        { 0xab, 0xe2, 0x00, 0x02, 0xa5, 0xd5, 0xc5, 0x1b } }

static const TEEC_UUID kms_uuid = TA_KMS_UUID;

static void print_hex(const char *label,
                      const uint8_t *data,
                      size_t len)
{
    size_t i;

    printf("%s (%zu bytes):\n", label, len);

    for (i = 0; i < len; i++) {
        printf("%02x", data[i]);

        if ((i + 1) % 32 == 0)
            printf("\n");
    }

    if (len % 32 != 0)
        printf("\n");
}

int main(void)
{
    TEEC_Result res;
    TEEC_Context ctx;
    TEEC_Session session;
    TEEC_Operation op;
    uint32_t origin;

    struct kms_key_info key_info;

    uint8_t public_key[KMS_PUBLIC_KEY_SIZE];
    uint8_t signature[KMS_SIGNATURE_SIZE];

    const uint8_t test_hash[KMS_HASH_SIZE] = {
        0x11, 0x22, 0x33, 0x44,
        0x55, 0x66, 0x77, 0x88,
        0x99, 0xaa, 0xbb, 0xcc,
        0xdd, 0xee, 0xff, 0x00,
        0x10, 0x20, 0x30, 0x40,
        0x50, 0x60, 0x70, 0x80,
        0x90, 0xa0, 0xb0, 0xc0,
        0xd0, 0xe0, 0xf0, 0x01
    };

    size_t signature_size;

    memset(&ctx, 0, sizeof(ctx));
    memset(&session, 0, sizeof(session));

    printf("=== Device KMS Test ===\n");

    /*
     * Initialize TEEC context.
     */
    res = TEEC_InitializeContext(NULL, &ctx);

    if (res != TEEC_SUCCESS) {
        printf("TEEC_InitializeContext failed: 0x%x\n", res);
        return 1;
    }

    /*
     * Open session with KMS TA.
     */
    res = TEEC_OpenSession(
        &ctx,
        &session,
        &kms_uuid,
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

    printf("KMS TA session opened.\n");

    /*
     * 1. GENERATE_KEY
     */
    memset(&op, 0, sizeof(op));

    res = TEEC_InvokeCommand(
        &session,
        KMS_CMD_GENERATE_KEY,
        &op,
        &origin);

    if (res != TEEC_SUCCESS) {
        printf("GENERATE_KEY failed: 0x%x origin=0x%x\n",
               res, origin);
        goto cleanup;
    }

    printf("GENERATE_KEY: OK\n");

    /*
     * 2. GET_KEY_INFO
     */
    memset(&op, 0, sizeof(op));
    memset(&key_info, 0, sizeof(key_info));

    op.paramTypes = TEEC_PARAM_TYPES(
        TEEC_MEMREF_TEMP_OUTPUT,
        TEEC_NONE,
        TEEC_NONE,
        TEEC_NONE);

    op.params[0].tmpref.buffer = &key_info;
    op.params[0].tmpref.size = sizeof(key_info);

    res = TEEC_InvokeCommand(
        &session,
        KMS_CMD_GET_KEY_INFO,
        &op,
        &origin);

    if (res != TEEC_SUCCESS) {
        printf("GET_KEY_INFO failed: 0x%x origin=0x%x\n",
               res, origin);
        goto cleanup;
    }

    printf("GET_KEY_INFO: OK\n");
    printf("  key_id: %s\n", key_info.key_id);
    printf("  key_version: %u\n", key_info.key_version);
    printf("  algorithm: %u\n", key_info.algorithm);
    printf("  status: %u\n", key_info.status);
    printf("  key_bits: %u\n", key_info.key_bits);

    /*
     * 3. GET_PUBLIC_KEY
     */
    memset(&op, 0, sizeof(op));
    memset(public_key, 0, sizeof(public_key));

    op.paramTypes = TEEC_PARAM_TYPES(
        TEEC_MEMREF_TEMP_OUTPUT,
        TEEC_NONE,
        TEEC_NONE,
        TEEC_NONE);

    op.params[0].tmpref.buffer = public_key;
    op.params[0].tmpref.size = sizeof(public_key);

    res = TEEC_InvokeCommand(
        &session,
        KMS_CMD_GET_PUBLIC_KEY,
        &op,
        &origin);

    if (res != TEEC_SUCCESS) {
        printf("GET_PUBLIC_KEY failed: 0x%x origin=0x%x\n",
               res, origin);
        goto cleanup;
    }

    printf("GET_PUBLIC_KEY: OK\n");

    print_hex(
        "Public key",
        public_key,
        op.params[0].tmpref.size);

    /*
     * 4. SIGN
     */
    memset(&op, 0, sizeof(op));
    memset(signature, 0, sizeof(signature));

    op.paramTypes = TEEC_PARAM_TYPES(
        TEEC_MEMREF_TEMP_INPUT,
        TEEC_MEMREF_TEMP_OUTPUT,
        TEEC_NONE,
        TEEC_NONE);

    op.params[0].tmpref.buffer = (void *)test_hash;
    op.params[0].tmpref.size = sizeof(test_hash);

    op.params[1].tmpref.buffer = signature;
    op.params[1].tmpref.size = sizeof(signature);

    res = TEEC_InvokeCommand(
        &session,
        KMS_CMD_SIGN,
        &op,
        &origin);

    if (res != TEEC_SUCCESS) {
        printf("SIGN failed: 0x%x origin=0x%x\n",
               res, origin);
        goto cleanup;
    }

    signature_size = op.params[1].tmpref.size;

    printf("SIGN: OK\n");

    print_hex(
        "Signature",
        signature,
        signature_size);

    printf("\nKMS basic test PASSED.\n");

cleanup:
    TEEC_CloseSession(&session);
    TEEC_FinalizeContext(&ctx);

    return res == TEEC_SUCCESS ? 0 : 1;
}