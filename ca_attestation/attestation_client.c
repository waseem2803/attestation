/*
 * attestation_client.c
 *
 * Usage:
 *   attestation_client --nonce <hex32bytes> --fw-version <uint32>
 *                       --patch-level <uint32>
 *                       --runtime-status <0|1> --toctou-flag <0|1>
 *                       --out <path>
 *
 * Invokes the attestation TA, writes the resulting signed evidence
 * as JSON to --out for the boot-gate script (or backend submitter) to read.
 */

#include <err.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <tee_client_api.h>
#include "attestation_ta.h"

static void hex_encode(const uint8_t *in, size_t len, char *out)
{
    static const char hexchars[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[i * 2]     = hexchars[(in[i] >> 4) & 0xF];
        out[i * 2 + 1] = hexchars[in[i] & 0xF];
    }
    out[len * 2] = '\0';
}

static int hex_decode(const char *in, uint8_t *out, size_t out_len)
{
    if (strlen(in) != out_len * 2)
        return -1;
    for (size_t i = 0; i < out_len; i++) {
        unsigned int byte;
        if (sscanf(in + i * 2, "%2x", &byte) != 1)
            return -1;
        out[i] = (uint8_t)byte;
    }
    return 0;
}

int main(int argc, char *argv[])
{
    const char *nonce_hex = NULL;
    const char *out_path = "/tmp/evidence.json";
    uint32_t fw_version = 1;
    uint32_t patch_level = 1;
    uint8_t runtime_status = 1; /* default: OK */
    uint8_t toctou_flag = 0;    /* default: consistent */

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--nonce") && i + 1 < argc)
            nonce_hex = argv[++i];
        else if (!strcmp(argv[i], "--fw-version") && i + 1 < argc)
            fw_version = (uint32_t)strtoul(argv[++i], NULL, 10);
        else if (!strcmp(argv[i], "--patch-level") && i + 1 < argc)
            patch_level = (uint32_t)strtoul(argv[++i], NULL, 10);
        else if (!strcmp(argv[i], "--runtime-status") && i + 1 < argc)
            runtime_status = (uint8_t)strtoul(argv[++i], NULL, 10);
        else if (!strcmp(argv[i], "--toctou-flag") && i + 1 < argc)
            toctou_flag = (uint8_t)strtoul(argv[++i], NULL, 10);
        else if (!strcmp(argv[i], "--out") && i + 1 < argc)
            out_path = argv[++i];
    }

    uint8_t nonce[NONCE_SIZE];
    if (nonce_hex) {
        if (hex_decode(nonce_hex, nonce, NONCE_SIZE) != 0)
            errx(1, "invalid --nonce, expected %d hex bytes", NONCE_SIZE);
    } else {
        /* dev fallback nonce if backend challenge step isn't wired yet */
        memset(nonce, 0x42, NONCE_SIZE);
    }

    TEEC_Result res;
    TEEC_Context ctx;
    TEEC_Session sess;
    TEEC_UUID uuid = TA_ATTESTATION_UUID;
    uint32_t err_origin;

    res = TEEC_InitializeContext(NULL, &ctx);
    if (res != TEEC_SUCCESS)
        errx(1, "TEEC_InitializeContext failed: 0x%x", res);

    res = TEEC_OpenSession(&ctx, &sess, &uuid,
                            TEEC_LOGIN_PUBLIC, NULL, NULL, &err_origin);
    if (res != TEEC_SUCCESS)
        errx(1, "TEEC_OpenSession failed: 0x%x origin 0x%x", res, err_origin);

    /* Build input buffer: [nonce:32][fw_version:4][patch_level:4][runtime:1][toctou:1] */
    uint8_t in_buf[NONCE_SIZE + 4 + 4 + 1 + 1];
    memcpy(in_buf, nonce, NONCE_SIZE);
    memcpy(in_buf + NONCE_SIZE, &fw_version, sizeof(fw_version));
    memcpy(in_buf + NONCE_SIZE + 4, &patch_level, sizeof(patch_level));
    in_buf[NONCE_SIZE + 4 + 4] = runtime_status;
    in_buf[NONCE_SIZE + 4 + 4 + 1] = toctou_flag;

    struct attestation_evidence ev;
    memset(&ev, 0, sizeof(ev));

    TEEC_Operation op;
    memset(&op, 0, sizeof(op));
    op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT,
                                      TEEC_MEMREF_TEMP_OUTPUT,
                                      TEEC_NONE, TEEC_NONE);
    op.params[0].tmpref.buffer = in_buf;
    op.params[0].tmpref.size = sizeof(in_buf);
    op.params[1].tmpref.buffer = &ev;
    op.params[1].tmpref.size = sizeof(ev);

    res = TEEC_InvokeCommand(&sess, TA_ATTESTATION_CMD_GET_EVIDENCE, &op,
                              &err_origin);
    if (res == 0xffff3000 /* TEE_ERROR_SECURITY */) {
        fprintf(stderr, "ROLLBACK REJECTED: firmware version %u and/or "
                         "security patch level %u is lower than the "
                         "currently trusted state. No evidence was issued.\n",
                         fw_version, patch_level);
        TEEC_CloseSession(&sess);
        TEEC_FinalizeContext(&ctx);
        return 2;
    }
    if (res == 0xffff300f /* TEE_ERROR_ACCESS_DENIED */) {
        fprintf(stderr, "DEVICE LOCKED OUT: accumulated rollback attack "
                         "score exceeded threshold. No evidence will be "
                         "issued until the adaptive lockout window "
                         "expires.\n");
        TEEC_CloseSession(&sess);
        TEEC_FinalizeContext(&ctx);
        return 3;
    }
    if (res != TEEC_SUCCESS)
        errx(1, "TEEC_InvokeCommand failed: 0x%x origin 0x%x", res, err_origin);

    /* Encode binary fields as hex for JSON */
    char fw_hash_hex[HASH_SIZE * 2 + 1];
    char nonce_out_hex[NONCE_SIZE * 2 + 1];
    char ev_hash_hex[HASH_SIZE * 2 + 1];
    char sig_hex[SIG_SIZE * 2 + 1];

    hex_encode(ev.firmware_hash, HASH_SIZE, fw_hash_hex);
    hex_encode(ev.nonce, NONCE_SIZE, nonce_out_hex);
    hex_encode(ev.evidence_hash, HASH_SIZE, ev_hash_hex);
    hex_encode(ev.signature, ev.signature_len, sig_hex);

    FILE *f = fopen(out_path, "w");
    if (!f)
        errx(1, "cannot open %s for writing", out_path);

    fprintf(f,
        "{"
        "\"device_id\":\"%s\","
        "\"firmware_hash\":\"%s\","
        "\"boot_status\":%d,"
        "\"rollback_status\":%d,"
        "\"patch_level_status\":%d,"
        "\"security_patch_level\":%u,"
        "\"runtime_status\":%d,"
        "\"toctou_flag\":%d,"
        "\"nonce\":\"%s\","
        "\"timestamp\":%llu,"
        "\"evidence_hash\":\"%s\","
        "\"signature\":\"%s\""
        "}\n",
        ev.device_id, fw_hash_hex, ev.boot_status, ev.rollback_status,
        ev.patch_level_status, ev.security_patch_level,
        ev.runtime_status, ev.toctou_flag, nonce_out_hex,
        (unsigned long long)ev.timestamp, ev_hash_hex, sig_hex);

    fclose(f);

    printf("Evidence written to %s\n", out_path);
    printf("boot=%d rollback=%d patch_level=%d(%u) runtime=%d toctou=%d\n",
           ev.boot_status, ev.rollback_status, ev.patch_level_status,
           ev.security_patch_level, ev.runtime_status, ev.toctou_flag);

    TEEC_CloseSession(&sess);
    TEEC_FinalizeContext(&ctx);

    return 0;
}
