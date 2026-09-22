#include <tee_internal_api.h>
#include <tee_internal_api_extensions.h>
#include <string.h>
#include <stdbool.h>
#include "attestation_ta.h"
#include "runtime_integrity.h"
#include "rollback_defense.h"
#include "runtime_integrity_ta.h"

#define ATTESTATION_KEY_OBJECT_ID "device_attestation_key"

/* NOTE: for a real deployment, generate a device keypair once and store it
 * in secure storage (TEE_CreatePersistentObject) rather than hardcoding.
 * For Phase I demonstration, a key is generated fresh each session -- this
 * is a deliberate, documented simplification (see report limitations). */
static TEE_ObjectHandle attestation_key = TEE_HANDLE_NULL;

static TEE_Result generate_or_load_key(void)
{
    TEE_Result res;
    TEE_ObjectHandle key = TEE_HANDLE_NULL;
    TEE_ObjectHandle persistent = TEE_HANDLE_NULL;
    TEE_Attribute attr;

    /*
     * Try to load the existing device attestation key.
     */
    res = TEE_OpenPersistentObject(
        TEE_STORAGE_PRIVATE,
        ATTESTATION_KEY_OBJECT_ID,
        strlen(ATTESTATION_KEY_OBJECT_ID),
        TEE_DATA_FLAG_ACCESS_READ |
        TEE_DATA_FLAG_ACCESS_WRITE,
        &attestation_key);

    if (res == TEE_SUCCESS) {
        IMSG("ATTESTATION: persistent device key loaded");
        return TEE_SUCCESS;
    }

    if (res != TEE_ERROR_ITEM_NOT_FOUND) {
        EMSG("ATTESTATION: failed to open persistent key: 0x%x",
             res);
        return res;
    }

    /*
     * First use: generate ECDSA P-256 inside OP-TEE.
     */
    res = TEE_AllocateTransientObject(
        TEE_TYPE_ECDSA_KEYPAIR,
        256,
        &key);

    if (res != TEE_SUCCESS)
        return res;

    TEE_InitValueAttribute(
        &attr,
        TEE_ATTR_ECC_CURVE,
        TEE_ECC_CURVE_NIST_P256,
        0);

    res = TEE_GenerateKey(
        key,
        256,
        &attr,
        1);

    if (res != TEE_SUCCESS) {
        TEE_FreeTransientObject(key);
        return res;
    }

    /*
     * Store the generated key in TEE private storage.
     */
    res = TEE_CreatePersistentObject(
        TEE_STORAGE_PRIVATE,
        ATTESTATION_KEY_OBJECT_ID,
        strlen(ATTESTATION_KEY_OBJECT_ID),
        TEE_DATA_FLAG_ACCESS_READ |
        TEE_DATA_FLAG_ACCESS_WRITE |
        TEE_DATA_FLAG_OVERWRITE,
        key,
        NULL,
        0,
        &persistent);

    TEE_FreeTransientObject(key);
    key = TEE_HANDLE_NULL;

    if (res != TEE_SUCCESS) {
        EMSG("ATTESTATION: failed to persist device key: 0x%x",
             res);
        return res;
    }

    /*
     * Use the persistent object itself as the signing key.
     */
    attestation_key = persistent;

    IMSG("ATTESTATION: generated and stored persistent device key");

    return TEE_SUCCESS;
}/* ---- Evidence hashing + signing ---- */

static TEE_Result hash_evidence(struct attestation_evidence *ev, uint8_t *hash)
{
    TEE_OperationHandle op = TEE_HANDLE_NULL;
    TEE_Result res;
    size_t hash_len = HASH_SIZE;
    size_t data_size = offsetof(struct attestation_evidence, evidence_hash);

    res = TEE_AllocateOperation(&op, TEE_ALG_SHA256, TEE_MODE_DIGEST, 0);
    if (res != TEE_SUCCESS)
        return res;

    TEE_DigestUpdate(op, ev, data_size);
    res = TEE_DigestDoFinal(op, NULL, 0, hash, &hash_len);
    TEE_FreeOperation(op);
    return res;
}

static TEE_Result sign_evidence(const uint8_t *hash, uint8_t *signature,
                                 size_t *sig_len)
{
    TEE_OperationHandle op = TEE_HANDLE_NULL;
    TEE_Result res;

    res = TEE_AllocateOperation(&op, TEE_ALG_ECDSA_P256, TEE_MODE_SIGN, 256);
    if (res != TEE_SUCCESS)
        return res;

    res = TEE_SetOperationKey(op, attestation_key);
    if (res != TEE_SUCCESS)
        goto out;

    res = TEE_AsymmetricSignDigest(op, NULL, 0, hash, HASH_SIZE,
                                    signature, sig_len);
out:
    TEE_FreeOperation(op);
    return res;
}

/* ---- Command: GET_EVIDENCE ---- */
/*
 * Params:
 *   [0] MEMREF_INPUT ->
 *       nonce (32)
 *       fw_version (4)
 *       patch_level (4)
 *       measurement_count (4)
 *       runtime_measurement[measurement_count]
 *
 *   [1] MEMREF_OUTPUT ->
 *       struct attestation_evidence
 */


static TEE_Result cmd_get_evidence(uint32_t param_types,
                                   TEE_Param params[4])
{
    const uint32_t exp_param_types =
        TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_INPUT,
                        TEE_PARAM_TYPE_MEMREF_OUTPUT,
                        TEE_PARAM_TYPE_NONE,
                        TEE_PARAM_TYPE_NONE);

    if (param_types != exp_param_types) {
        EMSG("GET_EVIDENCE: bad param types: 0x%x expected 0x%x",
             param_types, exp_param_types);
        return TEE_ERROR_BAD_PARAMETERS;
    }

    if (!params[0].memref.buffer ||
        params[0].memref.size == 0) {
        EMSG("GET_EVIDENCE: invalid input buffer/size");
        return TEE_ERROR_BAD_PARAMETERS;
    }

    if (!params[1].memref.buffer ||
        params[1].memref.size < sizeof(struct attestation_evidence)) {
        EMSG("GET_EVIDENCE: invalid output buffer size: %zu expected >= %zu",
             params[1].memref.size,
             sizeof(struct attestation_evidence));
        return TEE_ERROR_BAD_PARAMETERS;
    }

    const uint8_t *in =
        (const uint8_t *)params[0].memref.buffer;

    const size_t fixed_input =
        NONCE_SIZE +
        sizeof(uint32_t) +
        sizeof(uint32_t) +
        sizeof(uint32_t);

    if (params[0].memref.size < fixed_input) {
        EMSG("GET_EVIDENCE: input too small: %zu expected >= %zu",
             params[0].memref.size,
             fixed_input);
        return TEE_ERROR_BAD_PARAMETERS;
    }

    size_t offset = 0;

    /* nonce */
    uint8_t nonce[NONCE_SIZE];

    memcpy(nonce,
           in + offset,
           NONCE_SIZE);

    offset += NONCE_SIZE;

    /* firmware version */
    uint32_t fw_version;

    memcpy(&fw_version,
           in + offset,
           sizeof(fw_version));

    offset += sizeof(fw_version);

    /* security patch level */
    uint32_t patch_level;

    memcpy(&patch_level,
           in + offset,
           sizeof(patch_level));

    offset += sizeof(patch_level);

    /* runtime measurement count */
    uint32_t measurement_count;

    memcpy(&measurement_count,
           in + offset,
           sizeof(measurement_count));

    offset += sizeof(measurement_count);

    EMSG("GET_EVIDENCE: input_size=%zu",
         params[0].memref.size);

    EMSG("GET_EVIDENCE: fw_version=%u patch_level=%u",
         fw_version,
         patch_level);

    EMSG("GET_EVIDENCE: measurement_count=%u",
         measurement_count);

    if (measurement_count == 0 ||
        measurement_count > RI_MAX_COMPONENTS) {
        EMSG("GET_EVIDENCE: invalid measurement_count=%u",
             measurement_count);
        return TEE_ERROR_BAD_PARAMETERS;
    }

    size_t measurements_size =
        (size_t)measurement_count *
        sizeof(struct runtime_measurement);

    if (params[0].memref.size <
        offset + measurements_size) {
        EMSG("GET_EVIDENCE: measurement buffer too small: "
             "input=%zu required=%zu",
             params[0].memref.size,
             offset + measurements_size);
        return TEE_ERROR_BAD_PARAMETERS;
    }

    /*
     * Copy the normal-world measurement records into an
     * aligned TA-local buffer before evaluating them.
     */
    struct runtime_measurement measurements[RI_MAX_COMPONENTS];

    memset(measurements,
           0,
           sizeof(measurements));

    memcpy(measurements,
           in + offset,
           measurements_size);

    offset += measurements_size;

    /*
 * Runtime system state.
 */
struct runtime_system_state runtime_system;

memset(&runtime_system,
       0,
       sizeof(runtime_system));

if (params[0].memref.size <
    offset + sizeof(runtime_system)) {
    EMSG("GET_EVIDENCE: runtime system state missing: "
         "input=%zu required=%zu",
         params[0].memref.size,
         offset + sizeof(runtime_system));
    return TEE_ERROR_BAD_PARAMETERS;
}

memcpy(&runtime_system,
       in + offset,
       sizeof(runtime_system));

offset += sizeof(runtime_system);

struct runtime_process_state attestation_process;
struct runtime_process_state ota_process;

memset(&attestation_process, 0, sizeof(attestation_process));
memset(&ota_process, 0, sizeof(ota_process));

if (params[0].memref.size <
    offset + sizeof(attestation_process) +
    sizeof(ota_process)) {
    EMSG("input too small for runtime process state");
    return TEE_ERROR_BAD_PARAMETERS;
}

memcpy(&attestation_process,
       in + offset,
       sizeof(attestation_process));

offset += sizeof(attestation_process);

memcpy(&ota_process,
       in + offset,
       sizeof(ota_process));

offset += sizeof(ota_process);

EMSG("GET_EVIDENCE: runtime system state:");
EMSG("  uptime=%llu",
     (unsigned long long)runtime_system.uptime_seconds);
EMSG("  load_1min_x100=%u",
     runtime_system.load_1min_x100);
EMSG("  memory_available_kb=%llu",
     (unsigned long long)runtime_system.memory_available_kb);
EMSG("  attestation_client_running=%u",
     runtime_system.attestation_client_running);
EMSG("  ota_client_running=%u",
     runtime_system.ota_client_running);
    
    /*
     * Evaluate runtime integrity inside the TEE.
     */
    struct runtime_integrity_result ri_result;

    TEE_Result res =
        runtime_integrity_evaluate(
            measurements,
            measurement_count,
            &ri_result);

    if (res != TEE_SUCCESS) {
        EMSG("ATTESTATION: runtime integrity evaluation failed: 0x%x",
             res);
        return res;
    }

    struct attestation_evidence ev;

    memset(&ev, 0, sizeof(ev));

    TEE_MemFill(ev.device_id,
                0,
                DEVICE_ID_SIZE);

    strncpy(ev.device_id,
            "qemu-device-01",
            DEVICE_ID_SIZE - 1);

    /*
     * Runtime integrity status.
     */
    ev.runtime_status =
        (ri_result.status == RI_STATUS_PASS) ? 1 : 0;

    memcpy(ev.measurement_set_digest,
           ri_result.measurement_set_digest,
           HASH_SIZE);
    memcpy(&ev.runtime_system,
    &runtime_system,
    sizeof(runtime_system));

    memset(&ev.runtime_processes, 0,
       sizeof(ev.runtime_processes));

ev.runtime_processes.count = 2;

memcpy(&ev.runtime_processes.processes[0],
       &attestation_process,
       sizeof(attestation_process));

memcpy(&ev.runtime_processes.processes[1],
       &ota_process,
       sizeof(ota_process));


    /*
     * Phase-I reference firmware measurement.
     */
    {
        TEE_OperationHandle hop =
            TEE_HANDLE_NULL;

        size_t hlen = HASH_SIZE;

        const char ref[] =
            "reference-firmware-image-v1";

        res = TEE_AllocateOperation(
            &hop,
            TEE_ALG_SHA256,
            TEE_MODE_DIGEST,
            0);

        if (res != TEE_SUCCESS)
            return res;

        res = TEE_DigestDoFinal(
            hop,
            ref,
            sizeof(ref),
            ev.firmware_hash,
            &hlen);

        TEE_FreeOperation(hop);

        if (res != TEE_SUCCESS)
            return res;
    }

    ev.boot_status = 1;

    /*
     * Rollback defense.
     */
    uint32_t defense_score = 0;

    res = rollback_defense_check(
        fw_version,
        patch_level,
        &ev.rollback_status,
        &ev.patch_level_status,
        &defense_score);

    /*
     * Rollback is represented in the evidence.
     */
    if (res == TEE_ERROR_SECURITY) {
        IMSG("ATTESTATION: rollback detected; continuing with evidence");
    }

    if (res == TEE_ERROR_ACCESS_DENIED) {
        IMSG("ATTESTATION: rollback defense lockout active");
    }

    if (res != TEE_SUCCESS &&
        res != TEE_ERROR_SECURITY &&
        res != TEE_ERROR_ACCESS_DENIED) {
        return res;
    }

    ev.security_patch_level =
        patch_level;

    /*
     * TOCTOU is not yet caller-controlled.
     */
    ev.toctou_flag = 0;

    memcpy(ev.nonce,
           nonce,
           NONCE_SIZE);

    /*
     * Timestamp.
     */
    {
        TEE_Time t;

        TEE_GetSystemTime(&t);

        ev.timestamp =
            (uint64_t)t.seconds;
    }

    /*
     * Hash evidence excluding evidence_hash
     * and signature.
     */
    res = hash_evidence(
        &ev,
        ev.evidence_hash);

    if (res != TEE_SUCCESS)
        return res;

    /*
     * Sign evidence hash.
     */
    {
        size_t sig_len_local =
            SIG_SIZE;

        res = sign_evidence(
            ev.evidence_hash,
            ev.signature,
            &sig_len_local);

        if (res != TEE_SUCCESS)
            return res;

        ev.signature_len =
            (uint32_t)sig_len_local;
    }

    memcpy(params[1].memref.buffer,
           &ev,
           sizeof(ev));

    params[1].memref.size =
        sizeof(ev);

    return TEE_SUCCESS;
}

/* ---- Command: GET_PUBLIC_KEY ---- */
static TEE_Result cmd_get_public_key(uint32_t param_types,
                                     TEE_Param params[4])
{
    const uint32_t exp_param_types =
        TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_OUTPUT,
                        TEE_PARAM_TYPE_NONE,
                        TEE_PARAM_TYPE_NONE,
                        TEE_PARAM_TYPE_NONE);

    if (param_types != exp_param_types) {
        EMSG("GET_PUBLIC_KEY: bad param types: 0x%x", param_types);
        return TEE_ERROR_BAD_PARAMETERS;
    }

    if (!params[0].memref.buffer ||
        params[0].memref.size < PUBKEY_SEC1_SIZE) {
        EMSG("GET_PUBLIC_KEY: buffer too small: %zu expected >= %d",
             params[0].memref.size, PUBKEY_SEC1_SIZE);
        params[0].memref.size = PUBKEY_SEC1_SIZE;
        return TEE_ERROR_SHORT_BUFFER;
    }

    uint8_t *out = (uint8_t *)params[0].memref.buffer;
    out[0] = 0x04; /* Uncompressed SEC1 point header */

    size_t x_len = PUBKEY_ECC_COORD_SIZE;
    size_t y_len = PUBKEY_ECC_COORD_SIZE;

    TEE_Result res = TEE_GetObjectBufferAttribute(
        attestation_key,
        TEE_ATTR_ECC_PUBLIC_VALUE_X,
        out + 1,
        &x_len);

    if (res != TEE_SUCCESS) {
        EMSG("GET_PUBLIC_KEY: failed to read X attribute: 0x%x", res);
        return res;
    }

    res = TEE_GetObjectBufferAttribute(
        attestation_key,
        TEE_ATTR_ECC_PUBLIC_VALUE_Y,
        out + 1 + PUBKEY_ECC_COORD_SIZE,
        &y_len);

    if (res != TEE_SUCCESS) {
        EMSG("GET_PUBLIC_KEY: failed to read Y attribute: 0x%x", res);
        return res;
    }

    params[0].memref.size = PUBKEY_SEC1_SIZE;
    IMSG("ATTESTATION: exported device ECDSA P-256 public key (65 bytes SEC1 format)");

    return TEE_SUCCESS;
}

/* ---- TA entry points ---- */

TEE_Result TA_CreateEntryPoint(void)
{
    return TEE_SUCCESS;
}

void TA_DestroyEntryPoint(void)
{
}

TEE_Result TA_OpenSessionEntryPoint(uint32_t param_types __unused,
                                     TEE_Param params[4] __unused,
                                     void **sess_ctx __unused)
{
    return generate_or_load_key();
}

void TA_CloseSessionEntryPoint(void *sess_ctx __unused)
{
    if (attestation_key != TEE_HANDLE_NULL) {
        TEE_CloseObject(attestation_key);
        attestation_key = TEE_HANDLE_NULL;
    }
}

TEE_Result TA_InvokeCommandEntryPoint(void *sess_ctx __unused,
                                       uint32_t cmd_id,
                                       uint32_t param_types,
                                       TEE_Param params[4])
{
    switch (cmd_id) {
    case TA_ATTESTATION_CMD_GET_EVIDENCE:
        return cmd_get_evidence(param_types, params);
    case TA_ATTESTATION_CMD_GET_PUBLIC_KEY:
        return cmd_get_public_key(param_types, params);
    default:
        return TEE_ERROR_BAD_PARAMETERS;
    }
}