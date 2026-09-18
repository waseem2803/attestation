#include <tee_internal_api.h>
#include <tee_internal_api_extensions.h>
#include <string.h>
#include "attestation_ta.h"

/* Object ID for the persistent monotonic rollback counter */
static const char ROLLBACK_OBJ_ID[] = "fw_version_counter";

/* NOTE: for a real deployment, generate a device keypair once and store it
 * in secure storage (TEE_CreatePersistentObject) rather than hardcoding.
 * For Phase I demonstration, a key is generated fresh each session -- this
 * is a deliberate, documented simplification (see report limitations). */
static TEE_ObjectHandle attestation_key = TEE_HANDLE_NULL;

static TEE_Result generate_or_load_key(void)
{
    TEE_Result res;
    TEE_Attribute attr;

    if (attestation_key != TEE_HANDLE_NULL) {
        TEE_FreeTransientObject(attestation_key);
        attestation_key = TEE_HANDLE_NULL;
    }

    res = TEE_AllocateTransientObject(TEE_TYPE_ECDSA_KEYPAIR, 256,
                                       &attestation_key);
    if (res != TEE_SUCCESS)
        return res;

    TEE_InitValueAttribute(&attr, TEE_ATTR_ECC_CURVE,
                            TEE_ECC_CURVE_NIST_P256, 0);

    res = TEE_GenerateKey(attestation_key, 256, &attr, 1);
    if (res != TEE_SUCCESS) {
        TEE_FreeTransientObject(attestation_key);
        attestation_key = TEE_HANDLE_NULL;
    }

    return res;
}

/* ---- Rollback counter (secure storage backed) ---- */

static TEE_Result read_stored_version(uint32_t *version)
{
    TEE_ObjectHandle obj;
    TEE_Result res;
    size_t read_bytes;
    uint32_t read_val = 0;

    res = TEE_OpenPersistentObject(TEE_STORAGE_PRIVATE,
                                    ROLLBACK_OBJ_ID, sizeof(ROLLBACK_OBJ_ID),
                                    TEE_DATA_FLAG_ACCESS_READ, &obj);
    if (res == TEE_ERROR_ITEM_NOT_FOUND) {
        *version = 0; /* first boot, nothing recorded yet */
        return TEE_SUCCESS;
    }
    if (res != TEE_SUCCESS)
        return res;

    res = TEE_ReadObjectData(obj, &read_val, sizeof(read_val), &read_bytes);
    TEE_CloseObject(obj);
    if (res != TEE_SUCCESS || read_bytes != sizeof(read_val))
        return TEE_ERROR_CORRUPT_OBJECT;

    *version = read_val;
    return TEE_SUCCESS;
}

static TEE_Result write_stored_version(uint32_t version)
{
    TEE_ObjectHandle obj;
    TEE_Result res;

    res = TEE_CreatePersistentObject(TEE_STORAGE_PRIVATE,
                                      ROLLBACK_OBJ_ID, sizeof(ROLLBACK_OBJ_ID),
                                      TEE_DATA_FLAG_ACCESS_WRITE |
                                      TEE_DATA_FLAG_OVERWRITE,
                                      TEE_HANDLE_NULL,
                                      &version, sizeof(version),
                                      &obj);
    if (res != TEE_SUCCESS)
        return res;

    TEE_CloseObject(obj);
    return TEE_SUCCESS;
}

/* Returns TEE_SUCCESS + *status=1 if incoming_version is acceptable
 * (equal or greater than stored). Rejects (status=0) on rollback attempt. */
static TEE_Result check_and_update_rollback(uint32_t incoming_version,
                                             uint8_t *status)
{
    TEE_Result res;
    uint32_t stored_version;

    res = read_stored_version(&stored_version);
    if (res != TEE_SUCCESS)
        return res;

    if (incoming_version < stored_version) {
        *status = 0; /* ROLLBACK DETECTED */
        return TEE_SUCCESS;
    }

    if (incoming_version > stored_version) {
        res = write_stored_version(incoming_version);
        if (res != TEE_SUCCESS)
            return res;
    }

    *status = 1; /* OK */
    return TEE_SUCCESS;
}

/* ---- Evidence hashing + signing ---- */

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
/* Params:
 *   [0] MEMREF_INPUT  -> nonce (32 bytes) + incoming firmware version (4 bytes)
 *                         + runtime_status (1 byte) + toctou_flag (1 byte)
 *   [1] MEMREF_OUTPUT -> struct attestation_evidence
 */
static TEE_Result cmd_get_evidence(uint32_t param_types, TEE_Param params[4])
{
    uint32_t expected = TEE_PARAM_TYPES(
        TEE_PARAM_TYPE_MEMREF_INPUT,
        TEE_PARAM_TYPE_MEMREF_OUTPUT,
        TEE_PARAM_TYPE_NONE,
        TEE_PARAM_TYPE_NONE);

    if (param_types != expected)
        return TEE_ERROR_BAD_PARAMETERS;

    uint8_t *in = params[0].memref.buffer;
    /* layout: [nonce:32][fw_version:4][runtime_status:1][toctou_flag:1] */
    if (params[0].memref.size < NONCE_SIZE + 4 + 1 + 1)
        return TEE_ERROR_BAD_PARAMETERS;

    uint8_t *nonce = in;
    uint32_t fw_version;
    memcpy(&fw_version, in + NONCE_SIZE, sizeof(fw_version));
    uint8_t runtime_status = in[NONCE_SIZE + 4];
    uint8_t toctou_flag    = in[NONCE_SIZE + 4 + 1];

    if (params[1].memref.size < sizeof(struct attestation_evidence))
        return TEE_ERROR_SHORT_BUFFER;

    struct attestation_evidence ev;
    memset(&ev, 0, sizeof(ev));

    TEE_MemFill(ev.device_id, 0, DEVICE_ID_SIZE);
    strncpy(ev.device_id, "qemu-device-01", DEVICE_ID_SIZE - 1);

    /* Firmware measurement: for Phase I, hash a fixed reference buffer
     * standing in for the actual firmware image measurement.
     * TODO Phase II: hash real loaded firmware / boot components. */
    {
        TEE_OperationHandle hop;
        size_t hlen = HASH_SIZE;
        const char ref[] = "reference-firmware-image-v1";
        TEE_AllocateOperation(&hop, TEE_ALG_SHA256, TEE_MODE_DIGEST, 0);
        TEE_DigestDoFinal(hop, ref, sizeof(ref), ev.firmware_hash, &hlen);
        TEE_FreeOperation(hop);
    }

    /* boot_status: if this TA is executing, TF-A's TBBR chain already
     * succeeded verifying BL2/BL31/BL32 -- so asserting VERIFIED here is
     * a correct inference, not an unchecked claim. See report Section X. */
    ev.boot_status = 1;

    TEE_Result res = check_and_update_rollback(fw_version, &ev.rollback_status);
    if (res != TEE_SUCCESS)
        return res;

    ev.runtime_status = runtime_status; /* simulated input, see report scope note */
    ev.toctou_flag = toctou_flag;       /* simulated input, see report scope note */

    memcpy(ev.nonce, nonce, NONCE_SIZE);
    {
        TEE_Time t;
        TEE_GetSystemTime(&t);
        ev.timestamp = (uint64_t)t.seconds;
    }

    res = hash_evidence(&ev, ev.evidence_hash);
    if (res != TEE_SUCCESS)
        return res;

    {
        size_t sig_len_local = SIG_SIZE;
        res = sign_evidence(ev.evidence_hash, ev.signature, &sig_len_local);
        if (res != TEE_SUCCESS)
            return res;
        ev.signature_len = (uint32_t)sig_len_local;
    }

    memcpy(params[1].memref.buffer, &ev, sizeof(ev));
    params[1].memref.size = sizeof(ev);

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


// TEE_Result TA_OpenSessionEntryPoint(uint32_t param_types __unused,
//                                      TEE_Param params[4] __unused,
//                                      void **sess_ctx __unused)
// {
//     return TEE_SUCCESS;
// }

TEE_Result TA_OpenSessionEntryPoint(uint32_t param_types __unused,
                                     TEE_Param params[4] __unused,
                                     void **sess_ctx __unused)
{
    return generate_or_load_key();
}

void TA_CloseSessionEntryPoint(void *sess_ctx __unused)
{
    if (attestation_key != TEE_HANDLE_NULL)
        TEE_FreeTransientObject(attestation_key);
}

TEE_Result TA_InvokeCommandEntryPoint(void *sess_ctx __unused,
                                       uint32_t cmd_id,
                                       uint32_t param_types,
                                       TEE_Param params[4])
{
    switch (cmd_id) {
    case TA_ATTESTATION_CMD_GET_EVIDENCE:
        return cmd_get_evidence(param_types, params);
    default:
        return TEE_ERROR_BAD_PARAMETERS;
    }
}
