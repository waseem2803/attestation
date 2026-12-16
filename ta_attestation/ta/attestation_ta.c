#include <tee_internal_api.h>
#include <tee_internal_api_extensions.h>
#include <string.h>
#include <stdbool.h>
#include <stdio.h>
#include "attestation_ta.h"
#include "runtime_integrity.h"
#include "rollback_defense.h"
#include "runtime_integrity_ta.h"
#include "kms_ta.h"

/*
 * Device Attestation Key ownership is delegated exclusively to the Device KMS TA.
 * Attestation TA accesses the KMS TA via OP-TEE TA-to-TA IPC (TEE_OpenTASession / TEE_InvokeTACommand).
 */
static TEE_TASessionHandle kms_session = TEE_HANDLE_NULL;
static const TEE_UUID kms_ta_uuid = TA_KMS_UUID;

static TEE_Result get_kms_session(TEE_TASessionHandle *session_out)
{
    TEE_Result res;
    uint32_t origin = 0;

    if (kms_session != TEE_HANDLE_NULL) {
        *session_out = kms_session;
        return TEE_SUCCESS;
    }

    res = TEE_OpenTASession(
        &kms_ta_uuid,
        TEE_TIMEOUT_INFINITE,
        0, NULL,
        &kms_session,
        &origin);

    if (res != TEE_SUCCESS) {
        EMSG("ATTESTATION TA: failed to open session to KMS TA: 0x%08x origin 0x%08x", res, origin);
        kms_session = TEE_HANDLE_NULL;
        return res;
    }

    IMSG("ATTESTATION TA: TA-to-TA session to KMS TA opened successfully");
    *session_out = kms_session;
    return TEE_SUCCESS;
}

static void close_kms_session(void)
{
    if (kms_session != TEE_HANDLE_NULL) {
        TEE_CloseTASession(kms_session);
        kms_session = TEE_HANDLE_NULL;
        IMSG("ATTESTATION TA: TA-to-TA session to KMS TA closed");
    }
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
    TEE_Result res;
    TEE_TASessionHandle sess = TEE_HANDLE_NULL;
    TEE_Param params[4];
    uint32_t param_types;
    uint32_t origin = 0;

    res = get_kms_session(&sess);
    if (res != TEE_SUCCESS)
        return res;

    memset(params, 0, sizeof(params));

    param_types = TEE_PARAM_TYPES(
        TEE_PARAM_TYPE_MEMREF_INPUT,
        TEE_PARAM_TYPE_MEMREF_OUTPUT,
        TEE_PARAM_TYPE_NONE,
        TEE_PARAM_TYPE_NONE);

    params[0].memref.buffer = (void *)hash;
    params[0].memref.size = HASH_SIZE;

    params[1].memref.buffer = signature;
    params[1].memref.size = SIG_SIZE;

    res = TEE_InvokeTACommand(
        sess,
        TEE_TIMEOUT_INFINITE,
        KMS_CMD_SIGN,
        param_types,
        params,
        &origin);

    if (res != TEE_SUCCESS) {
        EMSG("ATTESTATION TA: KMS_CMD_SIGN failed: 0x%08x origin 0x%08x", res, origin);
        return res;
    }

    *sig_len = params[1].memref.size;
    IMSG("ATTESTATION TA: evidence_hash signed via KMS TA (signature %zu bytes)", *sig_len);
    return TEE_SUCCESS;
}

/* ============================================================
 * Trusted Attestation Scheduler State & Storage (Secure World)
 * ============================================================
 */

static const char SCHEDULER_OBJ_ID[] = "scheduler_policy_state";

struct scheduler_persistent_state {
    char     device_id[DEVICE_ID_SIZE];
    uint32_t evidence_depth;
    uint32_t attest_interval;
    uint32_t policy_version;
    uint32_t effective_time;
    uint32_t expiry;
    uint32_t cycle_count;
    uint32_t last_attest_time;
    uint32_t force_flag;
    uint32_t local_min_depth;
    uint32_t local_max_interval;
    char     signature[POLICY_SIG_HEX_SIZE];
};

static void bytes_to_hex(const uint8_t *in, size_t len, char *out)
{
    static const char hexchars[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[i * 2] = hexchars[(in[i] >> 4) & 0x0f];
        out[i * 2 + 1] = hexchars[in[i] & 0x0f];
    }
    out[len * 2] = '\0';
}

static TEE_Result read_scheduler_state(struct scheduler_persistent_state *st)
{
    TEE_ObjectHandle obj;
    TEE_Result res;
    size_t read_bytes;

    res = TEE_OpenPersistentObject(TEE_STORAGE_PRIVATE,
                                   SCHEDULER_OBJ_ID, sizeof(SCHEDULER_OBJ_ID),
                                   TEE_DATA_FLAG_ACCESS_READ, &obj);
    if (res == TEE_ERROR_ITEM_NOT_FOUND) {
        memset(st, 0, sizeof(*st));
        strncpy(st->device_id, "qemu-device-01", DEVICE_ID_SIZE - 1);
        st->evidence_depth = EVIDENCE_DEPTH_RUNTIME;
        st->attest_interval = 60;
        st->policy_version = 1;
        st->effective_time = 0;
        st->expiry = 0xffffffff;
        st->cycle_count = 0;
        st->last_attest_time = 0;
        st->force_flag = 0;
        st->local_min_depth = EVIDENCE_DEPTH_BASIC;
        st->local_max_interval = 300;
        return TEE_SUCCESS;
    }
    if (res != TEE_SUCCESS)
        return res;

    res = TEE_ReadObjectData(obj, st, sizeof(*st), &read_bytes);
    TEE_CloseObject(obj);
    if (res != TEE_SUCCESS || read_bytes != sizeof(*st))
        return TEE_ERROR_CORRUPT_OBJECT;

    return TEE_SUCCESS;
}

static TEE_Result write_scheduler_state(const struct scheduler_persistent_state *st)
{
    TEE_ObjectHandle obj;
    TEE_Result res;

    res = TEE_CreatePersistentObject(TEE_STORAGE_PRIVATE,
                                     SCHEDULER_OBJ_ID, sizeof(SCHEDULER_OBJ_ID),
                                     TEE_DATA_FLAG_ACCESS_WRITE |
                                     TEE_DATA_FLAG_OVERWRITE,
                                     TEE_HANDLE_NULL,
                                     (void *)st, sizeof(*st),
                                     &obj);
    if (res != TEE_SUCCESS) {
        EMSG("SCHEDULER: failed to persist state: 0x%08x", res);
        return res;
    }

    TEE_CloseObject(obj);
    return TEE_SUCCESS;
}

static TEE_Result compute_hmac_sha256(const void *key, size_t key_len,
                                      const void *data, size_t data_len,
                                      uint8_t mac_out[32])
{
    TEE_OperationHandle op = TEE_HANDLE_NULL;
    TEE_ObjectHandle key_obj = TEE_HANDLE_NULL;
    TEE_Attribute attr;
    TEE_Result res;
    size_t mac_len = 32;

    res = TEE_AllocateOperation(&op, TEE_ALG_HMAC_SHA256, TEE_MODE_MAC, key_len * 8);
    if (res != TEE_SUCCESS)
        return res;

    res = TEE_AllocateTransientObject(TEE_TYPE_HMAC_SHA256, key_len * 8, &key_obj);
    if (res != TEE_SUCCESS) {
        TEE_FreeOperation(op);
        return res;
    }

    TEE_InitRefAttribute(&attr, TEE_ATTR_SECRET_VALUE, (void *)key, key_len);
    res = TEE_PopulateTransientObject(key_obj, &attr, 1);
    if (res != TEE_SUCCESS) {
        TEE_FreeTransientObject(key_obj);
        TEE_FreeOperation(op);
        return res;
    }

    res = TEE_SetOperationKey(op, key_obj);
    TEE_FreeTransientObject(key_obj);
    if (res != TEE_SUCCESS) {
        TEE_FreeOperation(op);
        return res;
    }

    TEE_MACInit(op, NULL, 0);
    TEE_MACUpdate(op, (void *)data, data_len);
    res = TEE_MACComputeFinal(op, NULL, 0, mac_out, &mac_len);
    TEE_FreeOperation(op);

    return res;
}

static TEE_Result verify_policy_hmac(const struct scheduler_policy *pol)
{
    char canonical[256];
    uint8_t mac[32];
    char calc_sig[65];
    TEE_Result res;

    int n = snprintf(canonical, sizeof(canonical), "%s:%u:%u:%u:%u:%u",
                     pol->device_id,
                     pol->evidence_depth,
                     pol->attest_interval,
                     pol->policy_version,
                     pol->effective_time,
                     pol->expiry);
    if (n < 0 || (size_t)n >= sizeof(canonical))
        return TEE_ERROR_BAD_PARAMETERS;

    res = compute_hmac_sha256(POLICY_SECRET_KEY_DEFAULT,
                              strlen(POLICY_SECRET_KEY_DEFAULT),
                              canonical, (size_t)n, mac);
    if (res != TEE_SUCCESS) {
        EMSG("SCHEDULER: HMAC computation failed: 0x%08x", res);
        return res;
    }

    bytes_to_hex(mac, 32, calc_sig);

    if (TEE_MemCompare(calc_sig, pol->signature, 64) != 0) {
        EMSG("SCHEDULER: policy signature verification FAILED!");
        EMSG("SCHEDULER: expected %s, got %s", calc_sig, pol->signature);
        return TEE_ERROR_SECURITY;
    }

    IMSG("SCHEDULER: policy HMAC verified successfully");
    return TEE_SUCCESS;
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
    TEE_Result res = TEE_SUCCESS;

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

    const size_t min_fixed_input =
        NONCE_SIZE +
        sizeof(uint32_t) +
        sizeof(uint32_t) +
        sizeof(uint32_t);

    if (params[0].memref.size < min_fixed_input) {
        EMSG("GET_EVIDENCE: input too small: %zu expected >= %zu",
             params[0].memref.size,
             min_fixed_input);
        return TEE_ERROR_BAD_PARAMETERS;
    }

    uint8_t nonce[NONCE_SIZE];
    uint32_t fw_version = 1;
    uint32_t patch_level = 1;
    uint32_t evidence_depth = EVIDENCE_DEPTH_RUNTIME;
    uint32_t policy_version = 1;
    uint32_t toctou_flag = 0;
    uint32_t measurement_count = 0;
    size_t offset = 0;

    if (params[0].memref.size >= sizeof(struct attestation_request_header)) {
        struct attestation_request_header hdr;
        memcpy(&hdr, in, sizeof(hdr));
        offset = sizeof(hdr);

        memcpy(nonce, hdr.nonce, NONCE_SIZE);
        fw_version = hdr.fw_version;
        patch_level = hdr.patch_level;
        evidence_depth = hdr.evidence_depth;
        policy_version = hdr.policy_version;
        toctou_flag = hdr.toctou_flag;
        measurement_count = hdr.measurement_count;
    } else {
        /* Legacy format */
        memcpy(nonce, in + offset, NONCE_SIZE);
        offset += NONCE_SIZE;

        memcpy(&fw_version, in + offset, sizeof(fw_version));
        offset += sizeof(fw_version);

        memcpy(&patch_level, in + offset, sizeof(patch_level));
        offset += sizeof(patch_level);

        memcpy(&measurement_count, in + offset, sizeof(measurement_count));
        offset += sizeof(measurement_count);

        evidence_depth = EVIDENCE_DEPTH_RUNTIME;
        policy_version = 1;
        toctou_flag = 0;
    }

    if (evidence_depth < EVIDENCE_DEPTH_BASIC || evidence_depth > EVIDENCE_DEPTH_DEEP) {
        evidence_depth = EVIDENCE_DEPTH_RUNTIME;
    }

    struct scheduler_persistent_state sched_st;
    if (read_scheduler_state(&sched_st) == TEE_SUCCESS) {
        if (evidence_depth < sched_st.local_min_depth) {
            IMSG("GET_EVIDENCE: escalating requested depth %u to TEE local minimum depth %u",
                 evidence_depth, sched_st.local_min_depth);
            evidence_depth = sched_st.local_min_depth;
        }
        if (policy_version < sched_st.policy_version) {
            policy_version = sched_st.policy_version;
        }
    }

    EMSG("GET_EVIDENCE: input_size=%zu depth=%u policy_ver=%u",
         params[0].memref.size, evidence_depth, policy_version);
    EMSG("GET_EVIDENCE: fw_version=%u patch_level=%u toctou=%u measurement_count=%u",
         fw_version, patch_level, toctou_flag, measurement_count);

    struct attestation_evidence ev;
    memset(&ev, 0, sizeof(ev));

    TEE_MemFill(ev.device_id, 0, DEVICE_ID_SIZE);
    strncpy(ev.device_id, "qemu-device-01", DEVICE_ID_SIZE - 1);
    ev.evidence_depth = evidence_depth;
    ev.policy_version = policy_version;
    ev.toctou_flag = (uint8_t)toctou_flag;

    if (evidence_depth == EVIDENCE_DEPTH_BASIC) {
        /*
         * Depth 1 — Basic Attestation:
         * Minimum evidence: identity, firmware/patch version, boot status, rollback status.
         * No runtime measurements or process state required.
         */
        ev.runtime_status = 1;
        memset(ev.measurement_set_digest, 0, HASH_SIZE);
        memset(&ev.runtime_system, 0, sizeof(ev.runtime_system));
        memset(&ev.runtime_processes, 0, sizeof(ev.runtime_processes));
        ev.toctou_flag = 0;
        IMSG("ATTESTATION: Depth 1 (BASIC) - skipping runtime integrity and process collection");
    } else {
        /*
         * Depth 2 (RUNTIME) and Depth 3 (DEEP):
         * Validate and evaluate runtime measurements.
         */
        if (measurement_count == 0 || measurement_count > RI_MAX_COMPONENTS) {
            EMSG("GET_EVIDENCE: invalid measurement_count=%u for depth %u",
                 measurement_count, evidence_depth);
            return TEE_ERROR_BAD_PARAMETERS;
        }

        size_t measurements_size =
            (size_t)measurement_count * sizeof(struct runtime_measurement);

        if (params[0].memref.size < offset + measurements_size) {
            EMSG("GET_EVIDENCE: measurement buffer too small: input=%zu required=%zu",
                 params[0].memref.size, offset + measurements_size);
            return TEE_ERROR_BAD_PARAMETERS;
        }

        struct runtime_measurement measurements[RI_MAX_COMPONENTS];
        memset(measurements, 0, sizeof(measurements));
        memcpy(measurements, in + offset, measurements_size);
        offset += measurements_size;

        /* Runtime system state */
        struct runtime_system_state runtime_system;
        memset(&runtime_system, 0, sizeof(runtime_system));

        if (params[0].memref.size >= offset + sizeof(runtime_system)) {
            memcpy(&runtime_system, in + offset, sizeof(runtime_system));
            offset += sizeof(runtime_system);
        }

        /* Runtime process state */
        struct runtime_process_state attestation_process;
        struct runtime_process_state ota_process;
        memset(&attestation_process, 0, sizeof(attestation_process));
        memset(&ota_process, 0, sizeof(ota_process));

        if (params[0].memref.size >= offset + sizeof(attestation_process) + sizeof(ota_process)) {
            memcpy(&attestation_process, in + offset, sizeof(attestation_process));
            offset += sizeof(attestation_process);
            memcpy(&ota_process, in + offset, sizeof(ota_process));
            offset += sizeof(ota_process);
        }

        /* Evaluate runtime integrity in TEE */
        struct runtime_integrity_result ri_result;
        res = runtime_integrity_evaluate(measurements, measurement_count, &ri_result);
        if (res != TEE_SUCCESS) {
            EMSG("ATTESTATION: runtime integrity evaluation failed: 0x%x", res);
            return res;
        }

        ev.runtime_status = (ri_result.status == RI_STATUS_PASS) ? 1 : 0;
        memcpy(ev.measurement_set_digest, ri_result.measurement_set_digest, HASH_SIZE);
        memcpy(&ev.runtime_system, &runtime_system, sizeof(runtime_system));

        ev.runtime_processes.count = 2;
        memcpy(&ev.runtime_processes.processes[0], &attestation_process, sizeof(attestation_process));
        memcpy(&ev.runtime_processes.processes[1], &ota_process, sizeof(ota_process));

        IMSG("ATTESTATION: Depth %u evaluated: measurements=%u status=%u",
             evidence_depth, measurement_count, ev.runtime_status);
    }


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
    TEE_Result res;
    TEE_TASessionHandle sess = TEE_HANDLE_NULL;
    uint32_t origin = 0;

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

    res = get_kms_session(&sess);
    if (res != TEE_SUCCESS)
        return res;

    TEE_Param kms_params[4];
    memset(kms_params, 0, sizeof(kms_params));

    uint32_t kms_param_types = TEE_PARAM_TYPES(
        TEE_PARAM_TYPE_MEMREF_OUTPUT,
        TEE_PARAM_TYPE_NONE,
        TEE_PARAM_TYPE_NONE,
        TEE_PARAM_TYPE_NONE);

    kms_params[0].memref.buffer = params[0].memref.buffer;
    kms_params[0].memref.size = params[0].memref.size;

    res = TEE_InvokeTACommand(
        sess,
        TEE_TIMEOUT_INFINITE,
        KMS_CMD_GET_PUBLIC_KEY,
        kms_param_types,
        kms_params,
        &origin);

    if (res != TEE_SUCCESS) {
        EMSG("GET_PUBLIC_KEY: KMS_CMD_GET_PUBLIC_KEY failed: 0x%08x origin 0x%08x", res, origin);
        return res;
    }

    params[0].memref.size = kms_params[0].memref.size;
    IMSG("ATTESTATION TA: public key retrieved via KMS TA (%zu bytes)", params[0].memref.size);

    return TEE_SUCCESS;
}

/* ---- Command: SCHEDULER_SET_POLICY ---- */
static TEE_Result cmd_scheduler_set_policy(uint32_t param_types, TEE_Param params[4])
{
    const uint32_t exp_param_types_1 =
        TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_INPUT,
                        TEE_PARAM_TYPE_NONE,
                        TEE_PARAM_TYPE_NONE,
                        TEE_PARAM_TYPE_NONE);
    const uint32_t exp_param_types_2 =
        TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_INPUT,
                        TEE_PARAM_TYPE_VALUE_OUTPUT,
                        TEE_PARAM_TYPE_NONE,
                        TEE_PARAM_TYPE_NONE);

    if (param_types != exp_param_types_1 && param_types != exp_param_types_2) {
        EMSG("SCHEDULER_SET_POLICY: bad param types: 0x%x", param_types);
        return TEE_ERROR_BAD_PARAMETERS;
    }

    if (!params[0].memref.buffer || params[0].memref.size < sizeof(struct scheduler_policy)) {
        EMSG("SCHEDULER_SET_POLICY: invalid input buffer/size");
        return TEE_ERROR_BAD_PARAMETERS;
    }

    const struct scheduler_policy *pol = (const struct scheduler_policy *)params[0].memref.buffer;

    /* Cryptographically verify backend policy HMAC signature */
    TEE_Result res = verify_policy_hmac(pol);
    if (res != TEE_SUCCESS)
        return res;

    struct scheduler_persistent_state st;
    res = read_scheduler_state(&st);
    if (res != TEE_SUCCESS)
        return res;

    /* Enforce monotonic policy versioning (anti-replay and anti-downgrade) */
    if (pol->policy_version < st.policy_version) {
        EMSG("SCHEDULER_SET_POLICY: monotonic version violation: incoming=%u, current=%u",
             pol->policy_version, st.policy_version);
        return TEE_ERROR_SECURITY;
    }

    /* Enforce local security floors:
     * effective_depth = max(backend_depth, local_min_depth)
     * effective_interval = min(backend_interval, local_max_interval)
     */
    uint32_t eff_depth = pol->evidence_depth;
    if (eff_depth < st.local_min_depth) {
        IMSG("SCHEDULER: backend depth %u is below local floor %u; escalating to %u",
             eff_depth, st.local_min_depth, st.local_min_depth);
        eff_depth = st.local_min_depth;
    }
    if (eff_depth > EVIDENCE_DEPTH_DEEP)
        eff_depth = EVIDENCE_DEPTH_DEEP;

    uint32_t eff_interval = pol->attest_interval;
    if (eff_interval > st.local_max_interval) {
        IMSG("SCHEDULER: backend interval %us exceeds local max %us; capping to %us",
             eff_interval, st.local_max_interval, st.local_max_interval);
        eff_interval = st.local_max_interval;
    }
    if (eff_interval < 5)
        eff_interval = 5;

    /* Persist effective policy in TEE Secure Storage */
    st.evidence_depth = eff_depth;
    st.attest_interval = eff_interval;
    st.policy_version = pol->policy_version;
    st.effective_time = pol->effective_time;
    st.expiry = pol->expiry;
    strncpy(st.signature, pol->signature, sizeof(st.signature) - 1);

    res = write_scheduler_state(&st);
    if (res != TEE_SUCCESS)
        return res;

    IMSG("SCHEDULER: policy applied - depth=%u, interval=%us, version=%u",
         eff_depth, eff_interval, pol->policy_version);

    if (param_types == exp_param_types_2) {
        params[1].value.a = eff_depth;
        params[1].value.b = eff_interval;
    }

    return TEE_SUCCESS;
}

/* ---- Command: SCHEDULER_GET_POLICY ---- */
static TEE_Result cmd_scheduler_get_policy(uint32_t param_types, TEE_Param params[4])
{
    const uint32_t exp_param_types =
        TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_OUTPUT,
                        TEE_PARAM_TYPE_NONE,
                        TEE_PARAM_TYPE_NONE,
                        TEE_PARAM_TYPE_NONE);

    if (param_types != exp_param_types) {
        EMSG("SCHEDULER_GET_POLICY: bad param types: 0x%x", param_types);
        return TEE_ERROR_BAD_PARAMETERS;
    }

    if (!params[0].memref.buffer || params[0].memref.size < sizeof(struct scheduler_policy)) {
        EMSG("SCHEDULER_GET_POLICY: buffer too small");
        params[0].memref.size = sizeof(struct scheduler_policy);
        return TEE_ERROR_SHORT_BUFFER;
    }

    struct scheduler_persistent_state st;
    TEE_Result res = read_scheduler_state(&st);
    if (res != TEE_SUCCESS)
        return res;

    struct scheduler_policy *pol = (struct scheduler_policy *)params[0].memref.buffer;
    memset(pol, 0, sizeof(*pol));
    strncpy(pol->device_id, st.device_id, sizeof(pol->device_id) - 1);
    pol->evidence_depth = st.evidence_depth;
    pol->attest_interval = st.attest_interval;
    pol->policy_version = st.policy_version;
    pol->effective_time = st.effective_time;
    pol->expiry = st.expiry;
    strncpy(pol->signature, st.signature, sizeof(pol->signature) - 1);

    params[0].memref.size = sizeof(*pol);
    return TEE_SUCCESS;
}

/* ---- Command: SCHEDULER_GET_STATUS ---- */
static TEE_Result cmd_scheduler_get_status(uint32_t param_types, TEE_Param params[4])
{
    const uint32_t exp_param_types =
        TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_OUTPUT,
                        TEE_PARAM_TYPE_NONE,
                        TEE_PARAM_TYPE_NONE,
                        TEE_PARAM_TYPE_NONE);

    if (param_types != exp_param_types) {
        EMSG("SCHEDULER_GET_STATUS: bad param types: 0x%x", param_types);
        return TEE_ERROR_BAD_PARAMETERS;
    }

    if (!params[0].memref.buffer || params[0].memref.size < sizeof(struct scheduler_status)) {
        EMSG("SCHEDULER_GET_STATUS: buffer too small");
        params[0].memref.size = sizeof(struct scheduler_status);
        return TEE_ERROR_SHORT_BUFFER;
    }

    struct scheduler_persistent_state st;
    TEE_Result res = read_scheduler_state(&st);
    if (res != TEE_SUCCESS)
        return res;

    struct scheduler_status *stat = (struct scheduler_status *)params[0].memref.buffer;
    memset(stat, 0, sizeof(*stat));
    strncpy(stat->device_id, st.device_id, sizeof(stat->device_id) - 1);
    stat->cycle_count = st.cycle_count;
    stat->last_attest_time = st.last_attest_time;
    stat->effective_depth = st.evidence_depth;
    stat->effective_interval = st.attest_interval;
    stat->current_policy_version = st.policy_version;
    stat->force_flag = st.force_flag;
    stat->is_locked_out = rollback_defense_is_locked_out();
    stat->local_min_depth = st.local_min_depth;
    stat->local_max_interval = st.local_max_interval;

    params[0].memref.size = sizeof(*stat);
    return TEE_SUCCESS;
}

/* ---- Command: SCHEDULER_SHOULD_ATTEST ---- */
static TEE_Result cmd_scheduler_should_attest(uint32_t param_types, TEE_Param params[4])
{
    const uint32_t exp_param_types =
        TEE_PARAM_TYPES(TEE_PARAM_TYPE_VALUE_INPUT,
                        TEE_PARAM_TYPE_VALUE_OUTPUT,
                        TEE_PARAM_TYPE_NONE,
                        TEE_PARAM_TYPE_NONE);

    if (param_types != exp_param_types) {
        EMSG("SCHEDULER_SHOULD_ATTEST: bad param types: 0x%x", param_types);
        return TEE_ERROR_BAD_PARAMETERS;
    }

    uint32_t current_time = params[0].value.a;

    struct scheduler_persistent_state st;
    TEE_Result res = read_scheduler_state(&st);
    if (res != TEE_SUCCESS)
        return res;

    uint32_t should_attest = 0;
    uint32_t seconds_until = 0;

    if (st.force_flag != 0) {
        should_attest = 1;
        seconds_until = 0;
    } else if (st.last_attest_time == 0) {
        should_attest = 1;
        seconds_until = 0;
    } else if (current_time >= st.last_attest_time + st.attest_interval) {
        should_attest = 1;
        seconds_until = 0;
    } else {
        should_attest = 0;
        seconds_until = (st.last_attest_time + st.attest_interval) - current_time;
    }

    params[1].value.a = should_attest;
    params[1].value.b = seconds_until;
    return TEE_SUCCESS;
}

/* ---- Command: SCHEDULER_RECORD_ATTESTATION ---- */
static TEE_Result cmd_scheduler_record_attestation(uint32_t param_types, TEE_Param params[4])
{
    const uint32_t exp_param_types =
        TEE_PARAM_TYPES(TEE_PARAM_TYPE_VALUE_INPUT,
                        TEE_PARAM_TYPE_NONE,
                        TEE_PARAM_TYPE_NONE,
                        TEE_PARAM_TYPE_NONE);

    if (param_types != exp_param_types) {
        EMSG("SCHEDULER_RECORD_ATTESTATION: bad param types: 0x%x", param_types);
        return TEE_ERROR_BAD_PARAMETERS;
    }

    uint32_t attest_time = params[0].value.a;

    struct scheduler_persistent_state st;
    TEE_Result res = read_scheduler_state(&st);
    if (res != TEE_SUCCESS)
        return res;

    st.last_attest_time = attest_time;
    st.cycle_count++;
    st.force_flag = 0;

    res = write_scheduler_state(&st);
    if (res != TEE_SUCCESS)
        return res;

    IMSG("SCHEDULER: recorded attestation cycle %u at timestamp %u", st.cycle_count, attest_time);
    return TEE_SUCCESS;
}

/* ---- Command: SCHEDULER_FORCE_ATTESTATION ---- */
static TEE_Result cmd_scheduler_force_attestation(uint32_t param_types __unused, TEE_Param params[4] __unused)
{
    struct scheduler_persistent_state st;
    TEE_Result res = read_scheduler_state(&st);
    if (res != TEE_SUCCESS)
        return res;

    st.force_flag = 1;
    res = write_scheduler_state(&st);
    if (res != TEE_SUCCESS)
        return res;

    IMSG("SCHEDULER: force attestation flag set");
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
    TEE_TASessionHandle sess = TEE_HANDLE_NULL;
    return get_kms_session(&sess);
}

void TA_CloseSessionEntryPoint(void *sess_ctx __unused)
{
    close_kms_session();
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
    case TA_ATTESTATION_CMD_SCHEDULER_SET_POLICY:
        return cmd_scheduler_set_policy(param_types, params);
    case TA_ATTESTATION_CMD_SCHEDULER_GET_POLICY:
        return cmd_scheduler_get_policy(param_types, params);
    case TA_ATTESTATION_CMD_SCHEDULER_GET_STATUS:
        return cmd_scheduler_get_status(param_types, params);
    case TA_ATTESTATION_CMD_SCHEDULER_SHOULD_ATTEST:
        return cmd_scheduler_should_attest(param_types, params);
    case TA_ATTESTATION_CMD_SCHEDULER_RECORD_ATTESTATION:
        return cmd_scheduler_record_attestation(param_types, params);
    case TA_ATTESTATION_CMD_SCHEDULER_FORCE_ATTESTATION:
        return cmd_scheduler_force_attestation(param_types, params);
    default:
        return TEE_ERROR_BAD_PARAMETERS;
    }
}