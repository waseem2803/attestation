#include <tee_internal_api.h>
#include <tee_internal_api_extensions.h>
#include <string.h>

#include "runtime_integrity_ta.h"

/*
 * Runtime Integrity Measurement
 *
 * Phase-I scope:
 *   - Normal World measures selected security-critical objects.
 *   - The TA validates the measurement records.
 *   - The TA canonicalizes the records in the supplied order.
 *   - SHA-256 of the canonical representation becomes the
 *     measurement_set_digest.
 *
 * This module does NOT yet compare against a trusted baseline.
 * Baseline provisioning belongs to the Trust Store phase.
 */

static TEE_Result hash_buffer(const void *data, size_t data_len,
                              uint8_t *digest)
{
    TEE_OperationHandle op = TEE_HANDLE_NULL;
    TEE_Result res;
    size_t digest_len = RI_HASH_SIZE;

    res = TEE_AllocateOperation(&op, TEE_ALG_SHA256,
                                TEE_MODE_DIGEST, 0);
    if (res != TEE_SUCCESS)
        return res;

    res = TEE_DigestDoFinal(op, data, data_len,
                            digest, &digest_len);

    TEE_FreeOperation(op);

    if (res != TEE_SUCCESS)
        return res;

    if (digest_len != RI_HASH_SIZE)
        return TEE_ERROR_GENERIC;

    return TEE_SUCCESS;
}

static bool is_printable_string(const char *s, size_t max_len)
{
    size_t i;

    if (!s)
        return false;

    for (i = 0; i < max_len; i++) {
        if (s[i] == '\0')
            return i > 0;

        if ((unsigned char)s[i] < 0x20 ||
            (unsigned char)s[i] > 0x7e)
            return false;
    }

    return false;
}

static TEE_Result validate_measurement(
    const struct runtime_measurement *m)
{
    if (!m)
        return TEE_ERROR_BAD_PARAMETERS;

    if (!is_printable_string(m->component_id,
                             RI_COMPONENT_ID_SIZE))
        return TEE_ERROR_BAD_PARAMETERS;

    if (!is_printable_string(m->object_path,
                             RI_PATH_SIZE))
        return TEE_ERROR_BAD_PARAMETERS;

    if (m->measurement_version != RI_MEASUREMENT_VERSION)
        return TEE_ERROR_BAD_PARAMETERS;

    /*
     * A zero-sized object is allowed for this Phase-I interface.
     * The normal-world collector is responsible for reporting the
     * actual object size.
     */

    return TEE_SUCCESS;
}

TEE_Result runtime_integrity_evaluate(
    const struct runtime_measurement *measurements,
    uint32_t measurement_count,
    struct runtime_integrity_result *result)
{
    TEE_Result res;
    uint32_t i;

    if (!measurements || !result)
        return TEE_ERROR_BAD_PARAMETERS;

    if (measurement_count == 0 ||
        measurement_count > RI_MAX_COMPONENTS)
        return TEE_ERROR_BAD_PARAMETERS;

    memset(result, 0, sizeof(*result));

    /*
     * Validate every measurement before calculating the digest.
     */
    for (i = 0; i < measurement_count; i++) {
        res = validate_measurement(&measurements[i]);
        if (res != TEE_SUCCESS) {
            result->status = RI_STATUS_FAIL;
            return res;
        }
    }

    /*
     * Canonical representation:
     *
     *   component_id
     *   object_path
     *   object_size
     *   sha256
     *   measurement_version
     *
     * The structure has fixed-width fields, so hashing the complete
     * validated array provides a deterministic Phase-I digest.
     *
     * Ordering must therefore be deterministic in the Normal World.
     */
    res = hash_buffer(measurements,
                      measurement_count *
                      sizeof(struct runtime_measurement),
                      result->measurement_set_digest);

    if (res != TEE_SUCCESS) {
        result->status = RI_STATUS_FAIL;
        return res;
    }

    result->measurement_count = measurement_count;
    result->status = RI_STATUS_PASS;

    IMSG("RUNTIME INTEGRITY: measurements=%u status=PASS",
         measurement_count);

    return TEE_SUCCESS;
}
