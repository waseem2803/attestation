#ifndef RUNTIME_INTEGRITY_TA_H
#define RUNTIME_INTEGRITY_TA_H

#include <tee_internal_api.h>
#include "runtime_integrity.h"

struct runtime_integrity_result {
    uint8_t status;
    uint8_t reserved[3];
    uint32_t measurement_count;
    uint8_t measurement_set_digest[RI_HASH_SIZE];
};

TEE_Result runtime_integrity_evaluate(
    const struct runtime_measurement *measurements,
    uint32_t measurement_count,
    struct runtime_integrity_result *result);

#endif /* RUNTIME_INTEGRITY_TA_H */
