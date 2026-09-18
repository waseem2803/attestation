#ifndef USER_TA_HEADER_DEFINES_H
#define USER_TA_HEADER_DEFINES_H

#include "attestation_ta.h"

#define TA_UUID TA_ATTESTATION_UUID

#define TA_FLAGS                    (TA_FLAG_EXEC_DDR)
#define TA_STACK_SIZE                (32 * 1024)
#define TA_DATA_SIZE                 (128 * 1024)

#define TA_CURRENT_TA_EXT_PROPERTIES \
    { "gp.ta.description", USER_TA_PROP_TYPE_STRING, \
      "Attestation Evidence Builder TA" }, \
    { "gp.ta.version", USER_TA_PROP_TYPE_U32, &(const uint32_t){ 0x0100 } }

#endif /* USER_TA_HEADER_DEFINES_H */
