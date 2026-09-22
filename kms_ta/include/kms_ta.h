#ifndef KMS_TA_H
#define KMS_TA_H

#include <stdint.h>

#define KMS_CMD_GENERATE_KEY    0
#define KMS_CMD_GET_PUBLIC_KEY  1
#define KMS_CMD_SIGN            2
#define KMS_CMD_GET_KEY_INFO    3

#define KMS_KEY_ID_SIZE         32
#define KMS_PUBLIC_KEY_SIZE     65
#define KMS_SIGNATURE_SIZE      128
#define KMS_HASH_SIZE           32

struct kms_key_info {
    uint32_t key_version;
    uint32_t algorithm;
    uint32_t status;
    uint32_t key_bits;
    char key_id[KMS_KEY_ID_SIZE];
};

#endif