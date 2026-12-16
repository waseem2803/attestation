#ifndef OTA_SECURITY_TA_H
#define OTA_SECURITY_TA_H

#include <stdint.h>

#define TA_OTA_SECURITY_UUID \
    { 0x9f5c1a10, 0x2450, 0x11e4, \
      { 0xab, 0xe2, 0x00, 0x02, 0xa5, 0xd5, 0xc5, 0x1b } }

#define TA_OTA_CMD_CHECK_UPDATE    0
#define TA_OTA_CMD_STAGE_UPDATE    1
#define TA_OTA_CMD_CONFIRM_BOOT    2
#define TA_OTA_CMD_GET_STATUS      3

#define OTA_FW_ID_SIZE       64
#define OTA_HASH_SIZE        32
#define OTA_SIGNATURE_SIZE   128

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

#endif
