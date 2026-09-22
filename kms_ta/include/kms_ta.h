#ifndef KMS_TA_H
#define KMS_TA_H

#include <stdint.h>

#define TA_KMS_UUID \
	{ 0x6b7e4c20, 0x2450, 0x11e4, \
		{ 0xab, 0xe2, 0x00, 0x02, 0xa5, 0xd5, 0xc5, 0x1b } }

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