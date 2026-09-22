#ifndef TA_ATTESTATION_H
#define TA_ATTESTATION_H

#include <stdint.h>
#include "runtime_integrity.h"

#define TA_ATTESTATION_UUID \
    { 0x8aaaf200, 0x2450, 0x11e4, \
      { 0xab, 0xe2, 0x00, 0x02, 0xa5, 0xd5, 0xc5, 0x1b } }

/* Commands */
#define TA_ATTESTATION_CMD_GET_EVIDENCE     0
#define TA_ATTESTATION_CMD_CHECK_ROLLBACK   1
#define TA_ATTESTATION_CMD_GET_PUBLIC_KEY   2

/* Sizes */
#define HASH_SIZE       32
#define NONCE_SIZE      32
#define SIG_SIZE        64
#define DEVICE_ID_SIZE  32
#define PUBKEY_ECC_COORD_SIZE 32
#define PUBKEY_SEC1_SIZE (1 + 2 * PUBKEY_ECC_COORD_SIZE) /* 65 bytes: 0x04 || X || Y */

/*
 * Runtime system state collected in the Normal World
 * and included in signed evidence by the TA.
 */
struct runtime_system_state {
    uint64_t uptime_seconds;
    uint32_t load_1min_x100;
    uint64_t memory_available_kb;
    uint8_t attestation_client_running;
    uint8_t ota_client_running;
    uint8_t reserved[2];
};

/*
 * Signed attestation evidence.
 *
 * runtime_status is derived by the TA from the runtime
 * measurement set. Runtime system state is supplied by
 * Normal World but becomes protected once included in the
 * evidence hashed and signed by the TA.
 */
struct attestation_evidence {
    char     device_id[DEVICE_ID_SIZE];

    uint8_t  firmware_hash[HASH_SIZE];

    uint8_t  boot_status;
    uint8_t  rollback_status;
    uint8_t  patch_level_status;

    uint8_t  runtime_status;
    uint8_t  toctou_flag;

    uint8_t  measurement_set_digest[HASH_SIZE];

    uint32_t security_patch_level;

    struct runtime_system_state runtime_system;
    struct runtime_process_state_set runtime_processes;
    uint8_t  nonce[NONCE_SIZE];
    uint64_t timestamp;

    uint8_t  evidence_hash[HASH_SIZE];
    uint8_t  signature[SIG_SIZE];
    uint32_t signature_len;
};


#endif /* TA_ATTESTATION_H */