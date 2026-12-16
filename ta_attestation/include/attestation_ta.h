#ifndef TA_ATTESTATION_H
#define TA_ATTESTATION_H

#include <stdint.h>
#include "runtime_integrity.h"

#define TA_ATTESTATION_UUID \
    { 0x8aaaf200, 0x2450, 0x11e4, \
      { 0xab, 0xe2, 0x00, 0x02, 0xa5, 0xd5, 0xc5, 0x1b } }

/* Commands */
#define TA_ATTESTATION_CMD_GET_EVIDENCE             0
#define TA_ATTESTATION_CMD_CHECK_ROLLBACK           1
#define TA_ATTESTATION_CMD_GET_PUBLIC_KEY           2
#define TA_ATTESTATION_CMD_SCHEDULER_SET_POLICY     3
#define TA_ATTESTATION_CMD_SCHEDULER_GET_POLICY     4
#define TA_ATTESTATION_CMD_SCHEDULER_GET_STATUS     5
#define TA_ATTESTATION_CMD_SCHEDULER_SHOULD_ATTEST  6
#define TA_ATTESTATION_CMD_SCHEDULER_RECORD_ATTESTATION 7
#define TA_ATTESTATION_CMD_SCHEDULER_FORCE_ATTESTATION  8

/* Sizes */
#define HASH_SIZE       32
#define NONCE_SIZE      32
#define SIG_SIZE        64
#define DEVICE_ID_SIZE  32
#define PUBKEY_ECC_COORD_SIZE 32
#define PUBKEY_SEC1_SIZE (1 + 2 * PUBKEY_ECC_COORD_SIZE) /* 65 bytes: 0x04 || X || Y */
#define POLICY_SIG_HEX_SIZE 65
#define POLICY_SECRET_KEY_DEFAULT "dev_secret_key_change_in_production_32bytes_min"

/* Evidence Depth Levels */
#define EVIDENCE_DEPTH_BASIC    1
#define EVIDENCE_DEPTH_RUNTIME  2
#define EVIDENCE_DEPTH_DEEP     3

/*
 * Request header for TA_ATTESTATION_CMD_GET_EVIDENCE
 */
struct attestation_request_header {
    uint8_t  nonce[NONCE_SIZE];
    uint32_t fw_version;
    uint32_t patch_level;
    uint32_t evidence_depth;
    uint32_t policy_version;
    uint32_t toctou_flag;
    uint32_t measurement_count;
};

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
    uint32_t evidence_depth;
    uint32_t policy_version;

    struct runtime_system_state runtime_system;
    struct runtime_process_state_set runtime_processes;
    uint8_t  nonce[NONCE_SIZE];
    uint64_t timestamp;

    uint8_t  evidence_hash[HASH_SIZE];
    uint8_t  signature[SIG_SIZE];
    uint32_t signature_len;
};

/*
 * Structure for TA_ATTESTATION_CMD_SCHEDULER_SET_POLICY
 * and TA_ATTESTATION_CMD_SCHEDULER_GET_POLICY.
 */
struct scheduler_policy {
    char     device_id[DEVICE_ID_SIZE];
    uint32_t evidence_depth;
    uint32_t attest_interval;
    uint32_t policy_version;
    uint32_t effective_time;
    uint32_t expiry;
    char     signature[POLICY_SIG_HEX_SIZE];
};

/*
 * Structure returned by TA_ATTESTATION_CMD_SCHEDULER_GET_STATUS.
 */
struct scheduler_status {
    char     device_id[DEVICE_ID_SIZE];
    uint32_t cycle_count;
    uint32_t last_attest_time;
    uint32_t effective_depth;
    uint32_t effective_interval;
    uint32_t current_policy_version;
    uint32_t force_flag;
    uint32_t is_locked_out;
    uint32_t local_min_depth;
    uint32_t local_max_interval;
};

#endif /* TA_ATTESTATION_H */