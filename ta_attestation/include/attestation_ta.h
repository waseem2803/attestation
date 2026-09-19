#ifndef TA_ATTESTATION_H
#define TA_ATTESTATION_H

/* Generate your own UUID: `uuidgen` on Linux, then replace this */
#define TA_ATTESTATION_UUID \
    { 0x8aaaf200, 0x2450, 0x11e4, \
      { 0xab, 0xe2, 0x00, 0x02, 0xa5, 0xd5, 0xc5, 0x1b} }

/* Commands */
#define TA_ATTESTATION_CMD_GET_EVIDENCE     0
#define TA_ATTESTATION_CMD_CHECK_ROLLBACK   1

/* Sizes */
#define HASH_SIZE       32   /* SHA-256 */
#define NONCE_SIZE      32
#define SIG_SIZE        64   /* ECDSA P-256 raw r||s */
#define DEVICE_ID_SIZE  32

/* Evidence structure shared between TA and CA (packed, fixed layout) */
struct attestation_evidence {
    char     device_id[DEVICE_ID_SIZE];
    uint8_t  firmware_hash[HASH_SIZE];
    uint8_t  boot_status;        /* 1 = VERIFIED, 0 = FAILED */
    uint8_t  rollback_status;    /* 1 = OK, 0 = ROLLBACK_DETECTED (version) */
    uint8_t  patch_level_status; /* 1 = OK, 0 = ROLLBACK_DETECTED (patch level) */
    uint8_t  runtime_status;     /* 1 = OK, 0 = ANOMALY (simulated input) */
    uint8_t  toctou_flag;        /* 0 = consistent, 1 = mismatch (simulated input) */
    uint32_t security_patch_level; /* reported patch level, for verifier visibility */
    uint8_t  nonce[NONCE_SIZE];
    uint64_t timestamp;
    uint8_t  evidence_hash[HASH_SIZE];
    uint8_t  signature[SIG_SIZE];
    uint32_t signature_len;
};

#endif /* TA_ATTESTATION_H */