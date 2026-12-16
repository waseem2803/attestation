#ifndef ROLLBACK_DEFENSE_H
#define ROLLBACK_DEFENSE_H

#include <tee_internal_api.h>

/*
 * Adaptive Rollback Defense Module
 * ---------------------------------
 * Enforces monotonicity across TWO independent parameters:
 *   - functional firmware version
 *   - security patch level (SVN)
 *
 * A regression in EITHER parameter is treated as an attack. Rather than
 * a flat counter, attempts are scored with:
 *   - version-gap-weighted severity (larger rollback = higher severity)
 *   - patch-level regressions weighted higher than version regressions
 *     (reintroducing a known-fixed vulnerability is more severe than an
 *     ordinary functional downgrade)
 *   - time-decayed accumulation (integer exponential decay via bit-shift
 *     half-life), so the score fades gradually rather than being wiped
 *     by a single interleaved legitimate call
 *   - adaptive lockout duration, scaling with how far over threshold the
 *     accumulated score is (worse/repeated attack patterns are locked
 *     out proportionally longer, not a fixed ban length)
 *
 * All state (stored version, stored patch level, decay score, last
 * attempt time, lockout expiry) is persisted in OP-TEE secure storage
 * and survives reboots.
 */

#define RBD_HALF_LIFE_SECONDS         30
#define RBD_VERSION_SEVERITY_WEIGHT   10
#define RBD_PATCH_SEVERITY_WEIGHT     25
#define RBD_LOCKOUT_SCORE_THRESHOLD   30
#define RBD_BASE_LOCKOUT_SECONDS      60

/*
 * Evaluate an incoming (version, patch_level) pair against stored state.
 *
 * Return values:
 *   TEE_SUCCESS               -> accepted; *version_status and
 *                                 *patch_status are both set to 1.
 *                                 *score_out reports the current
 *                                 (possibly nonzero, decaying) score.
 *   TEE_ERROR_SECURITY        -> at least one parameter regressed.
 *                                 Hard gate: caller MUST NOT proceed to
 *                                 build/sign evidence for this request.
 *                                 *score_out reports the updated score.
 *   TEE_ERROR_ACCESS_DENIED   -> currently within an active adaptive
 *                                 lockout window. Hard gate: no evidence
 *                                 should be issued regardless of the
 *                                 values presented. *score_out reports
 *                                 the remaining lockout time in seconds.
 *   (other TEE_Result)        -> secure storage I/O failure; propagate
 *                                 to the caller as-is.
 */
TEE_Result rollback_defense_check(
    uint32_t incoming_version,
    uint32_t incoming_patch_level,
    uint8_t *version_status,
    uint8_t *patch_status,
    uint32_t *score_out);

TEE_Result rollback_defense_commit(
    uint32_t committed_version,
    uint32_t committed_patch_level);

uint32_t rollback_defense_is_locked_out(void);
        
#endif /* ROLLBACK_DEFENSE_H */