#include <tee_internal_api.h>
#include <tee_internal_api_extensions.h>
#include <string.h>
#include <stdbool.h>
#include "rollback_defense.h"

/* Persistent object IDs (all TEE_STORAGE_PRIVATE, i.e. secure storage
 * backed, surviving reboots). */
static const char ROLLBACK_OBJ_ID[] = "fw_version_counter";
static const char PATCH_LEVEL_OBJ_ID[] = "security_patch_level_counter";
static const char DEFENSE_OBJ_ID[] = "rollback_defense_state";

struct defense_state {
    uint32_t decay_score;
    uint32_t last_attempt_time;
    uint32_t lockout_until; /* 0 = not locked out */
};

/* ---- Stored functional version ---- */

static TEE_Result read_stored_version(uint32_t *version)
{
    TEE_ObjectHandle obj;
    TEE_Result res;
    size_t read_bytes;
    uint32_t read_val = 0;

    res = TEE_OpenPersistentObject(TEE_STORAGE_PRIVATE,
                                    ROLLBACK_OBJ_ID, sizeof(ROLLBACK_OBJ_ID),
                                    TEE_DATA_FLAG_ACCESS_READ, &obj);
    if (res == TEE_ERROR_ITEM_NOT_FOUND) {
        *version = 0; /* first boot, nothing recorded yet */
        return TEE_SUCCESS;
    }
    if (res != TEE_SUCCESS)
        return res;

    res = TEE_ReadObjectData(obj, &read_val, sizeof(read_val), &read_bytes);
    TEE_CloseObject(obj);
    if (res != TEE_SUCCESS || read_bytes != sizeof(read_val))
        return TEE_ERROR_CORRUPT_OBJECT;

    *version = read_val;
    return TEE_SUCCESS;
}

static TEE_Result write_stored_version(uint32_t version)
{
    TEE_ObjectHandle obj;
    TEE_Result res;

    res = TEE_CreatePersistentObject(TEE_STORAGE_PRIVATE,
                                      ROLLBACK_OBJ_ID, sizeof(ROLLBACK_OBJ_ID),
                                      TEE_DATA_FLAG_ACCESS_WRITE |
                                      TEE_DATA_FLAG_OVERWRITE,
                                      TEE_HANDLE_NULL,
                                      &version, sizeof(version),
                                      &obj);
    if (res != TEE_SUCCESS)
        return res;

    TEE_CloseObject(obj);
    return TEE_SUCCESS;
}

/* ---- Stored security patch level ---- */

static TEE_Result read_stored_patch_level(uint32_t *level)
{
    TEE_ObjectHandle obj;
    TEE_Result res;
    size_t read_bytes;
    uint32_t read_val = 0;

    res = TEE_OpenPersistentObject(TEE_STORAGE_PRIVATE,
                                    PATCH_LEVEL_OBJ_ID, sizeof(PATCH_LEVEL_OBJ_ID),
                                    TEE_DATA_FLAG_ACCESS_READ, &obj);
    if (res == TEE_ERROR_ITEM_NOT_FOUND) {
        *level = 0;
        return TEE_SUCCESS;
    }
    if (res != TEE_SUCCESS)
        return res;

    res = TEE_ReadObjectData(obj, &read_val, sizeof(read_val), &read_bytes);
    TEE_CloseObject(obj);
    if (res != TEE_SUCCESS || read_bytes != sizeof(read_val))
        return TEE_ERROR_CORRUPT_OBJECT;

    *level = read_val;
    return TEE_SUCCESS;
}

static TEE_Result write_stored_patch_level(uint32_t level)
{
    TEE_ObjectHandle obj;
    TEE_Result res;

    res = TEE_CreatePersistentObject(TEE_STORAGE_PRIVATE,
                                      PATCH_LEVEL_OBJ_ID, sizeof(PATCH_LEVEL_OBJ_ID),
                                      TEE_DATA_FLAG_ACCESS_WRITE |
                                      TEE_DATA_FLAG_OVERWRITE,
                                      TEE_HANDLE_NULL,
                                      &level, sizeof(level),
                                      &obj);
    if (res != TEE_SUCCESS)
        return res;

    TEE_CloseObject(obj);
    return TEE_SUCCESS;
}

/* ---- Adaptive defense state (decay score + lockout) ---- */

static TEE_Result read_defense_state(struct defense_state *st)
{
    TEE_ObjectHandle obj;
    TEE_Result res;
    size_t read_bytes;

    res = TEE_OpenPersistentObject(TEE_STORAGE_PRIVATE,
                                    DEFENSE_OBJ_ID, sizeof(DEFENSE_OBJ_ID),
                                    TEE_DATA_FLAG_ACCESS_READ, &obj);
    if (res == TEE_ERROR_ITEM_NOT_FOUND) {
        st->decay_score = 0;
        st->last_attempt_time = 0;
        st->lockout_until = 0;
        return TEE_SUCCESS;
    }
    if (res != TEE_SUCCESS)
        return res;

    res = TEE_ReadObjectData(obj, st, sizeof(*st), &read_bytes);
    TEE_CloseObject(obj);
    if (res != TEE_SUCCESS || read_bytes != sizeof(*st))
        return TEE_ERROR_CORRUPT_OBJECT;

    return TEE_SUCCESS;
}

static TEE_Result write_defense_state(const struct defense_state *st)
{
    TEE_ObjectHandle obj;
    TEE_Result res;

    res = TEE_CreatePersistentObject(TEE_STORAGE_PRIVATE,
                                      DEFENSE_OBJ_ID, sizeof(DEFENSE_OBJ_ID),
                                      TEE_DATA_FLAG_ACCESS_WRITE |
                                      TEE_DATA_FLAG_OVERWRITE,
                                      TEE_HANDLE_NULL,
                                      st, sizeof(*st),
                                      &obj);
    if (res != TEE_SUCCESS)
        return res;

    TEE_CloseObject(obj);
    return TEE_SUCCESS;
}

static uint32_t now_seconds(void)
{
    TEE_Time t;
    TEE_GetSystemTime(&t);
    return (uint32_t)t.seconds;
}

/* Integer exponential decay: halve decay_score once for every
 * RBD_HALF_LIFE_SECONDS of elapsed time. Clamped so a very long elapsed
 * time safely collapses to zero rather than undefined-shifting. */
static uint32_t apply_decay(uint32_t score, uint32_t elapsed_seconds)
{
    uint32_t halvings = elapsed_seconds / RBD_HALF_LIFE_SECONDS;
    if (halvings >= 32)
        return 0;
    return score >> halvings;
}

/* ---- Public API ---- */

    TEE_Result rollback_defense_check(uint32_t incoming_version,
                                   uint32_t incoming_patch_level,
                                   uint8_t *version_status,
                                   uint8_t *patch_status,
                                   uint32_t *score_out)
{
    TEE_Result res;
    uint32_t stored_version = 0;
    uint32_t stored_patch_level = 0;
    struct defense_state st;
    uint32_t t = now_seconds();

    /* Initialize outputs */
    if (version_status)
        *version_status = 0;
    if (patch_status)
        *patch_status = 0;
    if (score_out)
        *score_out = 0;

    IMSG("RBD: incoming FW=%u patch=%u",
         incoming_version, incoming_patch_level);

    /* ---------------------------------------------------------
     * Read adaptive defense state
     * --------------------------------------------------------- */
    res = read_defense_state(&st);
    if (res != TEE_SUCCESS) {
        EMSG("RBD: read_defense_state failed: 0x%x", res);
        return res;
    }

    IMSG("RBD: score=%u last_attempt=%u lockout_until=%u",
         st.decay_score,
         st.last_attempt_time,
         st.lockout_until);

    /* ---------------------------------------------------------
     * Check active lockout
     * --------------------------------------------------------- */
    if (st.lockout_until != 0) {
        if (t < st.lockout_until) {
            uint32_t remaining = st.lockout_until - t;

            IMSG("RBD: device locked, %u seconds remaining",
                 remaining);

            if (score_out)
                *score_out = remaining;

            return TEE_ERROR_ACCESS_DENIED;
        }

        IMSG("RBD: lockout expired");

        st.lockout_until = 0;
    }

    /* ---------------------------------------------------------
     * Apply decay
     * --------------------------------------------------------- */
    uint32_t elapsed = 0;

    if (t >= st.last_attempt_time)
        elapsed = t - st.last_attempt_time;

    st.decay_score = apply_decay(st.decay_score, elapsed);

    IMSG("RBD: elapsed=%u decayed_score=%u",
         elapsed, st.decay_score);

    /* ---------------------------------------------------------
     * Read persistent trusted firmware version
     * --------------------------------------------------------- */
    res = read_stored_version(&stored_version);
    if (res != TEE_SUCCESS) {
        EMSG("RBD: read_stored_version failed: 0x%x", res);
        return res;
    }

    /* ---------------------------------------------------------
     * Read persistent security patch level
     * --------------------------------------------------------- */
    res = read_stored_patch_level(&stored_patch_level);
    if (res != TEE_SUCCESS) {
        EMSG("RBD: read_stored_patch_level failed: 0x%x", res);
        return res;
    }

    IMSG("RBD: trusted FW=%u trusted patch=%u",
         stored_version, stored_patch_level);

    /* ---------------------------------------------------------
     * Determine rollback
     * --------------------------------------------------------- */
    bool version_regressed =
        incoming_version < stored_version;

    bool patch_regressed =
        incoming_patch_level < stored_patch_level;

    IMSG("RBD: version_regressed=%d patch_regressed=%d",
         version_regressed,
         patch_regressed);

    /* ---------------------------------------------------------
     * Calculate attack severity
     * --------------------------------------------------------- */
    uint32_t added_severity = 0;

    if (version_regressed) {
        uint32_t gap = stored_version - incoming_version;

        added_severity +=
            gap * RBD_VERSION_SEVERITY_WEIGHT;

        IMSG("RBD: FW rollback gap=%u severity=%u",
             gap,
             gap * RBD_VERSION_SEVERITY_WEIGHT);
    }

    if (patch_regressed) {
        uint32_t gap =
            stored_patch_level - incoming_patch_level;

        added_severity +=
            gap * RBD_PATCH_SEVERITY_WEIGHT;

        IMSG("RBD: patch rollback gap=%u severity=%u",
             gap,
             gap * RBD_PATCH_SEVERITY_WEIGHT);
    }

    /* =========================================================
     * ROLLBACK DETECTED
     * ========================================================= */
    if (version_regressed || patch_regressed) {

        st.decay_score += added_severity;
        st.last_attempt_time = t;

        IMSG("RBD: ROLLBACK DETECTED");
        IMSG("RBD: added severity=%u total score=%u",
             added_severity,
             st.decay_score);

        /* -----------------------------------------------------
         * Adaptive lockout
         * ----------------------------------------------------- */
        if (st.decay_score >= RBD_LOCKOUT_SCORE_THRESHOLD) {

            uint32_t over_ratio =
                st.decay_score /
                RBD_LOCKOUT_SCORE_THRESHOLD;

            if (over_ratio == 0)
                over_ratio = 1;

            st.lockout_until =
                t +
                (RBD_BASE_LOCKOUT_SECONDS * over_ratio);

            IMSG("RBD: LOCKOUT ACTIVATED");
            IMSG("RBD: lockout_until=%u",
                 st.lockout_until);

            res = write_defense_state(&st);

            if (res != TEE_SUCCESS) {
                EMSG("RBD: failed to save lockout state: 0x%x",
                     res);
                return res;
            }

            if (score_out)
                *score_out = st.decay_score;

            IMSG("RBD: returning TEE_ERROR_ACCESS_DENIED");

            return TEE_ERROR_ACCESS_DENIED;
        }

        /* -----------------------------------------------------
         * Save rollback attempt
         * ----------------------------------------------------- */
        res = write_defense_state(&st);

        if (res != TEE_SUCCESS) {
            EMSG("RBD: failed to save rollback state: 0x%x",
                 res);
            return res;
        }

        if (score_out)
            *score_out = st.decay_score;

        IMSG("RBD: returning TEE_ERROR_SECURITY");

        return TEE_ERROR_SECURITY;
    }

    /* =========================================================
     * NO ROLLBACK
     * ========================================================= */

    IMSG("RBD: no rollback detected");

    
        /*
     * Successful policy check.
     *
     * IMPORTANT:
     * Do not update the trusted firmware version or patch level here.
     * The new image has not booted successfully yet.
     */
    st.last_attempt_time = t;

    res = write_defense_state(&st);
    if (res != TEE_SUCCESS) {
        EMSG("RBD: failed to save defense state: 0x%x", res);
        return res;
    }

    if (version_status)
        *version_status = 1;

    if (patch_status)
        *patch_status = 1;

    if (score_out)
        *score_out = st.decay_score;

    IMSG("RBD: ACCEPTED FOR STAGING");

    return TEE_SUCCESS;

}

TEE_Result rollback_defense_commit(uint32_t committed_version,
                                    uint32_t committed_patch_level)
{
    TEE_Result res;
    uint32_t stored_version = 0;
    uint32_t stored_patch_level = 0;

    /*
     * Read the currently trusted state again.
     *
     * This prevents an accidental downgrade even if the caller
     * supplies incorrect values during boot confirmation.
     */
    res = read_stored_version(&stored_version);
    if (res != TEE_SUCCESS) {
        EMSG("RBD: failed to read trusted FW version: 0x%x", res);
        return res;
    }

    res = read_stored_patch_level(&stored_patch_level);
    if (res != TEE_SUCCESS) {
        EMSG("RBD: failed to read trusted patch level: 0x%x", res);
        return res;
    }

    /*
     * Never allow commit() itself to create a rollback.
     */
    if (committed_version < stored_version ||
        committed_patch_level < stored_patch_level) {
        EMSG("RBD: refusing rollback commit: "
             "current FW=%u patch=%u, requested FW=%u patch=%u",
             stored_version,
             stored_patch_level,
             committed_version,
             committed_patch_level);

        return TEE_ERROR_SECURITY;
    }

    /*
     * Commit the firmware version only after successful boot.
     */
    if (committed_version > stored_version) {
        res = write_stored_version(committed_version);
        if (res != TEE_SUCCESS) {
            EMSG("RBD: failed to commit FW version: 0x%x", res);
            return res;
        }
    }

    /*
     * Commit the security patch level only after successful boot.
     */
    if (committed_patch_level > stored_patch_level) {
        res = write_stored_patch_level(committed_patch_level);
        if (res != TEE_SUCCESS) {
            EMSG("RBD: failed to commit patch level: 0x%x", res);
            return res;
        }
    }

    IMSG("RBD: trusted state committed: FW=%u patch=%u",
         committed_version,
         committed_patch_level);

    return TEE_SUCCESS;
}

uint32_t rollback_defense_is_locked_out(void)
{
    struct defense_state st;
    TEE_Result res = read_defense_state(&st);
    if (res != TEE_SUCCESS)
        return 0;

    if (st.lockout_until != 0 && now_seconds() < st.lockout_until)
        return 1;

    return 0;
}