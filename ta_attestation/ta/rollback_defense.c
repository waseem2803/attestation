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
    uint32_t stored_version, stored_patch_level;
    struct defense_state st;
    uint32_t t = now_seconds();

    res = read_defense_state(&st);
    if (res != TEE_SUCCESS)
        return res;

    if (st.lockout_until != 0 && t < st.lockout_until) {
        *score_out = st.lockout_until - t;
        return TEE_ERROR_ACCESS_DENIED;
    }
    if (st.lockout_until != 0 && t >= st.lockout_until) {
        st.lockout_until = 0;
    }

    uint32_t elapsed = (t >= st.last_attempt_time) ? (t - st.last_attempt_time) : 0;
    st.decay_score = apply_decay(st.decay_score, elapsed);

    res = read_stored_version(&stored_version);
    if (res != TEE_SUCCESS)
        return res;
    res = read_stored_patch_level(&stored_patch_level);
    if (res != TEE_SUCCESS)
        return res;

    uint32_t added_severity = 0;
    bool version_regressed = (incoming_version < stored_version);
    bool patch_regressed = (incoming_patch_level < stored_patch_level);

    if (version_regressed) {
        uint32_t gap = stored_version - incoming_version;
        added_severity += gap * RBD_VERSION_SEVERITY_WEIGHT;
    }
    if (patch_regressed) {
        uint32_t gap = stored_patch_level - incoming_patch_level;
        added_severity += gap * RBD_PATCH_SEVERITY_WEIGHT;
    }

    if (version_regressed || patch_regressed) {
        st.decay_score += added_severity;
        st.last_attempt_time = t;

        if (st.decay_score >= RBD_LOCKOUT_SCORE_THRESHOLD) {
            uint32_t over_ratio = st.decay_score / RBD_LOCKOUT_SCORE_THRESHOLD;
            st.lockout_until = t + (RBD_BASE_LOCKOUT_SECONDS * over_ratio);

            res = write_defense_state(&st);
            if (res != TEE_SUCCESS)
                return res;

            *score_out = st.decay_score;
            return TEE_ERROR_ACCESS_DENIED;
        }

        res = write_defense_state(&st);
        if (res != TEE_SUCCESS)
            return res;

        *score_out = st.decay_score;
        return TEE_ERROR_SECURITY;
    }

    if (incoming_version > stored_version) {
        res = write_stored_version(incoming_version);
        if (res != TEE_SUCCESS)
            return res;
    }
    if (incoming_patch_level > stored_patch_level) {
        res = write_stored_patch_level(incoming_patch_level);
        if (res != TEE_SUCCESS)
            return res;
    }

    st.last_attempt_time = t;
    res = write_defense_state(&st);
    if (res != TEE_SUCCESS)
        return res;

    *version_status = 1;
    *patch_status = 1;
    *score_out = st.decay_score;
    return TEE_SUCCESS;
}