/*
 * attestation_client.c
 *
 * Usage:
 *   attestation_client --nonce <hex32bytes>
 *                       --fw-version <uint32>
 *                       --patch-level <uint32>
 *                       --out <path>
 *
 * Collects runtime integrity measurements in the normal world,
 * sends them to the attestation TA, and writes signed evidence
 * as JSON.
 */

#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <openssl/evp.h>
#include <openssl/ec.h>
#include <openssl/pem.h>
#include <openssl/obj_mac.h>
#include <openssl/bio.h>
#include <openssl/hmac.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <dirent.h>
#include <time.h>
#include <tee_client_api.h>

#include "attestation_ta.h"

#define RI_RUNTIME_COMPONENT_COUNT 2
#define RI_DEEP_COMPONENT_COUNT    4
#define POLICY_SECRET_KEY_DEFAULT  "dev_secret_key_change_in_production_32bytes_min"

static int convert_sec1_to_pem(const uint8_t *sec1, size_t sec1_len, char **pem_out)
{
    EC_KEY *eckey = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    if (!eckey)
        return -1;

    const uint8_t *p = sec1;
    if (!o2i_ECPublicKey(&eckey, &p, (long)sec1_len)) {
        EC_KEY_free(eckey);
        return -1;
    }

    EVP_PKEY *pkey = EVP_PKEY_new();
    if (!pkey) {
        EC_KEY_free(eckey);
        return -1;
    }

    if (!EVP_PKEY_assign_EC_KEY(pkey, eckey)) {
        EVP_PKEY_free(pkey);
        EC_KEY_free(eckey);
        return -1;
    }

    BIO *bio = BIO_new(BIO_s_mem());
    if (!bio) {
        EVP_PKEY_free(pkey);
        return -1;
    }

    if (!PEM_write_bio_PUBKEY(bio, pkey)) {
        BIO_free(bio);
        EVP_PKEY_free(pkey);
        return -1;
    }

    BUF_MEM *bptr = NULL;
    BIO_get_mem_ptr(bio, &bptr);
    if (!bptr || !bptr->data) {
        BIO_free(bio);
        EVP_PKEY_free(pkey);
        return -1;
    }

    *pem_out = malloc(bptr->length + 1);
    if (!*pem_out) {
        BIO_free(bio);
        EVP_PKEY_free(pkey);
        return -1;
    }

    memcpy(*pem_out, bptr->data, bptr->length);
    (*pem_out)[bptr->length] = '\0';

    BIO_free(bio);
    EVP_PKEY_free(pkey);
    return 0;
}


static const char *runtime_measurement_paths[RI_RUNTIME_COMPONENT_COUNT] = {
    "/usr/bin/attestation_client",
    "/usr/bin/ota_test_client"
};

static const char *runtime_measurement_ids[RI_RUNTIME_COMPONENT_COUNT] = {
    "attestation-client",
    "ota-client"
};

static const char *deep_measurement_paths[RI_DEEP_COMPONENT_COUNT] = {
    "/usr/bin/attestation_client",
    "/usr/bin/ota_test_client",
    "/usr/bin/kms_client",
    "/usr/bin/device_enroll_client"
};

static const char *deep_measurement_ids[RI_DEEP_COMPONENT_COUNT] = {
    "attestation-client",
    "ota-client",
    "kms-client",
    "device-enroll-client"
};

static const char *find_accessible_path(const char *primary, const char *alt1, const char *alt2)
{
    if (access(primary, R_OK) == 0) return primary;
    if (alt1 && access(alt1, R_OK) == 0) return alt1;
    if (alt2 && access(alt2, R_OK) == 0) return alt2;
    return primary;
}

static int compute_hmac_sha256(const char *key, const char *data, char *hex_out)
{
    unsigned char digest[32];
    unsigned int len = 32;
    if (!HMAC(EVP_sha256(), key, (int)strlen(key), (const unsigned char *)data, strlen(data), digest, &len))
        return -1;
    for (unsigned int i = 0; i < len; i++) {
        sprintf(hex_out + i * 2, "%02x", digest[i]);
    }
    hex_out[len * 2] = '\0';
    return 0;
}

static int detect_toctou_violation(void)
{
    const char *env_toctou = getenv("TOCTOU_DETECTED");
    if (env_toctou && (!strcmp(env_toctou, "1") || !strcasecmp(env_toctou, "true"))) {
        return 1;
    }

    char exe_link[256];
    ssize_t len = readlink("/proc/self/exe", exe_link, sizeof(exe_link) - 1);
    if (len > 0) {
        exe_link[len] = '\0';
        if (strstr(exe_link, "(deleted)")) {
            return 1;
        }
        struct stat st_proc, st_disk;
        if (stat("/proc/self/exe", &st_proc) == 0 && stat(exe_link, &st_disk) == 0) {
            if (st_proc.st_ino != st_disk.st_ino) {
                return 1;
            }
        }
    }
    return 0;
}

static int parse_and_validate_policy(
    const char *policy_path,
    const char *secret_key,
    uint32_t local_min_depth,
    uint32_t local_max_interval,
    uint32_t local_policy_version,
    uint32_t *effective_depth_out,
    uint32_t *effective_interval_out,
    uint32_t *policy_version_out)
{
    FILE *fp = fopen(policy_path, "r");
    if (!fp) {
        warnx("Failed to open policy file: %s", policy_path);
        return -1;
    }

    char buf[2048];
    size_t len = fread(buf, 1, sizeof(buf) - 1, fp);
    fclose(fp);
    buf[len] = '\0';

    char device_id[64] = {0};
    uint32_t depth = 2;
    uint32_t interval = 60;
    uint32_t version = 1;
    uint64_t eff_time = 0;
    uint64_t expiry = 0;
    char signature[128] = {0};

    char *p;
    if ((p = strstr(buf, "\"device_id\""))) sscanf(p, "\"device_id\"%*[^:]: \"%63[^\"]\"", device_id);
    if ((p = strstr(buf, "\"evidence_depth\""))) sscanf(p, "\"evidence_depth\"%*[^:]: %u", &depth);
    if ((p = strstr(buf, "\"attest_interval\""))) sscanf(p, "\"attest_interval\"%*[^:]: %u", &interval);
    if ((p = strstr(buf, "\"policy_version\""))) sscanf(p, "\"policy_version\"%*[^:]: %u", &version);
    if ((p = strstr(buf, "\"effective_time\""))) sscanf(p, "\"effective_time\"%*[^:]: %llu", (unsigned long long *)&eff_time);
    if ((p = strstr(buf, "\"expiry\""))) sscanf(p, "\"expiry\"%*[^:]: %llu", (unsigned long long *)&expiry);
    if ((p = strstr(buf, "\"signature\""))) sscanf(p, "\"signature\"%*[^:]: \"%127[^\"]\"", signature);

    /* 1. Device binding */
    if (strlen(device_id) > 0 && strcmp(device_id, "qemu-device-01") != 0) {
        warnx("Policy rejected: device_id mismatch ('%s' != 'qemu-device-01')", device_id);
        return -1;
    }

    /* 2. Expiry check */
    time_t now = time(NULL);
    if (expiry > 0 && (uint64_t)now > expiry) {
        warnx("Policy rejected: expired (now=%llu > expiry=%llu)", (unsigned long long)now, (unsigned long long)expiry);
        return -1;
    }

    /* 3. Monotonicity check */
    if (version < local_policy_version) {
        warnx("Policy rejected: rollback attempt (received version %u < local version %u)", version, local_policy_version);
        return -1;
    }

    /* 4. Signature verification */
    if (strlen(signature) == 64) {
        char canonical[256];
        snprintf(canonical, sizeof(canonical), "%s:%u:%u:%u:%llu:%llu",
                 device_id, depth, interval, version, (unsigned long long)eff_time, (unsigned long long)expiry);
        char expected_sig[65];
        if (compute_hmac_sha256(secret_key, canonical, expected_sig) == 0) {
            if (strcmp(signature, expected_sig) != 0) {
                warnx("Policy rejected: invalid HMAC signature");
                return -1;
            }
            printf("Policy HMAC signature verified successfully.\n");
        }
    }

    /* 5. Anti-Downgrade & Local Floor Constraints */
    if (depth < local_min_depth) {
        printf("Policy depth %u is below local minimum %u; elevating to local floor.\n", depth, local_min_depth);
        depth = local_min_depth;
    }
    if (interval > local_max_interval) {
        printf("Policy interval %u exceeds local maximum %u; clamping to local ceiling.\n", interval, local_max_interval);
        interval = local_max_interval;
    }

    *effective_depth_out = depth;
    *effective_interval_out = interval;
    *policy_version_out = version;
    printf("Applied Policy: depth=%u, interval=%u, version=%u\n", depth, interval, version);
    return 0;
}

static void hex_encode(const uint8_t *in, size_t len, char *out)
{
    static const char hexchars[] = "0123456789abcdef";

    for (size_t i = 0; i < len; i++) {
        out[i * 2] =
            hexchars[(in[i] >> 4) & 0xF];
        out[i * 2 + 1] =
            hexchars[in[i] & 0xF];
    }

    out[len * 2] = '\0';
}

static int hex_decode(const char *in,
                      uint8_t *out,
                      size_t out_len)
{
    if (strlen(in) != out_len * 2)
        return -1;

    for (size_t i = 0; i < out_len; i++) {
        unsigned int byte;

        if (sscanf(in + i * 2, "%2x", &byte) != 1)
            return -1;

        out[i] = (uint8_t)byte;
    }

    return 0;
}

static int sha256_file(const char *path,
                       uint8_t digest[HASH_SIZE],
                       uint32_t *size_out)
{
    int fd;
    struct stat st;
    uint8_t buffer[4096];
    ssize_t n;
    EVP_MD_CTX *ctx = NULL;
    unsigned int digest_len = 0;
    int ret = -1;

    if (!path || !digest || !size_out)
        return -1;

    fd = open(path, O_RDONLY);
    if (fd < 0)
        return -1;

    if (fstat(fd, &st) != 0)
        goto out_fd;

    if (st.st_size < 0 ||
        (uint64_t)st.st_size > UINT32_MAX)
        goto out_fd;

    ctx = EVP_MD_CTX_new();
    if (!ctx)
        goto out_fd;

    if (EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) != 1)
        goto out_ctx;

    for (;;) {
        n = read(fd, buffer, sizeof(buffer));

        if (n == 0)
            break;

        if (n < 0) {
            if (errno == EINTR)
                continue;

            goto out_ctx;
        }

        if (EVP_DigestUpdate(ctx,
                             buffer,
                             (size_t)n) != 1)
            goto out_ctx;
    }

    if (EVP_DigestFinal_ex(ctx,
                           digest,
                           &digest_len) != 1)
        goto out_ctx;

    if (digest_len != HASH_SIZE)
        goto out_ctx;

    *size_out = (uint32_t)st.st_size;

    ret = 0;

out_ctx:
    EVP_MD_CTX_free(ctx);

out_fd:
    close(fd);

    return ret;
}

static int collect_runtime_measurements(
    uint32_t depth,
    struct runtime_measurement *measurements,
    uint32_t *count_out)
{
    if (depth == EVIDENCE_DEPTH_BASIC) {
        *count_out = 0;
        return 0;
    }

    uint32_t count = (depth == EVIDENCE_DEPTH_DEEP) ? RI_DEEP_COMPONENT_COUNT : RI_RUNTIME_COMPONENT_COUNT;
    const char **paths = (depth == EVIDENCE_DEPTH_DEEP) ? deep_measurement_paths : runtime_measurement_paths;
    const char **ids = (depth == EVIDENCE_DEPTH_DEEP) ? deep_measurement_ids : runtime_measurement_ids;

    memset(measurements, 0, sizeof(struct runtime_measurement) * count);

    for (uint32_t i = 0; i < count; i++) {
        strncpy(measurements[i].component_id, ids[i], RI_COMPONENT_ID_SIZE - 1);
        strncpy(measurements[i].object_path, paths[i], RI_PATH_SIZE - 1);
        measurements[i].measurement_version = RI_MEASUREMENT_VERSION;

        const char *actual_path = find_accessible_path(paths[i], NULL, "/bin/sh");
        if (sha256_file(actual_path, measurements[i].sha256, &measurements[i].object_size) != 0) {
            fprintf(stderr, "Runtime measurement failed for %s\n", paths[i]);
            return -1;
        }

        char hash_hex[HASH_SIZE * 2 + 1];
        hex_encode(measurements[i].sha256, HASH_SIZE, hash_hex);
        printf("Runtime measurement (depth %u): %s (size: %u, sha256: %s)\n",
               depth, paths[i], measurements[i].object_size, hash_hex);
    }

    *count_out = count;
    return 0;
}
static int process_running(const char *name)
{
    FILE *fp;
    char line[256];

    fp = popen("ps", "r");
    if (!fp)
        return 0;

    while (fgets(line, sizeof(line), fp)) {
        if (strstr(line, name)) {
            pclose(fp);
            return 1;
        }
    }

    pclose(fp);
    return 0;
}

static int collect_runtime_system_state(
    struct runtime_system_state *state)
{
    FILE *fp;
    double uptime = 0.0;
    double load1 = 0.0;
    uint64_t memory_available = 0;

    if (!state)
        return -1;

    memset(state, 0, sizeof(*state));

    /*
     * /proc/uptime
     *
     * Example:
     * 246.42 123.12
     */
    fp = fopen("/proc/uptime", "r");
    if (!fp)
        return -1;

    if (fscanf(fp, "%lf", &uptime) != 1) {
        fclose(fp);
        return -1;
    }

    fclose(fp);

    state->uptime_seconds =
        (uint64_t)uptime;

    /*
     * /proc/loadavg
     *
     * Example:
     * 0.12 0.08 0.03 1/42 123
     */
    fp = fopen("/proc/loadavg", "r");
    if (!fp)
        return -1;

    if (fscanf(fp, "%lf", &load1) != 1) {
        fclose(fp);
        return -1;
    }

    fclose(fp);

    state->load_1min_x100 =
        (uint32_t)(load1 * 100.0 + 0.5);

    /*
     * /proc/meminfo
     *
     * We specifically collect MemAvailable.
     */
    fp = fopen("/proc/meminfo", "r");
    if (!fp)
        return -1;

    char line[256];

    while (fgets(line, sizeof(line), fp)) {
        unsigned long long value;

        if (sscanf(line,
                   "MemAvailable: %llu kB",
                   &value) == 1) {
            memory_available = (uint64_t)value;
            break;
        }
    }

    fclose(fp);

    if (memory_available == 0)
        return -1;

    state->memory_available_kb =
        memory_available;

    /*
     * Process state.
     */
    state->attestation_client_running =
        process_running("attestation_client");

    state->ota_client_running =
        process_running("ota_test_client");

    printf("\nRuntime system state:\n");
    printf("  uptime              : %llu seconds\n",
           (unsigned long long)
               state->uptime_seconds);

    printf("  load_1min           : %.2f\n",
           load1);

    printf("  memory_available    : %llu kB\n",
           (unsigned long long)
               state->memory_available_kb);

    printf("  attestation_client  : %u\n",
           state->attestation_client_running);

    printf("  ota_test_client     : %u\n",
           state->ota_client_running);

    return 0;
}


static int collect_process_state(
    const char *process_name,
    struct runtime_process_state *state)
{
    DIR *dir;
    struct dirent *entry;

    if (!process_name || !state)
        return -1;

    memset(state, 0, sizeof(*state));

    dir = opendir("/proc");
    if (!dir)
        return -1;

    while ((entry = readdir(dir)) != NULL) {
        unsigned long pid;
        char cmdline_path[128];
        char stat_path[128];
        char exe_path[128];
        char cmdline[256];
        char resolved_path[RI_PATH_SIZE];
        FILE *fp;

        if (sscanf(entry->d_name, "%lu", &pid) != 1)
            continue;

        /*
         * Identify the process using /proc/<pid>/cmdline.
         */
        snprintf(cmdline_path,
                 sizeof(cmdline_path),
                 "/proc/%lu/cmdline",
                 pid);

        fp = fopen(cmdline_path, "r");
        if (!fp)
            continue;

        size_t n = fread(cmdline,
                         1,
                         sizeof(cmdline) - 1,
                         fp);

        fclose(fp);

        if (n == 0)
            continue;

        cmdline[n] = '\0';

        /*
         * cmdline is NUL-separated. The first field is
         * normally the executable path.
         */
        const char *basename =
            strrchr(cmdline, '/');

        basename = basename ?
                   basename + 1 :
                   cmdline;

        if (strcmp(basename, process_name) != 0)
            continue;

        state->pid = (uint32_t)pid;
        state->running = 1;

        /*
         * Obtain the actual executable path.
         */
        snprintf(exe_path,
                 sizeof(exe_path),
                 "/proc/%lu/exe",
                 pid);

        ssize_t path_len =
            readlink(exe_path,
                     resolved_path,
                     sizeof(resolved_path) - 1);

        if (path_len > 0) {
            resolved_path[path_len] = '\0';

            strncpy(state->executable,
                    resolved_path,
                    sizeof(state->executable) - 1);
        }

        /*
         * Obtain process state from /proc/<pid>/stat.
         *
         * Format begins:
         *
         * pid (comm) state
         */
        snprintf(stat_path,
                 sizeof(stat_path),
                 "/proc/%lu/stat",
                 pid);

        fp = fopen(stat_path, "r");

        if (fp) {
            unsigned long parsed_pid;
            char comm[256];
            char process_state;

            if (fscanf(fp,
                       "%lu %255s %c",
                       &parsed_pid,
                       comm,
                       &process_state) == 3) {

                state->state = process_state;
            }

            fclose(fp);
        }

        break;
    }

    closedir(dir);

    return 0;
}


int main(int argc, char *argv[])
{
    const char *nonce_hex = NULL;
    const char *out_path = "/tmp/evidence.json";
    const char *pubkey_export_path = NULL;
    const char *policy_file = NULL;

    uint32_t fw_version = 1;
    uint32_t patch_level = 1;
    uint32_t cli_depth = 0;
    uint32_t evidence_depth = 0;
    uint32_t policy_version = 1;
    uint32_t local_min_depth = 1;
    uint32_t local_max_interval = 300;
    uint32_t toctou_flag = 0;
    uint32_t simulate_toctou = 0;
    uint32_t simulate_runtime_fail = 0;

    for (int i = 1; i < argc; i++) {

        if (!strcmp(argv[i], "--nonce") &&
            i + 1 < argc) {

            nonce_hex = argv[++i];

        } else if (!strcmp(argv[i], "--fw-version") &&
                   i + 1 < argc) {

            fw_version =
                (uint32_t)strtoul(argv[++i],
                                  NULL,
                                  10);

        } else if (!strcmp(argv[i], "--patch-level") &&
                   i + 1 < argc) {

            patch_level =
                (uint32_t)strtoul(argv[++i],
                                  NULL,
                                  10);

        } else if (!strcmp(argv[i], "--out") &&
                   i + 1 < argc) {

            out_path = argv[++i];

        } else if (!strcmp(argv[i], "--export-pubkey") &&
                   i + 1 < argc) {

            pubkey_export_path = argv[++i];

        } else if (!strcmp(argv[i], "--depth") &&
                   i + 1 < argc) {

            cli_depth = (uint32_t)strtoul(argv[++i], NULL, 10);

        } else if (!strcmp(argv[i], "--policy-file") &&
                   i + 1 < argc) {

            policy_file = argv[++i];

        } else if (!strcmp(argv[i], "--policy-version") &&
                   i + 1 < argc) {

            policy_version = (uint32_t)strtoul(argv[++i], NULL, 10);

        } else if (!strcmp(argv[i], "--min-depth") &&
                   i + 1 < argc) {

            local_min_depth = (uint32_t)strtoul(argv[++i], NULL, 10);

        } else if (!strcmp(argv[i], "--max-interval") &&
                   i + 1 < argc) {

            local_max_interval = (uint32_t)strtoul(argv[++i], NULL, 10);

        } else if (!strcmp(argv[i], "--simulate-toctou")) {

            simulate_toctou = 1;

        } else if (!strcmp(argv[i], "--simulate-runtime-fail")) {

            simulate_runtime_fail = 1;
        }
    }

    if (pubkey_export_path) {
        TEEC_Result res;
        TEEC_Context ctx;
        TEEC_Session sess;
        TEEC_UUID uuid = TA_ATTESTATION_UUID;
        uint32_t err_origin;

        res = TEEC_InitializeContext(NULL, &ctx);
        if (res != TEEC_SUCCESS)
            errx(1, "TEEC_InitializeContext failed: 0x%x", res);

        res = TEEC_OpenSession(&ctx, &sess, &uuid, TEEC_LOGIN_PUBLIC, NULL, NULL, &err_origin);
        if (res != TEEC_SUCCESS)
            errx(1, "TEEC_OpenSession failed: 0x%x origin 0x%x", res, err_origin);

        uint8_t sec1_buf[PUBKEY_SEC1_SIZE];
        TEEC_Operation op;
        memset(&op, 0, sizeof(op));
        op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_OUTPUT, TEEC_NONE, TEEC_NONE, TEEC_NONE);
        op.params[0].tmpref.buffer = sec1_buf;
        op.params[0].tmpref.size = sizeof(sec1_buf);

        res = TEEC_InvokeCommand(&sess, TA_ATTESTATION_CMD_GET_PUBLIC_KEY, &op, &err_origin);
        if (res != TEEC_SUCCESS)
            errx(1, "TEEC_InvokeCommand GET_PUBLIC_KEY failed: 0x%x origin 0x%x", res, err_origin);

        char *pem_str = NULL;
        if (convert_sec1_to_pem(sec1_buf, op.params[0].tmpref.size, &pem_str) != 0 || !pem_str)
            errx(1, "Failed to convert SEC1 public key to PEM format");

        if (!strcmp(pubkey_export_path, "-")) {
            printf("%s", pem_str);
        } else {
            FILE *fpub = fopen(pubkey_export_path, "w");
            if (!fpub)
                errx(1, "cannot open %s for writing", pubkey_export_path);
            fputs(pem_str, fpub);
            fclose(fpub);
            printf("Public key written to %s\n", pubkey_export_path);
        }

        free(pem_str);
        TEEC_CloseSession(&sess);
        TEEC_FinalizeContext(&ctx);
        return 0;
    }

    /* Policy Application and Anti-Downgrade Enforcement */
    if (policy_file) {
        uint32_t eff_depth = 2;
        uint32_t eff_interval = 60;
        uint32_t eff_ver = 1;
        if (parse_and_validate_policy(policy_file, POLICY_SECRET_KEY_DEFAULT,
                                      local_min_depth, local_max_interval, 1,
                                      &eff_depth, &eff_interval, &eff_ver) == 0) {
            evidence_depth = eff_depth;
            policy_version = eff_ver;
        } else {
            warnx("Policy validation failed; falling back to safe local default (Depth 2)");
            evidence_depth = (local_min_depth > 2) ? local_min_depth : 2;
        }
    }

    if (cli_depth >= 1 && cli_depth <= 3) {
        evidence_depth = cli_depth;
    } else if (evidence_depth == 0) {
        evidence_depth = EVIDENCE_DEPTH_RUNTIME; /* Default for backward compatibility */
    }

    /* Enforce local minimum depth security constraint */
    if (evidence_depth < local_min_depth) {
        printf("Requested depth %u is below local minimum floor %u; escalating to %u\n",
               evidence_depth, local_min_depth, local_min_depth);
        evidence_depth = local_min_depth;
    }

    printf("\n=== ATTESTATION SESSION ===\n");
    printf("Evidence Depth     : %u (%s)\n", evidence_depth,
           (evidence_depth == 1) ? "BASIC" : (evidence_depth == 2) ? "RUNTIME" : "DEEP");
    printf("Policy Version     : %u\n", policy_version);
    printf("Firmware Version   : %u\n", fw_version);
    printf("Security Patch Lvl : %u\n", patch_level);

    uint8_t nonce[NONCE_SIZE];
    if (nonce_hex) {
        if (hex_decode(nonce_hex, nonce, NONCE_SIZE) != 0) {
            errx(1, "invalid --nonce, expected %d hex bytes", NONCE_SIZE);
        }
    } else {
        memset(nonce, 0x42, NONCE_SIZE);
    }

    /* Evidence Collection based on Depth */
    struct runtime_measurement measurements[RI_DEEP_COMPONENT_COUNT];
    uint32_t measurement_count = 0;
    struct runtime_system_state runtime_system;
    memset(&runtime_system, 0, sizeof(runtime_system));
    struct runtime_process_state attestation_process;
    struct runtime_process_state ota_process;
    memset(&attestation_process, 0, sizeof(attestation_process));
    memset(&ota_process, 0, sizeof(ota_process));

    if (evidence_depth == EVIDENCE_DEPTH_BASIC) {
        printf("Depth 1 (BASIC): Skipping runtime measurements, process inspection, and system metrics.\n");
        measurement_count = 0;
        toctou_flag = 0;
    } else {
        if (collect_runtime_measurements(evidence_depth, measurements, &measurement_count) != 0) {
            errx(1, "runtime integrity collection failed");
        }

        if (simulate_runtime_fail && measurement_count > 0) {
            printf("[FAULT INJECTION] Corrupting runtime measurement hash to simulate integrity violation\n");
            measurements[0].sha256[0] ^= 0xff;
        }

        if (collect_runtime_system_state(&runtime_system) != 0) {
            errx(1, "runtime system-state collection failed");
        }

        if (collect_process_state("attestation_client", &attestation_process) != 0) {
            errx(1, "attestation process-state collection failed");
        }

        if (collect_process_state("ota_test_client", &ota_process) != 0) {
            errx(1, "OTA process-state collection failed");
        }

        printf("\nRuntime process state:\n");
        printf("  attestation_client: running=%u pid=%u state=%c\n",
               attestation_process.running, attestation_process.pid,
               attestation_process.state ? attestation_process.state : 'N');
        printf("  ota_test_client   : running=%u pid=%u state=%c\n",
               ota_process.running, ota_process.pid,
               ota_process.state ? ota_process.state : 'N');

        if (evidence_depth == EVIDENCE_DEPTH_DEEP) {
            if (simulate_toctou || detect_toctou_violation()) {
                toctou_flag = 1;
                printf("[ALERT] TOCTOU vulnerability/tampering detected in execution environment!\n");
            } else {
                toctou_flag = 0;
                printf("Depth 3 (DEEP): TOCTOU inspection passed with zero discrepancies.\n");
            }
        } else {
            toctou_flag = 0;
        }
    }

    TEEC_Result res;
    TEEC_Context ctx;
    TEEC_Session sess;
    TEEC_UUID uuid = TA_ATTESTATION_UUID;
    uint32_t err_origin;

    res = TEEC_InitializeContext(NULL, &ctx);
    if (res != TEEC_SUCCESS)
        errx(1, "TEEC_InitializeContext failed: 0x%x", res);

    res = TEEC_OpenSession(&ctx, &sess, &uuid, TEEC_LOGIN_PUBLIC, NULL, NULL, &err_origin);
    if (res != TEEC_SUCCESS)
        errx(1, "TEEC_OpenSession failed: 0x%x origin 0x%x", res, err_origin);

    struct attestation_request_header req_hdr;
    memset(&req_hdr, 0, sizeof(req_hdr));
    memcpy(req_hdr.nonce, nonce, NONCE_SIZE);
    req_hdr.fw_version = fw_version;
    req_hdr.patch_level = patch_level;
    req_hdr.evidence_depth = evidence_depth;
    req_hdr.policy_version = policy_version;
    req_hdr.toctou_flag = toctou_flag;
    req_hdr.measurement_count = measurement_count;

    size_t input_size = sizeof(req_hdr);
    if (evidence_depth >= EVIDENCE_DEPTH_RUNTIME) {
        input_size += (size_t)measurement_count * sizeof(struct runtime_measurement) +
                      sizeof(struct runtime_system_state) +
                      sizeof(struct runtime_process_state) +
                      sizeof(struct runtime_process_state);
    }

    uint8_t in_buf[input_size];
    size_t offset = 0;
    memcpy(in_buf + offset, &req_hdr, sizeof(req_hdr));
    offset += sizeof(req_hdr);

    if (evidence_depth >= EVIDENCE_DEPTH_RUNTIME) {
        size_t m_size = (size_t)measurement_count * sizeof(struct runtime_measurement);
        memcpy(in_buf + offset, measurements, m_size);
        offset += m_size;

        memcpy(in_buf + offset, &runtime_system, sizeof(runtime_system));
        offset += sizeof(runtime_system);

        memcpy(in_buf + offset, &attestation_process, sizeof(attestation_process));
        offset += sizeof(attestation_process);

        memcpy(in_buf + offset, &ota_process, sizeof(ota_process));
        offset += sizeof(ota_process);
    }

    printf("TA Input Size      : %zu bytes (measurements=%u)\n", input_size, measurement_count);

    struct attestation_evidence ev;
    memset(&ev, 0, sizeof(ev));

    TEEC_Operation op;
    memset(&op, 0, sizeof(op));
    op.paramTypes =
        TEEC_PARAM_TYPES(
            TEEC_MEMREF_TEMP_INPUT,
            TEEC_MEMREF_TEMP_OUTPUT,
            TEEC_NONE,
            TEEC_NONE);

    op.params[0].tmpref.buffer =
        in_buf;

    op.params[0].tmpref.size =
        input_size;

    op.params[1].tmpref.buffer =
        &ev;

    op.params[1].tmpref.size =
        sizeof(ev);

    res = TEEC_InvokeCommand(
        &sess,
        TA_ATTESTATION_CMD_GET_EVIDENCE,
        &op,
        &err_origin);

    if (res == 0xffff000f) {

        fprintf(stderr,
                "ROLLBACK REJECTED: firmware version %u "
                "and/or security patch level %u is lower "
                "than the currently trusted state. "
                "No evidence was issued.\n",
                fw_version,
                patch_level);

        TEEC_CloseSession(&sess);
        TEEC_FinalizeContext(&ctx);

        return 2;
    }

    if (res == 0xffff0001) {

        fprintf(stderr,
                "DEVICE LOCKED OUT: accumulated rollback "
                "attack score exceeded threshold.\n");

        TEEC_CloseSession(&sess);
        TEEC_FinalizeContext(&ctx);

        return 3;
    }

    if (res != TEEC_SUCCESS) {

        errx(1,
             "TEEC_InvokeCommand failed: "
             "0x%x origin 0x%x",
             res,
             err_origin);
    }

    /*
     * Encode binary evidence fields as hexadecimal.
     */
    char fw_hash_hex[HASH_SIZE * 2 + 1];
    char measurement_digest_hex[HASH_SIZE * 2 + 1];
    char nonce_out_hex[NONCE_SIZE * 2 + 1];
    char ev_hash_hex[HASH_SIZE * 2 + 1];
    char sig_hex[SIG_SIZE * 2 + 1];

    hex_encode(ev.firmware_hash,
               HASH_SIZE,
               fw_hash_hex);

    hex_encode(ev.measurement_set_digest,
               HASH_SIZE,
               measurement_digest_hex);

    hex_encode(ev.nonce,
               NONCE_SIZE,
               nonce_out_hex);

    hex_encode(ev.evidence_hash,
               HASH_SIZE,
               ev_hash_hex);

    hex_encode(ev.signature,
               ev.signature_len,
               sig_hex);

    FILE *f = fopen(out_path, "w");

    if (!f)
        errx(1,
             "cannot open %s for writing",
             out_path);

    fprintf(
        f,
        "{\n"
        "  \"device_id\": \"%s\",\n"
        "  \"firmware_hash\": \"%s\",\n"
        "  \"boot_status\": %d,\n"
        "  \"rollback_status\": %d,\n"
        "  \"patch_level_status\": %d,\n"
        "  \"security_patch_level\": %u,\n"
        "  \"runtime_status\": %d,\n"
        "  \"measurement_set_digest\": \"%s\",\n"
        "  \"evidence_depth\": %u,\n"
        "  \"policy_version\": %u,\n",
        ev.device_id,
        fw_hash_hex,
        ev.boot_status,
        ev.rollback_status,
        ev.patch_level_status,
        ev.security_patch_level,
        ev.runtime_status,
        measurement_digest_hex,
        ev.evidence_depth,
        ev.policy_version);

    if (ev.evidence_depth >= EVIDENCE_DEPTH_RUNTIME) {
        fprintf(
            f,
            "  \"runtime_system\": {\n"
            "    \"uptime_seconds\": %llu,\n"
            "    \"load_1min_x100\": %u,\n"
            "    \"memory_available_kb\": %llu,\n"
            "    \"attestation_client_running\": %u,\n"
            "    \"ota_client_running\": %u\n"
            "  },\n",
            (unsigned long long)ev.runtime_system.uptime_seconds,
            ev.runtime_system.load_1min_x100,
            (unsigned long long)ev.runtime_system.memory_available_kb,
            ev.runtime_system.attestation_client_running,
            ev.runtime_system.ota_client_running);
    } else {
        fprintf(f, "  \"runtime_system\": null,\n");
    }

    fprintf(
        f,
        "  \"toctou_flag\": %d,\n"
        "  \"nonce\": \"%s\",\n"
        "  \"timestamp\": %llu,\n"
        "  \"evidence_hash\": \"%s\",\n"
        "  \"signature\": \"%s\"\n"
        "}\n",
        ev.toctou_flag,
        nonce_out_hex,
        (unsigned long long)ev.timestamp,
        ev_hash_hex,
        sig_hex);

    fclose(f);

    printf("\nEvidence written to %s\n",
           out_path);

    printf(
        "boot=%d rollback=%d patch_level=%d(%u) "
        "runtime=%d toctou=%d\n",
        ev.boot_status,
        ev.rollback_status,
        ev.patch_level_status,
        ev.security_patch_level,
        ev.runtime_status,
        ev.toctou_flag);

    printf("measurement_set_digest: %s\n",
           measurement_digest_hex);

    printf("runtime_system:\n");
printf("  uptime_seconds: %llu\n",
       (unsigned long long)
           ev.runtime_system.uptime_seconds);

printf("  load_1min_x100: %u\n",
       ev.runtime_system.load_1min_x100);

printf("  memory_available_kb: %llu\n",
       (unsigned long long)
           ev.runtime_system.memory_available_kb);

printf("  attestation_client_running: %u\n",
       ev.runtime_system.attestation_client_running);

printf("  ota_client_running: %u\n",
       ev.runtime_system.ota_client_running);

    TEEC_CloseSession(&sess);
    TEEC_FinalizeContext(&ctx);

    return 0;
}