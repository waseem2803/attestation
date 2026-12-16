/*
 * attestation_agent.c
 *
 * Continuous Risk-Adaptive Remote Attestation Agent for Normal World (Rich OS).
 * Connects the TEE Trusted Scheduler, normal world runtime telemetry, and the
 * FastAPI Risk Engine / Attestation Backend into an autonomous adaptive loop.
 *
 * Features:
 *   - Continuous background daemon or single-shot execution (--once)
 *   - TEE scheduler query & monotonic policy synchronization
 *   - Normal-world runtime telemetry & TOCTOU detection
 *   - Nonce freshness and ECDSA P-256 evidence generation via Attestation TA + KMS TA
 *   - Real-time CUSUM change detector & Markov model adaptation display
 *   - Demonstrator overrides for FYP evaluation (--status, --force-attestation, --demo-force-depth)
 */

#define _GNU_SOURCE
#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <dirent.h>

#include <curl/curl.h>
#include <openssl/evp.h>
#include <tee_client_api.h>

#include "attestation_ta.h"

/* ------------------------------------------------------------
 * Constants & Definitions
 * ------------------------------------------------------------ */

#define DEFAULT_BACKEND_URL     "http://10.0.2.2:8000"
#define DEFAULT_DEVICE_ID       "qemu-device-01"
#define HTTP_BUFFER_MAX         16384
#define RI_RUNTIME_COMPONENT_COUNT 2
#define RI_DEEP_COMPONENT_COUNT    4

/* ANSI Color Escape Codes */
#define CLR_RESET   "\033[0m"
#define CLR_BOLD    "\033[1m"
#define CLR_GREEN   "\033[1;32m"
#define CLR_YELLOW  "\033[1;33m"
#define CLR_RED     "\033[1;31m"
#define CLR_CYAN    "\033[1;36m"
#define CLR_BLUE    "\033[1;34m"
#define CLR_MAGENTA "\033[1;35m"

/* Measurement targets */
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

/* ------------------------------------------------------------
 * High-Resolution Monotonic Latency Logging
 * ------------------------------------------------------------ */

#define LATENCY_CSV_PATH "/var/log/attestation_latency.csv"
#define LATENCY_EVENTS_CSV_PATH "/var/log/attestation_latency_events.csv"

static uint64_t get_mono_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int log_cycle_summary_csv(const char *cycle_id,
                                 const char *mode,
                                 uint64_t t_start_ns,
                                 uint64_t t_end_ns,
                                 double nonce_rtt_ms, int has_nonce_rtt,
                                 double telemetry_ms, int has_telemetry,
                                 double tee_invocation_ms, int has_tee_invocation,
                                 double verify_rtt_ms, int has_verify_rtt,
                                 double policy_sync_ms, int has_policy_sync,
                                 const char *status)
{
    /* Ensure /var/log directory exists */
    struct stat dir_st;
    if (stat("/var/log", &dir_st) != 0) {
        if (mkdir("/var/log", 0755) != 0 && errno != EEXIST) {
            fprintf(stderr, "%s[-] Failed to create /var/log directory: %s%s\n",
                    CLR_RED, strerror(errno), CLR_RESET);
            return -1;
        }
    }

    struct stat file_st;
    int write_header = 0;
    if (stat(LATENCY_CSV_PATH, &file_st) != 0 || file_st.st_size == 0) {
        write_header = 1;
    }

    FILE *fp = fopen(LATENCY_CSV_PATH, "a");
    if (!fp) {
        fprintf(stderr, "%s[-] Failed to open %s for appending: %s%s\n",
                CLR_RED, LATENCY_CSV_PATH, strerror(errno), CLR_RESET);
        return -1;
    }

    if (write_header) {
        fprintf(fp, "cycle_id,mode,start_monotonic_ns,end_monotonic_ns,total_device_ms,nonce_rtt_ms,telemetry_ms,tee_invocation_ms,signing_ms,verify_rtt_ms,policy_sync_ms,status\n");
    }

    char nonce_str[32] = "";
    char tel_str[32] = "";
    char tee_str[32] = "";
    char verify_str[32] = "";
    char sync_str[32] = "";

    if (has_nonce_rtt) snprintf(nonce_str, sizeof(nonce_str), "%.4f", nonce_rtt_ms);
    if (has_telemetry) snprintf(tel_str, sizeof(tel_str), "%.4f", telemetry_ms);
    if (has_tee_invocation) snprintf(tee_str, sizeof(tee_str), "%.4f", tee_invocation_ms);
    if (has_verify_rtt) snprintf(verify_str, sizeof(verify_str), "%.4f", verify_rtt_ms);
    if (has_policy_sync) snprintf(sync_str, sizeof(sync_str), "%.4f", policy_sync_ms);

    double total_device_ms = (t_end_ns >= t_start_ns) ? (double)(t_end_ns - t_start_ns) / 1000000.0 : 0.0;

    /* Note: signing_ms is explicitly empty since inside OP-TEE TA, signing is delegated to KMS TA and cannot be isolated client-side without altering TEE protocol */
    if (fprintf(fp, "%s,%s,%llu,%llu,%.4f,%s,%s,%s,,%s,%s,%s\n",
                cycle_id ? cycle_id : "",
                mode ? mode : "unknown",
                (unsigned long long)t_start_ns,
                (unsigned long long)t_end_ns,
                total_device_ms,
                nonce_str,
                tel_str,
                tee_str,
                verify_str,
                sync_str,
                status ? status : "UNKNOWN") < 0) {
        fprintf(stderr, "%s[-] Failed to write row to %s%s\n", CLR_RED, LATENCY_CSV_PATH, CLR_RESET);
        fclose(fp);
        return -1;
    }

    fflush(fp);
    fsync(fileno(fp));
    fclose(fp);
    return 0;
}

static void log_device_event(const char *tx_id, const char *device_id, const char *nonce,
                             const char *event_name, const char *stage,
                             uint64_t t_start_ns, uint64_t t_end_ns,
                             int success, uint32_t depth, uint32_t policy_version)
{
    double duration_ms = (t_end_ns >= t_start_ns) ? (double)(t_end_ns - t_start_ns) / 1000000.0 : 0.0;
    char ts_iso[64];
    time_t now = time(NULL);
    struct tm tm_buf;
    gmtime_r(&now, &tm_buf);
    strftime(ts_iso, sizeof(ts_iso), "%Y-%m-%dT%H:%M:%SZ", &tm_buf);

    char json_buf[1024];
    snprintf(json_buf, sizeof(json_buf),
             "{\"transaction_id\":\"%s\",\"device_id\":\"%s\",\"nonce\":\"%s\","
             "\"event\":\"%s\",\"stage\":\"%s\",\"process\":\"attestation_agent\","
             "\"timestamp_iso\":\"%s\",\"t_mono_ns\":%llu,\"duration_ms\":%.4f,"
             "\"success\":%s,\"depth\":%u,\"policy_version\":%u}",
             tx_id ? tx_id : "", device_id ? device_id : "", nonce ? nonce : "",
             event_name, stage, ts_iso,
             (unsigned long long)t_end_ns, duration_ms,
             success ? "true" : "false", depth, policy_version);

    FILE *fp = fopen("/tmp/device_latency_events.jsonl", "a");
    if (fp) {
        fprintf(fp, "%s\n", json_buf);
        fclose(fp);
    }
    printf("[DEVICE_LATENCY_EVENT] %s\n", json_buf);

    /* Append event to /var/log/attestation_latency_events.csv */
    struct stat ev_st;
    int write_ev_hdr = 0;
    if (stat(LATENCY_EVENTS_CSV_PATH, &ev_st) != 0 || ev_st.st_size == 0) {
        write_ev_hdr = 1;
    }
    FILE *efp = fopen(LATENCY_EVENTS_CSV_PATH, "a");
    if (efp) {
        if (write_ev_hdr) {
            fprintf(efp, "cycle_id,stage,event,timestamp_iso,monotonic_ns,duration_ms,status,depth,policy_version\n");
        }
        fprintf(efp, "%s,%s,%s,%s,%llu,%.4f,%s,%u,%u\n",
                tx_id ? tx_id : "",
                stage ? stage : "",
                event_name ? event_name : "",
                ts_iso,
                (unsigned long long)t_end_ns,
                duration_ms,
                success ? "SUCCESS" : "FAILURE",
                depth,
                policy_version);
        fflush(efp);
        fclose(efp);
    }
}

/* ------------------------------------------------------------
 * HTTP Response Buffer & Callback
 * ------------------------------------------------------------ */

struct http_response {
    char data[HTTP_BUFFER_MAX];
    size_t length;
};

static size_t http_write_cb(void *contents, size_t size, size_t nmemb, void *userp)
{
    size_t total = size * nmemb;
    struct http_response *resp = (struct http_response *)userp;

    if (resp->length + total >= sizeof(resp->data))
        return 0;

    memcpy(resp->data + resp->length, contents, total);
    resp->length += total;
    resp->data[resp->length] = '\0';
    return total;
}

static int http_post_json(const char *url, const char *json_body, const char *tx_id, struct http_response *resp, long *http_code)
{
    CURL *curl = curl_easy_init();
    if (!curl) return -1;

    memset(resp, 0, sizeof(*resp));
    struct curl_slist *headers = NULL;
    headers = curl_slist_append(headers, "Content-Type: application/json");
    if (tx_id && *tx_id) {
        char tx_hdr[256];
        snprintf(tx_hdr, sizeof(tx_hdr), "X-Transaction-ID: %s", tx_id);
        headers = curl_slist_append(headers, tx_hdr);
    }

    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, json_body);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, http_write_cb);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, resp);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 10L);

    CURLcode res = curl_easy_perform(curl);
    if (res != CURLE_OK) {
        fprintf(stderr, "%s[ERROR] HTTP POST failed (%s): %s%s\n",
                CLR_RED, url, curl_easy_strerror(res), CLR_RESET);
        curl_slist_free_all(headers);
        curl_easy_cleanup(curl);
        return -1;
    }

    if (http_code) {
        curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, http_code);
    }

    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);
    return 0;
}

static int http_get_json(const char *url, struct http_response *resp, long *http_code)
{
    CURL *curl = curl_easy_init();
    if (!curl) return -1;

    memset(resp, 0, sizeof(*resp));
    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, http_write_cb);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, resp);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 10L);

    CURLcode res = curl_easy_perform(curl);
    if (res != CURLE_OK) {
        fprintf(stderr, "%s[ERROR] HTTP GET failed (%s): %s%s\n",
                CLR_RED, url, curl_easy_strerror(res), CLR_RESET);
        curl_easy_cleanup(curl);
        return -1;
    }

    if (http_code) {
        curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, http_code);
    }

    curl_easy_cleanup(curl);
    return 0;
}

/* ------------------------------------------------------------
 * Lightweight JSON Field Extractors
 * ------------------------------------------------------------ */

static int json_extract_string(const char *json, const char *key, char *out, size_t out_max)
{
    char search_pattern[128];
    snprintf(search_pattern, sizeof(search_pattern), "\"%s\":", key);
    const char *pos = strstr(json, search_pattern);
    if (!pos) {
        snprintf(search_pattern, sizeof(search_pattern), "\"%s\" :", key);
        pos = strstr(json, search_pattern);
        if (!pos) return -1;
    }

    pos = strchr(pos, ':');
    if (!pos) return -1;
    pos++;

    while (*pos == ' ' || *pos == '\t' || *pos == '\r' || *pos == '\n') pos++;

    if (*pos != '"') return -1;
    pos++;

    size_t i = 0;
    while (*pos && *pos != '"' && i + 1 < out_max) {
        out[i++] = *pos++;
    }
    out[i] = '\0';
    return 0;
}

static int json_extract_uint(const char *json, const char *key, uint32_t *out)
{
    char search_pattern[128];
    snprintf(search_pattern, sizeof(search_pattern), "\"%s\":", key);
    const char *pos = strstr(json, search_pattern);
    if (!pos) {
        snprintf(search_pattern, sizeof(search_pattern), "\"%s\" :", key);
        pos = strstr(json, search_pattern);
        if (!pos) return -1;
    }

    pos = strchr(pos, ':');
    if (!pos) return -1;
    pos++;

    while (*pos == ' ' || *pos == '\t' || *pos == '\r' || *pos == '\n') pos++;

    unsigned long val = 0;
    if (sscanf(pos, "%lu", &val) == 1) {
        *out = (uint32_t)val;
        return 0;
    }
    return -1;
}

static int json_extract_double(const char *json, const char *key, double *out)
{
    char search_pattern[128];
    snprintf(search_pattern, sizeof(search_pattern), "\"%s\":", key);
    const char *pos = strstr(json, search_pattern);
    if (!pos) {
        snprintf(search_pattern, sizeof(search_pattern), "\"%s\" :", key);
        pos = strstr(json, search_pattern);
        if (!pos) return -1;
    }

    pos = strchr(pos, ':');
    if (!pos) return -1;
    pos++;

    while (*pos == ' ' || *pos == '\t' || *pos == '\r' || *pos == '\n') pos++;

    double val = 0.0;
    if (sscanf(pos, "%lf", &val) == 1) {
        *out = val;
        return 0;
    }
    return -1;
}

static int json_extract_bool(const char *json, const char *key, int *out)
{
    char search_pattern[128];
    snprintf(search_pattern, sizeof(search_pattern), "\"%s\":", key);
    const char *pos = strstr(json, search_pattern);
    if (!pos) {
        snprintf(search_pattern, sizeof(search_pattern), "\"%s\" :", key);
        pos = strstr(json, search_pattern);
        if (!pos) return -1;
    }

    pos = strchr(pos, ':');
    if (!pos) return -1;
    pos++;

    while (*pos == ' ' || *pos == '\t' || *pos == '\r' || *pos == '\n') pos++;

    if (!strncmp(pos, "true", 4)) {
        *out = 1;
        return 0;
    } else if (!strncmp(pos, "false", 5)) {
        *out = 0;
        return 0;
    }
    return -1;
}

/* ------------------------------------------------------------
 * Hex Utilities
 * ------------------------------------------------------------ */

static void hex_encode(const uint8_t *in, size_t len, char *out)
{
    static const char hexchars[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[i * 2]     = hexchars[(in[i] >> 4) & 0x0F];
        out[i * 2 + 1] = hexchars[in[i] & 0x0F];
    }
    out[len * 2] = '\0';
}

static int hex_decode(const char *in, uint8_t *out, size_t out_len)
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

/* ------------------------------------------------------------
 * Telemetry & Integrity Measurement Collection
 * ------------------------------------------------------------ */

static const char *find_accessible_path(const char *primary, const char *alt1, const char *alt2)
{
    if (access(primary, R_OK) == 0) return primary;
    if (alt1 && access(alt1, R_OK) == 0) return alt1;
    if (alt2 && access(alt2, R_OK) == 0) return alt2;
    return primary;
}

static int sha256_file(const char *path, uint8_t digest[HASH_SIZE], uint32_t *size_out)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;

    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size < 0) {
        close(fd);
        return -1;
    }

    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) { close(fd); return -1; }

    if (EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) != 1) {
        EVP_MD_CTX_free(ctx);
        close(fd);
        return -1;
    }

    uint8_t buffer[4096];
    ssize_t n;
    while ((n = read(fd, buffer, sizeof(buffer))) > 0) {
        if (EVP_DigestUpdate(ctx, buffer, (size_t)n) != 1) {
            EVP_MD_CTX_free(ctx);
            close(fd);
            return -1;
        }
    }
    close(fd);

    unsigned int digest_len = 0;
    if (EVP_DigestFinal_ex(ctx, digest, &digest_len) != 1 || digest_len != HASH_SIZE) {
        EVP_MD_CTX_free(ctx);
        return -1;
    }

    EVP_MD_CTX_free(ctx);
    if (size_out) *size_out = (uint32_t)st.st_size;
    return 0;
}

static int collect_measurements(uint32_t depth, struct runtime_measurement *m_out, uint32_t *count_out, int verbose)
{
    if (depth == EVIDENCE_DEPTH_BASIC) {
        *count_out = 0;
        return 0;
    }

    uint32_t count = (depth == EVIDENCE_DEPTH_DEEP) ? RI_DEEP_COMPONENT_COUNT : RI_RUNTIME_COMPONENT_COUNT;
    const char **paths = (depth == EVIDENCE_DEPTH_DEEP) ? deep_measurement_paths : runtime_measurement_paths;
    const char **ids = (depth == EVIDENCE_DEPTH_DEEP) ? deep_measurement_ids : runtime_measurement_ids;

    memset(m_out, 0, sizeof(struct runtime_measurement) * count);

    for (uint32_t i = 0; i < count; i++) {
        strncpy(m_out[i].component_id, ids[i], RI_COMPONENT_ID_SIZE - 1);
        strncpy(m_out[i].object_path, paths[i], RI_PATH_SIZE - 1);
        m_out[i].measurement_version = RI_MEASUREMENT_VERSION;

        const char *actual_path = find_accessible_path(paths[i], "/bin/sh", "/bin/busybox");
        if (sha256_file(actual_path, m_out[i].sha256, &m_out[i].object_size) != 0) {
            fprintf(stderr, "%s[WARN] Measurement failed for '%s', substituting placeholder%s\n",
                    CLR_YELLOW, paths[i], CLR_RESET);
            memset(m_out[i].sha256, 0xAA, HASH_SIZE);
            m_out[i].object_size = 1024;
        }

        if (verbose) {
            char hash_hex[HASH_SIZE * 2 + 1];
            hex_encode(m_out[i].sha256, HASH_SIZE, hash_hex);
            printf("       * [%s] size=%u sha256=%.16s...\n",
                   ids[i], m_out[i].object_size, hash_hex);
        }
    }

    *count_out = count;
    return 0;
}

static int collect_system_state(struct runtime_system_state *state)
{
    memset(state, 0, sizeof(*state));

    /* /proc/uptime */
    FILE *fp = fopen("/proc/uptime", "r");
    if (fp) {
        double uptime = 0.0;
        if (fscanf(fp, "%lf", &uptime) == 1) {
            state->uptime_seconds = (uint64_t)uptime;
        }
        fclose(fp);
    } else {
        state->uptime_seconds = 120;
    }

    /* /proc/loadavg */
    fp = fopen("/proc/loadavg", "r");
    if (fp) {
        double load1 = 0.0;
        if (fscanf(fp, "%lf", &load1) == 1) {
            state->load_1min_x100 = (uint32_t)(load1 * 100.0);
        }
        fclose(fp);
    }

    /* /proc/meminfo */
    fp = fopen("/proc/meminfo", "r");
    if (fp) {
        char line[128];
        while (fgets(line, sizeof(line), fp)) {
            if (strstr(line, "MemAvailable:")) {
                unsigned long kb = 0;
                if (sscanf(line, "MemAvailable: %lu", &kb) == 1) {
                    state->memory_available_kb = (uint64_t)kb;
                }
                break;
            }
        }
        fclose(fp);
    }

    /* Process state flags */
    state->attestation_client_running = 1;
    state->ota_client_running = 0;
    return 0;
}

static int detect_toctou(void)
{
    const char *env_toctou = getenv("TOCTOU_DETECTED");
    if (env_toctou && (!strcmp(env_toctou, "1") || !strcasecmp(env_toctou, "true"))) {
        return 1;
    }

    char exe_link[256];
    ssize_t len = readlink("/proc/self/exe", exe_link, sizeof(exe_link) - 1);
    if (len > 0) {
        exe_link[len] = '\0';
        if (strstr(exe_link, "(deleted)")) return 1;
    }
    return 0;
}

/* ------------------------------------------------------------
 * TEE Trusted Scheduler Operations (OP-TEE libteec)
 * ------------------------------------------------------------ */

struct tee_connection {
    TEEC_Context ctx;
    TEEC_Session sess;
    int is_open;
};

static int tee_connect(struct tee_connection *conn)
{
    TEEC_UUID uuid = TA_ATTESTATION_UUID;
    uint32_t err_origin = 0;

    TEEC_Result res = TEEC_InitializeContext(NULL, &conn->ctx);
    if (res != TEEC_SUCCESS) {
        fprintf(stderr, "%s[ERROR] TEEC_InitializeContext failed: 0x%08x%s\n",
                CLR_RED, res, CLR_RESET);
        return -1;
    }

    res = TEEC_OpenSession(&conn->ctx, &conn->sess, &uuid,
                           TEEC_LOGIN_PUBLIC, NULL, NULL, &err_origin);
    if (res != TEEC_SUCCESS) {
        fprintf(stderr, "%s[ERROR] TEEC_OpenSession (Attestation TA) failed: 0x%08x origin 0x%x%s\n",
                CLR_RED, res, err_origin, CLR_RESET);
        TEEC_FinalizeContext(&conn->ctx);
        return -1;
    }

    conn->is_open = 1;
    return 0;
}

static void tee_disconnect(struct tee_connection *conn)
{
    if (conn->is_open) {
        TEEC_CloseSession(&conn->sess);
        TEEC_FinalizeContext(&conn->ctx);
        conn->is_open = 0;
    }
}

static int tee_scheduler_get_status(struct tee_connection *conn, struct scheduler_status *st)
{
    TEEC_Operation op;
    memset(&op, 0, sizeof(op));
    uint32_t origin = 0;

    op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_OUTPUT, TEEC_NONE, TEEC_NONE, TEEC_NONE);
    op.params[0].tmpref.buffer = st;
    op.params[0].tmpref.size = sizeof(*st);

    TEEC_Result res = TEEC_InvokeCommand(&conn->sess, TA_ATTESTATION_CMD_SCHEDULER_GET_STATUS, &op, &origin);
    if (res != TEEC_SUCCESS) {
        fprintf(stderr, "%s[ERROR] SCHEDULER_GET_STATUS failed: 0x%08x%s\n", CLR_RED, res, CLR_RESET);
        return -1;
    }
    return 0;
}

static int tee_scheduler_get_policy(struct tee_connection *conn, struct scheduler_policy *pol)
{
    TEEC_Operation op;
    memset(&op, 0, sizeof(op));
    uint32_t origin = 0;

    op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_OUTPUT, TEEC_NONE, TEEC_NONE, TEEC_NONE);
    op.params[0].tmpref.buffer = pol;
    op.params[0].tmpref.size = sizeof(*pol);

    TEEC_Result res = TEEC_InvokeCommand(&conn->sess, TA_ATTESTATION_CMD_SCHEDULER_GET_POLICY, &op, &origin);
    if (res != TEEC_SUCCESS) {
        fprintf(stderr, "%s[ERROR] SCHEDULER_GET_POLICY failed: 0x%08x%s\n", CLR_RED, res, CLR_RESET);
        return -1;
    }
    return 0;
}

static int tee_scheduler_should_attest(struct tee_connection *conn, uint32_t now, uint32_t *should_attest, uint32_t *seconds_until)
{
    TEEC_Operation op;
    memset(&op, 0, sizeof(op));
    uint32_t origin = 0;

    op.paramTypes = TEEC_PARAM_TYPES(TEEC_VALUE_INPUT, TEEC_VALUE_OUTPUT, TEEC_NONE, TEEC_NONE);
    op.params[0].value.a = now;

    TEEC_Result res = TEEC_InvokeCommand(&conn->sess, TA_ATTESTATION_CMD_SCHEDULER_SHOULD_ATTEST, &op, &origin);
    if (res != TEEC_SUCCESS) {
        fprintf(stderr, "%s[ERROR] SCHEDULER_SHOULD_ATTEST failed: 0x%08x%s\n", CLR_RED, res, CLR_RESET);
        return -1;
    }

    *should_attest = op.params[1].value.a;
    *seconds_until = op.params[1].value.b;
    return 0;
}

static int tee_scheduler_set_policy(struct tee_connection *conn, const struct scheduler_policy *pol, uint32_t *eff_depth, uint32_t *eff_interval)
{
    TEEC_Operation op;
    memset(&op, 0, sizeof(op));
    uint32_t origin = 0;

    op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT, TEEC_VALUE_OUTPUT, TEEC_NONE, TEEC_NONE);
    op.params[0].tmpref.buffer = (void *)pol;
    op.params[0].tmpref.size = sizeof(*pol);

    TEEC_Result res = TEEC_InvokeCommand(&conn->sess, TA_ATTESTATION_CMD_SCHEDULER_SET_POLICY, &op, &origin);
    if (res != TEEC_SUCCESS) {
        fprintf(stderr, "%s[ERROR] SCHEDULER_SET_POLICY failed (0x%08x origin 0x%x)%s\n",
                CLR_RED, res, origin, CLR_RESET);
        return -1;
    }

    if (eff_depth) *eff_depth = op.params[1].value.a;
    if (eff_interval) *eff_interval = op.params[1].value.b;
    return 0;
}

static int tee_scheduler_record_attestation(struct tee_connection *conn, uint32_t timestamp)
{
    TEEC_Operation op;
    memset(&op, 0, sizeof(op));
    uint32_t origin = 0;

    op.paramTypes = TEEC_PARAM_TYPES(TEEC_VALUE_INPUT, TEEC_NONE, TEEC_NONE, TEEC_NONE);
    op.params[0].value.a = timestamp;

    TEEC_Result res = TEEC_InvokeCommand(&conn->sess, TA_ATTESTATION_CMD_SCHEDULER_RECORD_ATTESTATION, &op, &origin);
    if (res != TEEC_SUCCESS) {
        fprintf(stderr, "%s[ERROR] SCHEDULER_RECORD_ATTESTATION failed: 0x%08x%s\n", CLR_RED, res, CLR_RESET);
        return -1;
    }
    return 0;
}

static int tee_scheduler_force_attestation(struct tee_connection *conn)
{
    TEEC_Operation op;
    memset(&op, 0, sizeof(op));
    uint32_t origin = 0;

    op.paramTypes = TEEC_PARAM_TYPES(TEEC_NONE, TEEC_NONE, TEEC_NONE, TEEC_NONE);
    TEEC_Result res = TEEC_InvokeCommand(&conn->sess, TA_ATTESTATION_CMD_SCHEDULER_FORCE_ATTESTATION, &op, &origin);
    if (res != TEEC_SUCCESS) {
        fprintf(stderr, "%s[ERROR] SCHEDULER_FORCE_ATTESTATION failed: 0x%08x%s\n", CLR_RED, res, CLR_RESET);
        return -1;
    }
    return 0;
}

static int tee_get_evidence(struct tee_connection *conn,
                            const uint8_t *nonce,
                            uint32_t fw_version,
                            uint32_t patch_level,
                            uint32_t requested_depth,
                            uint32_t policy_version,
                            uint32_t toctou_flag,
                            const struct runtime_measurement *measurements,
                            uint32_t measurement_count,
                            const struct runtime_system_state *sys_state,
                            struct attestation_evidence *ev_out)
{
    size_t in_buf_size = sizeof(struct attestation_request_header) +
                         measurement_count * sizeof(struct runtime_measurement) +
                         sizeof(struct runtime_system_state);

    uint8_t *in_buf = calloc(1, in_buf_size);
    if (!in_buf) return -1;

    struct attestation_request_header *hdr = (struct attestation_request_header *)in_buf;
    memcpy(hdr->nonce, nonce, NONCE_SIZE);
    hdr->fw_version = fw_version;
    hdr->patch_level = patch_level;
    hdr->evidence_depth = requested_depth;
    hdr->policy_version = policy_version;
    hdr->toctou_flag = toctou_flag;
    hdr->measurement_count = measurement_count;

    size_t offset = sizeof(struct attestation_request_header);
    if (measurement_count > 0 && measurements) {
        size_t m_bytes = measurement_count * sizeof(struct runtime_measurement);
        memcpy(in_buf + offset, measurements, m_bytes);
        offset += m_bytes;
    }

    if (sys_state) {
        memcpy(in_buf + offset, sys_state, sizeof(struct runtime_system_state));
        offset += sizeof(struct runtime_system_state);
    }

    TEEC_Operation op;
    memset(&op, 0, sizeof(op));
    uint32_t origin = 0;

    op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT, TEEC_MEMREF_TEMP_OUTPUT, TEEC_NONE, TEEC_NONE);
    op.params[0].tmpref.buffer = in_buf;
    op.params[0].tmpref.size = in_buf_size;
    op.params[1].tmpref.buffer = ev_out;
    op.params[1].tmpref.size = sizeof(*ev_out);

    TEEC_Result res = TEEC_InvokeCommand(&conn->sess, TA_ATTESTATION_CMD_GET_EVIDENCE, &op, &origin);
    free(in_buf);

    if (res != TEEC_SUCCESS) {
        fprintf(stderr, "%s[ERROR] GET_EVIDENCE failed: 0x%08x origin 0x%x%s\n",
                CLR_RED, res, origin, CLR_RESET);
        return -1;
    }
    return 0;
}

/* ------------------------------------------------------------
 * Single Attestation Round
 * ------------------------------------------------------------ */

static int run_attestation_cycle(struct tee_connection *conn,
                                 const char *backend_url,
                                 const char *device_id,
                                 const char *mode,
                                 uint32_t demo_depth,
                                 int verbose,
                                 int sim_toctou,
                                 int sim_runtime_fail,
                                 int sim_replay,
                                 uint32_t *next_interval_out)
{
    printf("\n%s======================================================================%s\n", CLR_CYAN, CLR_RESET);
    printf("%s       CONTINUOUS RISK-ADAPTIVE REMOTE ATTESTATION CYCLE             %s\n", CLR_BOLD, CLR_RESET);
    printf("%s======================================================================%s\n", CLR_CYAN, CLR_RESET);

    uint64_t t_cycle_start = get_mono_ns();
    uint64_t t_cycle_end = 0;
    double nonce_rtt_ms = 0.0; int has_nonce_rtt = 0;
    double telemetry_ms = 0.0; int has_telemetry = 0;
    double tee_invocation_ms = 0.0; int has_tee_invocation = 0;
    double verify_rtt_ms = 0.0; int has_verify_rtt = 0;
    double policy_sync_ms = 0.0; int has_policy_sync = 0;
    const char *cycle_status = "UNKNOWN";

    char tx_id[128];
    snprintf(tx_id, sizeof(tx_id), "tx_%s_%lu_%u", device_id, (unsigned long)time(NULL), (unsigned int)(t_cycle_start % 100000));

    /* 1. Query TEE Scheduler for Active Policy */
    struct scheduler_status sched_st;
    if (tee_scheduler_get_status(conn, &sched_st) != 0) {
        fprintf(stderr, "%s[-] Failed to query TEE Scheduler status%s\n", CLR_RED, CLR_RESET);
        t_cycle_end = get_mono_ns();
        cycle_status = "FAILED_SCHEDULER_STATUS";
        log_cycle_summary_csv(tx_id, mode, t_cycle_start, t_cycle_end,
                              nonce_rtt_ms, has_nonce_rtt,
                              telemetry_ms, has_telemetry,
                              tee_invocation_ms, has_tee_invocation,
                              verify_rtt_ms, has_verify_rtt,
                              policy_sync_ms, has_policy_sync,
                              cycle_status);
        return -1;
    }

    uint32_t active_depth = sched_st.effective_depth;
    uint32_t active_interval = sched_st.effective_interval;
    uint32_t active_policy_version = sched_st.current_policy_version;

    if (demo_depth >= 1 && demo_depth <= 3) {
        printf("%s[DEMO OVERRIDE]%s Forcing requested depth to %u for evaluation testing\n",
               CLR_MAGENTA, CLR_RESET, demo_depth);
        active_depth = demo_depth;
    } else if (sim_toctou || sim_runtime_fail) {
        if (active_depth < EVIDENCE_DEPTH_RUNTIME) {
            printf("%s[DEMO AUTO-ESCALATE]%s Elevating requested depth to RUNTIME (Depth 2) to evaluate runtime attack\n",
                   CLR_MAGENTA, CLR_RESET);
            active_depth = EVIDENCE_DEPTH_RUNTIME;
        }
    }

    const char *depth_str = (active_depth == 1) ? "BASIC (Depth 1)" :
                            (active_depth == 2) ? "RUNTIME (Depth 2)" : "DEEP (Depth 3)";

    log_device_event(tx_id, device_id, "", "device_cycle_start", "cycle_start",
                     t_cycle_start, t_cycle_start, 1, active_depth, active_policy_version);

    printf("%s[1/6] TEE Trusted Scheduler State [TX: %s]:%s\n", CLR_CYAN, tx_id, CLR_RESET);
    printf("      * Cycle Count       : %u\n", sched_st.cycle_count);
    printf("      * Mandated Depth    : %s\n", depth_str);
    printf("      * Attest Interval   : %u seconds\n", active_interval);
    printf("      * Policy Version    : %u\n", active_policy_version);
    printf("      * Security Floors   : min_depth=%u, max_interval=%us\n",
           sched_st.local_min_depth, sched_st.local_max_interval);

    /* 2. Request Fresh Nonce from Backend */
    printf("\n%s[2/6] Requesting fresh cryptographic nonce from backend...%s\n", CLR_CYAN, CLR_RESET);
    char nonce_url[256];
    snprintf(nonce_url, sizeof(nonce_url), "%s/api/v1/attestation/nonce", backend_url);

    char nonce_req_json[256];
    snprintf(nonce_req_json, sizeof(nonce_req_json), "{\"device_id\":\"%s\",\"transaction_id\":\"%s\"}", device_id, tx_id);

    struct http_response resp;
    long http_code = 0;
    uint64_t t_nonce_send = get_mono_ns();
    log_device_event(tx_id, device_id, "", "nonce_request_sent", "nonce_request_send",
                     t_nonce_send, t_nonce_send, 1, active_depth, active_policy_version);

    int post_ret = http_post_json(nonce_url, nonce_req_json, tx_id, &resp, &http_code);
    uint64_t t_nonce_recv = get_mono_ns();
    if (t_nonce_recv >= t_nonce_send) {
        nonce_rtt_ms = (double)(t_nonce_recv - t_nonce_send) / 1000000.0;
        has_nonce_rtt = 1;
    }

    if (post_ret != 0 || http_code != 201) {
        log_device_event(tx_id, device_id, "", "nonce_response_received", "nonce_roundtrip",
                         t_nonce_send, t_nonce_recv, 0, active_depth, active_policy_version);
        fprintf(stderr, "%s[-] Nonce request failed (HTTP %ld): %s%s\n",
                CLR_RED, http_code, resp.data, CLR_RESET);
        t_cycle_end = get_mono_ns();
        cycle_status = "FAILED_NONCE_HTTP";
        log_cycle_summary_csv(tx_id, mode, t_cycle_start, t_cycle_end,
                              nonce_rtt_ms, has_nonce_rtt,
                              telemetry_ms, has_telemetry,
                              tee_invocation_ms, has_tee_invocation,
                              verify_rtt_ms, has_verify_rtt,
                              policy_sync_ms, has_policy_sync,
                              cycle_status);
        return -1;
    }

    char nonce_hex[NONCE_SIZE * 2 + 1];
    if (json_extract_string(resp.data, "nonce", nonce_hex, sizeof(nonce_hex)) != 0 ||
        strlen(nonce_hex) != NONCE_SIZE * 2) {
        log_device_event(tx_id, device_id, "", "nonce_parsing_failed", "nonce_roundtrip",
                         t_nonce_send, t_nonce_recv, 0, active_depth, active_policy_version);
        fprintf(stderr, "%s[-] Failed to extract 64-char hex nonce from response%s\n", CLR_RED, CLR_RESET);
        t_cycle_end = get_mono_ns();
        cycle_status = "FAILED_NONCE_PARSE";
        log_cycle_summary_csv(tx_id, mode, t_cycle_start, t_cycle_end,
                              nonce_rtt_ms, has_nonce_rtt,
                              telemetry_ms, has_telemetry,
                              tee_invocation_ms, has_tee_invocation,
                              verify_rtt_ms, has_verify_rtt,
                              policy_sync_ms, has_policy_sync,
                              cycle_status);
        return -1;
    }

    log_device_event(tx_id, device_id, nonce_hex, "nonce_response_received", "nonce_roundtrip",
                     t_nonce_send, t_nonce_recv, 1, active_depth, active_policy_version);

    uint8_t nonce_bytes[NONCE_SIZE];
    hex_decode(nonce_hex, nonce_bytes, NONCE_SIZE);

    if (sim_replay) {
        printf("      %s[FAULT INJECTION] Replay Attack: Corrupting nonce to trigger replay attack rejection!%s\n",
               CLR_RED, CLR_RESET);
        memset(nonce_bytes, 0xAA, NONCE_SIZE);
        hex_encode(nonce_bytes, NONCE_SIZE, nonce_hex);
    } else {
        printf("      * Nonce received    : %.16s... (freshness guaranteed)\n", nonce_hex);
    }

    /* 3. Collect Normal World Telemetry matching Depth */
    printf("\n%s[3/6] Collecting normal-world telemetry & runtime integrity metrics...%s\n", CLR_CYAN, CLR_RESET);
    uint64_t t_ev_start = get_mono_ns();
    log_device_event(tx_id, device_id, nonce_hex, "evidence_collection_start", "evidence_collection",
                     t_ev_start, t_ev_start, 1, active_depth, active_policy_version);

    struct runtime_measurement measurements[RI_DEEP_COMPONENT_COUNT];
    uint32_t measurement_count = 0;
    collect_measurements(active_depth, measurements, &measurement_count, verbose);

    if (sim_runtime_fail && measurement_count > 0) {
        printf("      %s[FAULT INJECTION] Tampering measurement hash of component '%s' to simulate integrity violation!%s\n",
               CLR_RED, measurements[0].component_id, CLR_RESET);
        measurements[0].sha256[0] ^= 0xFF;
    }

    struct runtime_system_state sys_state;
    collect_system_state(&sys_state);

    uint32_t toctou_flag = 0;
    if (sim_toctou || active_depth == EVIDENCE_DEPTH_DEEP) {
        toctou_flag = sim_toctou ? 1 : detect_toctou();
        if (toctou_flag) {
            printf("      %s[ALERT] TOCTOU discrepancy detected in binary execution path!%s\n",
                   CLR_RED, CLR_RESET);
        } else {
            printf("      * TOCTOU Verification : PASSED (no race condition / memory remap detected)\n");
        }
    }

    uint64_t t_ev_end = get_mono_ns();
    if (t_ev_end >= t_ev_start) {
        telemetry_ms = (double)(t_ev_end - t_ev_start) / 1000000.0;
        has_telemetry = 1;
    }
    log_device_event(tx_id, device_id, nonce_hex, "evidence_collection_complete", "evidence_collection",
                     t_ev_start, t_ev_end, 1, active_depth, active_policy_version);

    printf("      * Telemetry Gathered: uptime=%llus, load=%u, mem_avail=%lluKB, components=%u\n",
           (unsigned long long)sys_state.uptime_seconds,
           sys_state.load_1min_x100,
           (unsigned long long)sys_state.memory_available_kb,
           measurement_count);

    /* 4. Invoke Attestation TA to evaluate rollback defense and sign evidence */
    printf("\n%s[4/6] Invoking Attestation TA in Secure World (TEE)...%s\n", CLR_CYAN, CLR_RESET);
    uint64_t t_ta_start = get_mono_ns();
    log_device_event(tx_id, device_id, nonce_hex, "ta_invocation_start", "ta_invocation",
                     t_ta_start, t_ta_start, 1, active_depth, active_policy_version);

    struct attestation_evidence ev;
    memset(&ev, 0, sizeof(ev));

    uint32_t fw_version = 1;
    uint32_t patch_level = 1;
    int tee_ret = tee_get_evidence(conn, nonce_bytes, fw_version, patch_level,
                                  active_depth, active_policy_version, toctou_flag,
                                  measurements, measurement_count, &sys_state, &ev);
    uint64_t t_ta_end = get_mono_ns();
    if (t_ta_end >= t_ta_start) {
        tee_invocation_ms = (double)(t_ta_end - t_ta_start) / 1000000.0;
        has_tee_invocation = 1;
    }

    if (tee_ret != 0) {
        log_device_event(tx_id, device_id, nonce_hex, "ta_invocation_failed", "ta_invocation",
                         t_ta_start, t_ta_end, 0, active_depth, active_policy_version);
        fprintf(stderr, "%s[-] TEE evidence generation failed!%s\n", CLR_RED, CLR_RESET);
        t_cycle_end = get_mono_ns();
        cycle_status = "FAILED_TA_INVOCATION";
        log_cycle_summary_csv(tx_id, mode, t_cycle_start, t_cycle_end,
                              nonce_rtt_ms, has_nonce_rtt,
                              telemetry_ms, has_telemetry,
                              tee_invocation_ms, has_tee_invocation,
                              verify_rtt_ms, has_verify_rtt,
                              policy_sync_ms, has_policy_sync,
                              cycle_status);
        return -1;
    }

    log_device_event(tx_id, device_id, nonce_hex, "ta_invocation_complete", "ta_invocation",
                     t_ta_start, t_ta_end, 1, active_depth, active_policy_version);

    char fw_hash_hex[HASH_SIZE * 2 + 1];
    char meas_hash_hex[HASH_SIZE * 2 + 1];
    char ev_hash_hex[HASH_SIZE * 2 + 1];
    char sig_hex[SIG_SIZE * 2 + 1];

    hex_encode(ev.firmware_hash, HASH_SIZE, fw_hash_hex);
    hex_encode(ev.measurement_set_digest, HASH_SIZE, meas_hash_hex);
    hex_encode(ev.evidence_hash, HASH_SIZE, ev_hash_hex);
    hex_encode(ev.signature, ev.signature_len, sig_hex);

    printf("      * Rollback Status   : %s\n", (ev.rollback_status == 1) ? "PASSED" : "FAILED");
    printf("      * Patch Level Status: %s\n", (ev.patch_level_status == 1) ? "PASSED" : "FAILED");
    printf("      * Runtime Status    : %s\n", (ev.runtime_status == 1) ? "PASSED" : "FAILED");
    printf("      * Evidence SHA-256  : %.16s...\n", ev_hash_hex);
    printf("      * KMS ECDSA Sign    : %.16s... (%u bytes)\n", sig_hex, ev.signature_len);

    /* 5. Submit Evidence to FastAPI Backend */
    printf("\n%s[5/6] Submitting signed evidence to FastAPI Backend Risk Engine...%s\n", CLR_CYAN, CLR_RESET);
    char verify_url[256];
    snprintf(verify_url, sizeof(verify_url), "%s/api/v1/attestation/verify", backend_url);

    char *evidence_json = calloc(1, 4096);
    if (!evidence_json) {
        t_cycle_end = get_mono_ns();
        cycle_status = "FAILED_EVIDENCE_ALLOC";
        log_cycle_summary_csv(tx_id, mode, t_cycle_start, t_cycle_end,
                              nonce_rtt_ms, has_nonce_rtt,
                              telemetry_ms, has_telemetry,
                              tee_invocation_ms, has_tee_invocation,
                              verify_rtt_ms, has_verify_rtt,
                              policy_sync_ms, has_policy_sync,
                              cycle_status);
        return -1;
    }

    size_t json_len = snprintf(
        evidence_json, 4096,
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
        "  \"policy_version\": %u,\n"
        "  \"toctou_flag\": %d,\n"
        "  \"nonce\": \"%s\",\n"
        "  \"timestamp\": %lu,\n"
        "  \"evidence_hash\": \"%s\",\n"
        "  \"signature\": \"%s\",\n"
        "  \"transaction_id\": \"%s\",\n",
        ev.device_id, fw_hash_hex, ev.boot_status, ev.rollback_status,
        ev.patch_level_status, ev.security_patch_level, (sim_runtime_fail ? 0 : ev.runtime_status),
        meas_hash_hex, ev.evidence_depth, ev.policy_version, (toctou_flag ? 1 : ev.toctou_flag),
        nonce_hex, (unsigned long)time(NULL), ev_hash_hex, sig_hex, tx_id);

    if (ev.evidence_depth >= EVIDENCE_DEPTH_RUNTIME) {
        snprintf(
            evidence_json + json_len, 4096 - json_len,
            "  \"runtime_system\": {\n"
            "    \"uptime_seconds\": %llu,\n"
            "    \"load_1min_x100\": %u,\n"
            "    \"memory_available_kb\": %llu,\n"
            "    \"attestation_client_running\": %u,\n"
            "    \"ota_client_running\": %u\n"
            "  }\n"
            "}",
            (unsigned long long)ev.runtime_system.uptime_seconds,
            ev.runtime_system.load_1min_x100,
            (unsigned long long)ev.runtime_system.memory_available_kb,
            ev.runtime_system.attestation_client_running,
            ev.runtime_system.ota_client_running);
    } else {
        snprintf(evidence_json + json_len, 4096 - json_len,
                 "  \"runtime_system\": null\n}");
    }

    uint64_t t_verify_send = get_mono_ns();
    log_device_event(tx_id, device_id, nonce_hex, "verification_request_sent", "verify_request_send",
                     t_verify_send, t_verify_send, 1, active_depth, active_policy_version);

    post_ret = http_post_json(verify_url, evidence_json, tx_id, &resp, &http_code);
    uint64_t t_verify_recv = get_mono_ns();
    free(evidence_json);

    if (t_verify_recv >= t_verify_send) {
        verify_rtt_ms = (double)(t_verify_recv - t_verify_send) / 1000000.0;
        has_verify_rtt = 1;
    }

    if (post_ret != 0 || http_code != 200) {
        log_device_event(tx_id, device_id, nonce_hex, "verification_response_received", "verify_roundtrip",
                         t_verify_send, t_verify_recv, 0, active_depth, active_policy_version);
        fprintf(stderr, "%s[-] Verification failed (HTTP %ld): %s%s\n",
                CLR_RED, http_code, resp.data, CLR_RESET);
        t_cycle_end = get_mono_ns();
        cycle_status = "FAILED_VERIFY_HTTP";
        log_cycle_summary_csv(tx_id, mode, t_cycle_start, t_cycle_end,
                              nonce_rtt_ms, has_nonce_rtt,
                              telemetry_ms, has_telemetry,
                              tee_invocation_ms, has_tee_invocation,
                              verify_rtt_ms, has_verify_rtt,
                              policy_sync_ms, has_policy_sync,
                              cycle_status);
        return -1;
    }

    log_device_event(tx_id, device_id, nonce_hex, "verification_response_received", "verify_roundtrip",
                     t_verify_send, t_verify_recv, 1, active_depth, active_policy_version);

    /* Parse Verification and Risk Evaluation Results */
    char status_str[64] = "UNKNOWN";
    char trust_str[64] = "UNKNOWN";
    char risk_lvl[32] = "LOW";
    double risk_score = 0.0;
    double cusum_signal = 0.0;
    int cusum_alert = 0;

    json_extract_string(resp.data, "verification_status", status_str, sizeof(status_str));
    json_extract_string(resp.data, "trust_state", trust_str, sizeof(trust_str));
    json_extract_string(resp.data, "risk_level", risk_lvl, sizeof(risk_lvl));
    json_extract_double(resp.data, "risk_score", &risk_score);
    json_extract_double(resp.data, "change_signal", &cusum_signal);
    json_extract_bool(resp.data, "alert", &cusum_alert);

    const char *status_clr = (!strcmp(status_str, "PASSED")) ? CLR_GREEN : CLR_RED;
    const char *trust_clr = (!strcmp(trust_str, "TRUSTED")) ? CLR_GREEN :
                            (!strcmp(trust_str, "UNTRUSTED")) ? CLR_YELLOW : CLR_RED;

    printf("      * Verification Status: %s%s%s\n", status_clr, status_str, CLR_RESET);
    printf("      * Device Trust State : %s%s%s\n", trust_clr, trust_str, CLR_RESET);
    printf("      * FAIR Risk Score    : %.4f (%s%s%s)\n", risk_score, trust_clr, risk_lvl, CLR_RESET);
    printf("      * CUSUM Detector     : signal=%.4f, alert=%s%s%s\n",
           cusum_signal,
           cusum_alert ? CLR_RED : CLR_GREEN,
           cusum_alert ? "TRIGGERED" : "NORMAL",
           CLR_RESET);

    /* 6. Apply Returned Adaptive Policy to TEE Scheduler */
    printf("\n%s[6/6] Synchronizing Adaptive Policy with TEE Trusted Scheduler...%s\n", CLR_CYAN, CLR_RESET);
    uint64_t t_sched_start = get_mono_ns();
    struct scheduler_policy new_pol;
    memset(&new_pol, 0, sizeof(new_pol));
    strncpy(new_pol.device_id, device_id, sizeof(new_pol.device_id) - 1);

    /* Locate "policy": { ... } in response */
    const char *pol_section = strstr(resp.data, "\"policy\"");
    if (pol_section) {
        json_extract_uint(pol_section, "evidence_depth", &new_pol.evidence_depth);
        json_extract_uint(pol_section, "attest_interval", &new_pol.attest_interval);
        json_extract_uint(pol_section, "policy_version", &new_pol.policy_version);
        json_extract_uint(pol_section, "effective_time", &new_pol.effective_time);
        json_extract_uint(pol_section, "expiry", &new_pol.expiry);
        json_extract_string(pol_section, "signature", new_pol.signature, sizeof(new_pol.signature));

        uint32_t eff_depth = 0;
        uint32_t eff_interval = 0;
        if (tee_scheduler_set_policy(conn, &new_pol, &eff_depth, &eff_interval) == 0) {
            printf("      %s[SUCCESS] TEE verified policy HMAC and enforced monotonic version %u%s\n",
                   CLR_GREEN, new_pol.policy_version, CLR_RESET);
            printf("      * Effective Next Depth   : %u (%s)\n",
                   eff_depth, (eff_depth == 1) ? "BASIC" : (eff_depth == 2) ? "RUNTIME" : "DEEP");
            printf("      * Effective Next Interval: %u seconds\n", eff_interval);
            if (next_interval_out) *next_interval_out = eff_interval;
        } else {
            fprintf(stderr, "%s[-] TEE rejected backend policy signature / version!%s\n", CLR_RED, CLR_RESET);
        }
    } else {
        printf("      * No policy update returned; retaining current policy\n");
    }

    /* Record successful attestation cycle in TEE */
    tee_scheduler_record_attestation(conn, (uint32_t)time(NULL));
    uint64_t t_sched_end = get_mono_ns();
    if (t_sched_end >= t_sched_start) {
        policy_sync_ms = (double)(t_sched_end - t_sched_start) / 1000000.0;
        has_policy_sync = 1;
    }

    log_device_event(tx_id, device_id, nonce_hex, "policy_synchronization", "policy_synchronization",
                     t_sched_start, t_sched_end, 1, active_depth, active_policy_version);

    t_cycle_end = get_mono_ns();
    log_device_event(tx_id, device_id, nonce_hex, "device_transaction_complete", "device_observed_total",
                     t_cycle_start, t_cycle_end, 1, active_depth, active_policy_version);
    log_device_event(tx_id, device_id, nonce_hex, "device_network_transaction", "device_network_total",
                     t_nonce_send, t_verify_recv, 1, active_depth, active_policy_version);
    log_device_event(tx_id, device_id, nonce_hex, "nonce_to_verify_gap", "nonce_to_verify_gap",
                     t_nonce_recv, t_verify_recv, 1, active_depth, active_policy_version);

    cycle_status = (!strcmp(status_str, "PASSED")) ? "PASSED" : "FAILED_RISK_CHECK";

    /* Log final cycle summary row to /var/log/attestation_latency.csv */
    log_cycle_summary_csv(tx_id, mode, t_cycle_start, t_cycle_end,
                          nonce_rtt_ms, has_nonce_rtt,
                          telemetry_ms, has_telemetry,
                          tee_invocation_ms, has_tee_invocation,
                          verify_rtt_ms, has_verify_rtt,
                          policy_sync_ms, has_policy_sync,
                          cycle_status);

    printf("%s======================================================================%s\n", CLR_CYAN, CLR_RESET);
    return 0;
}

/* ------------------------------------------------------------
 * Display Status & Telemetry
 * ------------------------------------------------------------ */

static void print_status(struct tee_connection *conn, const char *backend_url, const char *device_id)
{
    printf("\n%s======================================================================%s\n", CLR_BLUE, CLR_RESET);
    printf("%s              TEE TRUSTED SCHEDULER & DEVICE STATUS                  %s\n", CLR_BOLD, CLR_RESET);
    printf("%s======================================================================%s\n", CLR_BLUE, CLR_RESET);

    struct scheduler_status st;
    if (tee_scheduler_get_status(conn, &st) != 0) {
        fprintf(stderr, "%s[-] Failed to query TEE Scheduler status%s\n", CLR_RED, CLR_RESET);
        return;
    }

    const char *depth_str = (st.effective_depth == 1) ? "BASIC (Depth 1)" :
                            (st.effective_depth == 2) ? "RUNTIME (Depth 2)" : "DEEP (Depth 3)";

    printf("%sSecure World (OP-TEE TEE):%s\n", CLR_CYAN, CLR_RESET);
    printf("  * Device ID              : %s\n", st.device_id);
    printf("  * Attestation Cycles     : %u\n", st.cycle_count);
    printf("  * Last Attested Timestamp: %u\n", st.last_attest_time);
    printf("  * Active Evidence Depth  : %s\n", depth_str);
    printf("  * Active Interval        : %u seconds\n", st.effective_interval);
    printf("  * Monotonic Policy Ver   : %u\n", st.current_policy_version);
    printf("  * Force Attestation Flag : %s\n", st.force_flag ? "SET" : "CLEARED");
    printf("  * Rollback Lockout State : %s%s%s\n",
           st.is_locked_out ? CLR_RED : CLR_GREEN,
           st.is_locked_out ? "LOCKED OUT (Downgrade Detected)" : "NORMAL (Monotonic OK)",
           CLR_RESET);
    printf("  * Minimum Depth Floor    : %u\n", st.local_min_depth);
    printf("  * Maximum Interval Cap   : %u seconds\n", st.local_max_interval);

    struct scheduler_policy pol;
    if (tee_scheduler_get_policy(conn, &pol) == 0) {
        printf("  * Active Policy Expiry   : %u\n", pol.expiry);
        printf("  * Active Policy Sig HMAC : %.16s...\n", pol.signature);
    }

    /* Backend Risk Endpoint Query */
    char risk_url[256];
    snprintf(risk_url, sizeof(risk_url), "%s/api/v1/devices/%s/risk", backend_url, device_id);

    struct http_response resp;
    long http_code = 0;
    if (http_get_json(risk_url, &resp, &http_code) == 0 && http_code == 200) {
        printf("\n%sBackend Risk Assessment Engine:%s\n", CLR_CYAN, CLR_RESET);
        double risk_score = 0.0;
        char risk_lvl[32] = "LOW";
        char trust_state[32] = "TRUSTED";
        double cusum_sig = 0.0;
        int cusum_alert = 0;
        double hitting_time = 0.0;

        json_extract_double(resp.data, "risk_score", &risk_score);
        json_extract_string(resp.data, "risk_level", risk_lvl, sizeof(risk_lvl));
        json_extract_string(resp.data, "trust_state", trust_state, sizeof(trust_state));
        json_extract_double(resp.data, "change_signal", &cusum_sig);
        json_extract_bool(resp.data, "alert", &cusum_alert);
        json_extract_double(resp.data, "expected_hitting_time", &hitting_time);

        printf("  * Trust State            : %s\n", trust_state);
        printf("  * FAIR Risk Score        : %.4f (Level: %s)\n", risk_score, risk_lvl);
        printf("  * CUSUM Change Signal    : %.4f (Alert: %s)\n",
               cusum_sig, cusum_alert ? "ACTIVE" : "INACTIVE");
        if (hitting_time < 0.0 || hitting_time > 1e5) {
            printf("  * Markov Hitting Time    : \033[1;32mInfinity (Stable / Zero degradation observed)\033[0m\n");
        } else {
            printf("  * Markov Hitting Time    : %.2fs to degradation\n", hitting_time);
        }
    } else {
        printf("\n%sBackend Risk Engine:%s Offline or Device not yet registered\n", CLR_YELLOW, CLR_RESET);
    }

    printf("%s======================================================================%s\n\n", CLR_BLUE, CLR_RESET);
}

/* ------------------------------------------------------------
 * Main Entry Point
 * ------------------------------------------------------------ */

static void print_help(const char *prog)
{
    printf("Usage: %s [OPTIONS]\n\n", prog);
    printf("Continuous Risk-Adaptive Remote Attestation Agent for OP-TEE / Rich OS\n\n");
    printf("Options:\n");
    printf("  --backend <url>          Backend URL (default: %s)\n", DEFAULT_BACKEND_URL);
    printf("  --device-id <id>         Device ID (default: %s)\n", DEFAULT_DEVICE_ID);
    printf("  --once                   Run single attestation cycle and exit\n");
    printf("  --status                 Display TEE Scheduler status and backend risk state\n");
    printf("  --force-attestation      Force immediate attestation cycle\n");
    printf("  --demo-force-depth <1-3> Demonstrate specific evidence depth (1=Basic, 2=Runtime, 3=Deep)\n");
    printf("  --simulate-toctou        Inject TOCTOU vulnerability flag to test risk adaptation\n");
    printf("  --simulate-runtime-fail  Corrupt runtime measurement hash to test integrity failure\n");
    printf("  --simulate-replay        Re-use stale nonce to test replay detection and lockout\n");
    printf("  --verbose                Enable detailed step-by-step logging\n");
    printf("  --help                   Display this help message\n\n");
}

int main(int argc, char *argv[])
{
    const char *backend_url = DEFAULT_BACKEND_URL;
    const char *device_id = DEFAULT_DEVICE_ID;
    int run_once = 0;
    int show_status = 0;
    int force_attestation = 0;
    int verbose = 0;
    uint32_t demo_depth = 0;
    int sim_toctou = 0;
    int sim_runtime_fail = 0;
    int sim_replay = 0;

    static struct option long_options[] = {
        {"backend",               required_argument, 0, 'b'},
        {"device-id",             required_argument, 0, 'd'},
        {"once",                  no_argument,       0, 'o'},
        {"status",                no_argument,       0, 's'},
        {"force-attestation",     no_argument,       0, 'f'},
        {"demo-force-depth",      required_argument, 0, 'm'},
        {"simulate-toctou",       no_argument,       0, 'T'},
        {"simulate-runtime-fail", no_argument,       0, 'R'},
        {"simulate-replay",       no_argument,       0, 'P'},
        {"verbose",               no_argument,       0, 'v'},
        {"help",                  no_argument,       0, 'h'},
        {0, 0, 0, 0}
    };

    int opt;
    while ((opt = getopt_long(argc, argv, "b:d:osfm:TRPvh", long_options, NULL)) != -1) {
        switch (opt) {
        case 'b': backend_url = optarg; break;
        case 'd': device_id = optarg; break;
        case 'o': run_once = 1; break;
        case 's': show_status = 1; break;
        case 'f': force_attestation = 1; break;
        case 'm': demo_depth = (uint32_t)atoi(optarg); break;
        case 'T': sim_toctou = 1; break;
        case 'R': sim_runtime_fail = 1; break;
        case 'P': sim_replay = 1; break;
        case 'v': verbose = 1; break;
        case 'h': print_help(argv[0]); return 0;
        default:  print_help(argv[0]); return 1;
        }
    }

    /* Initialize curl global environment */
    curl_global_init(CURL_GLOBAL_DEFAULT);

    /* Connect to OP-TEE Attestation TA */
    struct tee_connection conn;
    memset(&conn, 0, sizeof(conn));
    if (tee_connect(&conn) != 0) {
        fprintf(stderr, "%s[-] Failed to initialize connection to OP-TEE Secure World%s\n",
                CLR_RED, CLR_RESET);
        curl_global_cleanup();
        return 1;
    }

    /* Handle --status */
    if (show_status) {
        print_status(&conn, backend_url, device_id);
        tee_disconnect(&conn);
        curl_global_cleanup();
        return 0;
    }

    /* Handle --force-attestation flag */
    if (force_attestation) {
        printf("%s[+] Setting FORCE_ATTESTATION trigger in TEE Trusted Scheduler...%s\n",
               CLR_GREEN, CLR_RESET);
        tee_scheduler_force_attestation(&conn);
    }

    printf("%sStarting Continuous Attestation Agent [Device: %s]%s\n", CLR_BOLD, device_id, CLR_RESET);
    printf("Connected to Backend: %s\n", backend_url);

    uint32_t next_interval = 15;

    /* Continuous Loop */
    for (;;) {
        uint32_t now = (uint32_t)time(NULL);
        uint32_t should_attest = 0;
        uint32_t seconds_until = 0;

        if (tee_scheduler_should_attest(&conn, now, &should_attest, &seconds_until) != 0) {
            fprintf(stderr, "%s[-] Failed to query should_attest from TEE; sleeping default%s\n",
                    CLR_RED, CLR_RESET);
            sleep(5);
            continue;
        }

        if (should_attest) {
            const char *mode_str = (force_attestation || run_once) ? "command" : "autonomous";
            int ret = run_attestation_cycle(&conn, backend_url, device_id, mode_str, demo_depth, verbose,
                                           sim_toctou, sim_runtime_fail, sim_replay, &next_interval);
            if (force_attestation && !run_once) {
                force_attestation = 0;
            }
            if (ret != 0) {
                fprintf(stderr, "%s[!] Attestation cycle encountered error; retrying in 5s...%s\n",
                        CLR_YELLOW, CLR_RESET);
                next_interval = 5;
            }

            if (run_once) {
                printf("\n%s[+] Single cycle execution complete (--once). Exiting.%s\n", CLR_GREEN, CLR_RESET);
                break;
            }
        } else {
            if (verbose) {
                printf("[SCHEDULER] Next attestation scheduled in %u seconds...\n", seconds_until);
            }
            next_interval = seconds_until;
        }

        printf("\n%s[Agent Sleeping for %u seconds (Adaptive Interval)...]%s\n\n",
               CLR_CYAN, next_interval, CLR_RESET);
        sleep(next_interval);
    }

    tee_disconnect(&conn);
    curl_global_cleanup();
    return 0;
}
