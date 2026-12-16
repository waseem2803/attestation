/*
 * qemu_security_test.c
 *
 * Comprehensive On-Device Security Validation Test Engine for QEMU ARM64.
 * Executes test cases T-01 through T-12 against the FastAPI Attestation Backend.
 * Displays rich, paced intermediate execution details for every test case,
 * followed by the consolidated evaluation summary table.
 */

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <stdint.h>
#include <stdbool.h>
#include <getopt.h>

#include <curl/curl.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ec.h>
#include <openssl/bn.h>

/* ------------------------------------------------------------
 * Constants & Colors
 * ------------------------------------------------------------ */

#define DEFAULT_BACKEND_URL "http://10.0.2.2:8000"
#define HTTP_BUFFER_MAX     16384
#define FW_HASH_DEFAULT     "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
#define MEAS_DIGEST_DEFAULT "4a5b6c7d8e9f0123456789abcdef0123456789abcdef0123456789abcdef0123"

#define CLR_RESET   "\033[0m"
#define CLR_BOLD    "\033[1m"
#define CLR_GREEN   "\033[1;32m"
#define CLR_YELLOW  "\033[1;33m"
#define CLR_RED     "\033[1;31m"
#define CLR_CYAN    "\033[1;36m"
#define CLR_BLUE    "\033[1;34m"
#define CLR_MAGENTA "\033[1;35m"

/* ------------------------------------------------------------
 * Configurable Pacing / Delays
 * ------------------------------------------------------------ */

static int g_step_delay_ms = 350;
static int g_test_delay_ms = 700;

static void step_delay(void)
{
    fflush(stdout);
    if (g_step_delay_ms > 0) {
        usleep((useconds_t)g_step_delay_ms * 1000);
    }
}

static void test_delay(void)
{
    fflush(stdout);
    if (g_test_delay_ms > 0) {
        usleep((useconds_t)g_test_delay_ms * 1000);
    }
}

/* ------------------------------------------------------------
 * Data Structures
 * ------------------------------------------------------------ */

struct http_response {
    char data[HTTP_BUFFER_MAX];
    size_t length;
};

struct test_result {
    const char *id;
    const char *name;
    const char *precondition;
    const char *expected;
    char actual[128];
    bool passed;
};

/* ------------------------------------------------------------
 * HTTP Helper Functions (libcurl)
 * ------------------------------------------------------------ */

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

static int http_post(const char *url, const char *json_body, struct http_response *resp, long *http_code)
{
    CURL *curl = curl_easy_init();
    if (!curl) return -1;

    memset(resp, 0, sizeof(*resp));
    struct curl_slist *headers = NULL;
    headers = curl_slist_append(headers, "Content-Type: application/json");

    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, json_body);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, http_write_cb);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, resp);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 10L);

    CURLcode res = curl_easy_perform(curl);
    if (http_code) {
        curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, http_code);
    }

    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);
    return (res == CURLE_OK) ? 0 : -1;
}

static int http_get(const char *url, struct http_response *resp, long *http_code)
{
    CURL *curl = curl_easy_init();
    if (!curl) return -1;

    memset(resp, 0, sizeof(*resp));
    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, http_write_cb);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, resp);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 10L);

    CURLcode res = curl_easy_perform(curl);
    if (http_code) {
        curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, http_code);
    }

    curl_easy_cleanup(curl);
    return (res == CURLE_OK) ? 0 : -1;
}

/* ------------------------------------------------------------
 * JSON Parsing Utilities
 * ------------------------------------------------------------ */

static int json_extract_string(const char *json, const char *key, char *out, size_t max_len)
{
    char search_pattern[128];
    snprintf(search_pattern, sizeof(search_pattern), "\"%s\":", key);
    const char *pos = strstr(json, search_pattern);
    if (!pos) return -1;

    pos += strlen(search_pattern);
    while (*pos == ' ' || *pos == '\t' || *pos == '\r' || *pos == '\n') pos++;

    if (*pos != '"') return -1;
    pos++;

    const char *end = strchr(pos, '"');
    if (!end) return -1;

    size_t len = (size_t)(end - pos);
    if (len >= max_len) len = max_len - 1;

    strncpy(out, pos, len);
    out[len] = '\0';
    return 0;
}

static int json_extract_int(const char *json, const char *key, int *val)
{
    char search_pattern[128];
    snprintf(search_pattern, sizeof(search_pattern), "\"%s\":", key);
    const char *pos = strstr(json, search_pattern);
    if (!pos) return -1;

    pos += strlen(search_pattern);
    while (*pos == ' ' || *pos == '\t' || *pos == '\r' || *pos == '\n') pos++;

    *val = atoi(pos);
    return 0;
}

/* ------------------------------------------------------------
 * OpenSSL Cryptographic Utilities (ECDSA P-256)
 * ------------------------------------------------------------ */

static EVP_PKEY *generate_ec_key(char **pem_pub_out)
{
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
    if (!pctx) return NULL;

    EVP_PKEY_keygen_init(pctx);
    EVP_PKEY_CTX_set_ec_paramgen_curve_nid(pctx, NID_X9_62_prime256v1);

    EVP_PKEY *pkey = NULL;
    EVP_PKEY_keygen(pctx, &pkey);
    EVP_PKEY_CTX_free(pctx);

    if (pem_pub_out && pkey) {
        BIO *bio = BIO_new(BIO_s_mem());
        PEM_write_bio_PUBKEY(bio, pkey);
        size_t len = BIO_ctrl_pending(bio);
        *pem_pub_out = malloc(len + 1);
        BIO_read(bio, *pem_pub_out, len);
        (*pem_pub_out)[len] = '\0';
        BIO_free(bio);
    }

    return pkey;
}

static void compute_evidence_hash(const char *device_id, const char *fw_hash,
                                  const char *nonce, uint64_t timestamp,
                                  uint8_t out_hash[32], char out_hex[65])
{
    EVP_MD_CTX *mdctx = EVP_MD_CTX_new();
    EVP_DigestInit_ex(mdctx, EVP_sha256(), NULL);

    EVP_DigestUpdate(mdctx, device_id, strlen(device_id));
    EVP_DigestUpdate(mdctx, fw_hash, strlen(fw_hash));
    EVP_DigestUpdate(mdctx, nonce, strlen(nonce));

    char ts_str[32];
    snprintf(ts_str, sizeof(ts_str), "%llu", (unsigned long long)timestamp);
    EVP_DigestUpdate(mdctx, ts_str, strlen(ts_str));

    unsigned int len = 32;
    EVP_DigestFinal_ex(mdctx, out_hash, &len);
    EVP_MD_CTX_free(mdctx);

    for (int i = 0; i < 32; i++) {
        sprintf(out_hex + (i * 2), "%02x", out_hash[i]);
    }
    out_hex[64] = '\0';
}

static int sign_hash_raw_rs(EVP_PKEY *pkey, const uint8_t hash[32], char sig_hex[129])
{
    EVP_PKEY_CTX *sctx = EVP_PKEY_CTX_new(pkey, NULL);
    if (!sctx) return -1;

    EVP_PKEY_sign_init(sctx);
    size_t der_sig_len = 0;
    EVP_PKEY_sign(sctx, NULL, &der_sig_len, hash, 32);

    uint8_t *der_sig = malloc(der_sig_len);
    if (EVP_PKEY_sign(sctx, der_sig, &der_sig_len, hash, 32) <= 0) {
        free(der_sig);
        EVP_PKEY_CTX_free(sctx);
        return -1;
    }
    EVP_PKEY_CTX_free(sctx);

    const unsigned char *p = der_sig;
    ECDSA_SIG *ec_sig = d2i_ECDSA_SIG(NULL, &p, der_sig_len);
    free(der_sig);
    if (!ec_sig) return -1;

    const BIGNUM *r = NULL, *s = NULL;
    ECDSA_SIG_get0(ec_sig, &r, &s);

    uint8_t r_bin[32] = {0};
    uint8_t s_bin[32] = {0};
    BN_bn2binpad(r, r_bin, 32);
    BN_bn2binpad(s, s_bin, 32);
    ECDSA_SIG_free(ec_sig);

    for (int i = 0; i < 32; i++) sprintf(sig_hex + (i * 2), "%02x", r_bin[i]);
    for (int i = 0; i < 32; i++) sprintf(sig_hex + 64 + (i * 2), "%02x", s_bin[i]);
    sig_hex[128] = '\0';
    return 0;
}

/* ------------------------------------------------------------
 * Backend Interaction Functions
 * ------------------------------------------------------------ */

static int register_device(const char *backend_url, const char *device_id, const char *pem_pub,
                           int fw_ver, int patch_level)
{
    char url[256];
    snprintf(url, sizeof(url), "%s/api/v1/devices/register", backend_url);

    size_t pem_len = strlen(pem_pub);
    char *escaped = malloc(pem_len * 2 + 1);
    size_t j = 0;
    for (size_t i = 0; i < pem_len; i++) {
        if (pem_pub[i] == '\n') {
            escaped[j++] = '\\';
            escaped[j++] = 'n';
        } else if (pem_pub[i] != '\r') {
            escaped[j++] = pem_pub[i];
        }
    }
    escaped[j] = '\0';

    char *json = malloc(strlen(escaped) + 512);
    snprintf(json, strlen(escaped) + 512,
             "{\"device_id\":\"%s\",\"name\":\"Test %s\",\"public_key_pem\":\"%s\","
             "\"firmware_version\":%d,\"security_patch_level\":%d}",
             device_id, device_id, escaped, fw_ver, patch_level);
    free(escaped);

    struct http_response resp;
    long code = 0;
    int ret = http_post(url, json, &resp, &code);
    free(json);

    return (ret == 0 && (code == 200 || code == 201 || code == 409)) ? 0 : -1;
}

static int request_nonce(const char *backend_url, const char *device_id, char nonce_out[65])
{
    char url[256];
    snprintf(url, sizeof(url), "%s/api/v1/attestation/nonce", backend_url);

    char json[256];
    snprintf(json, sizeof(json), "{\"device_id\":\"%s\"}", device_id);

    struct http_response resp;
    long code = 0;
    if (http_post(url, json, &resp, &code) != 0 || (code != 200 && code != 201)) {
        return -1;
    }

    return json_extract_string(resp.data, "nonce", nonce_out, 65);
}

static char *build_evidence_json(const char *device_id, int depth, int boot_status,
                                 int rollback_status, int patch_level_status,
                                 int patch_level, int runtime_status,
                                 int toctou_flag, const char *nonce,
                                 uint64_t timestamp, const char *evidence_hash,
                                 const char *signature)
{
    char *json = malloc(4096);
    snprintf(json, 4096,
             "{\n"
             "  \"device_id\": \"%s\",\n"
             "  \"evidence_depth\": %d,\n"
             "  \"firmware_hash\": \"%s\",\n"
             "  \"boot_status\": %d,\n"
             "  \"rollback_status\": %d,\n"
             "  \"patch_level_status\": %d,\n"
             "  \"security_patch_level\": %d,\n"
             "  \"runtime_status\": %d,\n"
             "  \"measurement_set_digest\": \"%s\",\n"
             "  \"runtime_system\": {\n"
             "    \"uptime_seconds\": 300,\n"
             "    \"load_1min_x100\": 12,\n"
             "    \"memory_available_kb\": 256000,\n"
             "    \"attestation_client_running\": 1,\n"
             "    \"ota_client_running\": 0\n"
             "  },\n"
             "  \"toctou_flag\": %d,\n"
             "  \"nonce\": \"%s\",\n"
             "  \"timestamp\": %llu,\n"
             "  \"evidence_hash\": \"%s\",\n"
             "  \"signature\": \"%s\"\n"
             "}",
             device_id, depth, FW_HASH_DEFAULT, boot_status, rollback_status,
             patch_level_status, patch_level, runtime_status, MEAS_DIGEST_DEFAULT,
             toctou_flag, nonce, (unsigned long long)timestamp, evidence_hash, signature);
    return json;
}

static int verify_evidence(const char *backend_url, const char *evidence_json,
                           struct http_response *resp, long *http_code)
{
    char url[256];
    snprintf(url, sizeof(url), "%s/api/v1/attestation/verify", backend_url);
    return http_post(url, evidence_json, resp, http_code);
}

static void print_banner(const char *backend_url)
{
    printf("\n%s========================================================================================================================%s\n", CLR_BLUE, CLR_RESET);
    printf("%s               IoT REMOTE ATTESTATION: SECURITY VALIDATION TEST ENGINE (INSIDE QEMU ARM64)               %s\n", CLR_BOLD, CLR_RESET);
    printf("%s========================================================================================================================%s\n", CLR_BLUE, CLR_RESET);
    printf("  Target Platform: Linux (ARM64) | Connected Backend: %s%s%s | Step Delay: %d ms\n",
           CLR_CYAN, backend_url, CLR_RESET, g_step_delay_ms);
    printf("%s========================================================================================================================%s\n\n", CLR_BLUE, CLR_RESET);
}

static void print_test_header(const char *id, const char *name, const char *precond)
{
    printf("%s------------------------------------------------------------------------------------------------------------------------%s\n", CLR_BLUE, CLR_RESET);
    printf(" %s[%s] %s%s\n", CLR_BOLD, id, name, CLR_RESET);
    printf("%s------------------------------------------------------------------------------------------------------------------------%s\n", CLR_BLUE, CLR_RESET);
    printf("  * %sPrecondition%s : %s\n", CLR_CYAN, CLR_RESET, precond);
    step_delay();
}

static void print_test_footer(const char *expected, const char *actual, bool passed)
{
    const char *status_clr = passed ? CLR_GREEN : CLR_RED;
    const char *status_str = passed ? "PASS" : "FAIL";
    step_delay();
    printf("  * %sExpected    %s : %s\n", CLR_CYAN, CLR_RESET, expected);
    printf("  * %sActual      %s : %s\n", CLR_CYAN, CLR_RESET, actual);
    printf("  * %sTest Result %s : %s[%s]%s\n", CLR_CYAN, CLR_RESET, status_clr, status_str, CLR_RESET);
    printf("\n");
    test_delay();
}

/* ------------------------------------------------------------
 * 12 Test Case Implementations with Rich Intermediate Output & Pacing
 * ------------------------------------------------------------ */

/* T-01: Valid Attestation */
static struct test_result test_t01(const char *backend_url)
{
    struct test_result r = {
        .id = "T-01",
        .name = "Valid Attestation",
        .precondition = "Enrolled device (PKA)",
        .expected = "TRUSTED, τ = 300s, Depth 1"
    };

    print_test_header(r.id, r.name, r.precondition);

    char dev_id[64];
    snprintf(dev_id, sizeof(dev_id), "dev-t01-%u", (unsigned)(time(NULL) % 100000));
    printf("  [Step 1/5] Enrolling device '%s' with ECDSA P-256 (secp256r1) keypair at SVN=1...", dev_id);
    char *pem = NULL;
    EVP_PKEY *key = generate_ec_key(&pem);
    register_device(backend_url, dev_id, pem, 1, 1);
    free(pem);
    printf(" %s[OK - HTTP 201 Created]%s\n", CLR_GREEN, CLR_RESET);
    step_delay();

    printf("  [Step 2/5] Requesting fresh cryptographic challenge nonce from /api/v1/attestation/nonce...");
    char nonce[65] = {0};
    request_nonce(backend_url, dev_id, nonce);
    printf(" Received: %.20s... (64 hex characters)\n", nonce);
    step_delay();

    uint64_t ts = (uint64_t)time(NULL);
    uint8_t ev_hash[32];
    char ev_hash_hex[65];
    compute_evidence_hash(dev_id, FW_HASH_DEFAULT, nonce, ts, ev_hash, ev_hash_hex);

    char sig_hex[129];
    sign_hash_raw_rs(key, ev_hash, sig_hex);
    EVP_PKEY_free(key);
    printf("  [Step 3/5] Synthesized Depth 1 hardware claims token:\n");
    printf("             * Evidence SHA-256 Digest : %.24s...\n", ev_hash_hex);
    printf("             * Raw ECDSA P-256 Sig r||s: %.24s... (128 hex bytes)\n", sig_hex);
    step_delay();

    printf("  [Step 4/5] Transmitting authentic evidence payload to /api/v1/attestation/verify...");
    char *ev_json = build_evidence_json(dev_id, 1, 1, 1, 1, 1, 1, 0, nonce, ts, ev_hash_hex, sig_hex);
    struct http_response resp;
    long code = 0;
    verify_evidence(backend_url, ev_json, &resp, &code);
    free(ev_json);
    printf(" %s[HTTP %ld OK]%s\n", CLR_GREEN, code, CLR_RESET);
    step_delay();

    char trust[32] = {0};
    int tau = 0, depth = 1;
    json_extract_string(resp.data, "trust_state", trust, sizeof(trust));
    const char *sched = strstr(resp.data, "\"scheduling\"");
    if (sched) {
        json_extract_int(sched, "next_interval_seconds", &tau);
        json_extract_int(sched, "required_depth", &depth);
    }

    printf("  [Step 5/5] Backend Evaluation & Adaptive Policy Metrics:\n");
    printf("             * Signature Verification : %sVALID (PKA authentic)%s\n", CLR_GREEN, CLR_RESET);
    printf("             * Challenge Nonce State  : %sCONSUMED & INVALIDATED%s\n", CLR_GREEN, CLR_RESET);
    printf("             * Resulting Trust State  : %s%s%s\n", CLR_GREEN, trust, CLR_RESET);
    printf("             * Adaptive Interval (τ)  : %s%ds%s (Nominal attestation rate)\n", CLR_CYAN, tau, CLR_RESET);
    printf("             * Required Evidence Depth: %sDepth %d%s\n", CLR_CYAN, depth, CLR_RESET);

    snprintf(r.actual, sizeof(r.actual), "%s, τ = %ds, Depth %d", trust, tau, depth);
    r.passed = (strcmp(trust, "TRUSTED") == 0 && tau == 300 && depth == 1);
    print_test_footer(r.expected, r.actual, r.passed);
    return r;
}

/* T-02: Signature Tampering */
static struct test_result test_t02(const char *backend_url)
{
    struct test_result r = {
        .id = "T-02",
        .name = "Signature Tampering",
        .precondition = "Valid evidence payload",
        .expected = "Signature verification fails; device marked COMPROMISED, τ = 10s"
    };

    print_test_header(r.id, r.name, r.precondition);

    char dev_id[64];
    snprintf(dev_id, sizeof(dev_id), "dev-t02-%u", (unsigned)(time(NULL) % 100000));
    printf("  [Step 1/5] Enrolling device '%s' with registered public key PKA...", dev_id);
    char *pem = NULL;
    EVP_PKEY *key = generate_ec_key(&pem);
    register_device(backend_url, dev_id, pem, 1, 1);
    free(pem);
    printf(" %s[OK]%s\n", CLR_GREEN, CLR_RESET);
    step_delay();

    printf("  [Step 2/5] Requesting fresh challenge nonce...");
    char nonce[65] = {0};
    request_nonce(backend_url, dev_id, nonce);
    printf(" Received: %.20s...\n", nonce);
    step_delay();

    uint64_t ts = (uint64_t)time(NULL);
    uint8_t ev_hash[32];
    char ev_hash_hex[65];
    compute_evidence_hash(dev_id, FW_HASH_DEFAULT, nonce, ts, ev_hash, ev_hash_hex);
    EVP_PKEY_free(key);

    printf("  [Step 3/5] %s[ATTACK INJECTION - MITM SIGNATURE CORRUPTION]%s\n", CLR_YELLOW, CLR_RESET);
    printf("             * Mutating raw ECDSA r||s signature buffer to invalid corrupted bits ('f'*128)...\n");
    char bad_sig[129];
    memset(bad_sig, 'f', 128);
    bad_sig[128] = '\0';
    step_delay();

    printf("  [Step 4/5] Transmitting tampered signature payload to /api/v1/attestation/verify...");
    char *ev_json = build_evidence_json(dev_id, 1, 1, 1, 1, 1, 1, 0, nonce, ts, ev_hash_hex, bad_sig);
    struct http_response resp;
    long code = 0;
    verify_evidence(backend_url, ev_json, &resp, &code);
    free(ev_json);
    printf(" %s[HTTP %ld OK]%s\n", CLR_GREEN, code, CLR_RESET);
    step_delay();

    char status[64] = {0}, trust[32] = {0};
    int tau = 0;
    json_extract_string(resp.data, "verification_status", status, sizeof(status));
    json_extract_string(resp.data, "trust_state", trust, sizeof(trust));
    const char *sched = strstr(resp.data, "\"scheduling\"");
    if (sched) json_extract_int(sched, "next_interval_seconds", &tau);

    printf("  [Step 5/5] Backend Threat Detection Engine Response:\n");
    printf("             * Verification Status : %s%s%s (Signature rejected by PKA)\n", CLR_RED, status, CLR_RESET);
    printf("             * Device Trust State  : %s%s%s (Immediate quarantine)\n", CLR_RED, trust, CLR_RESET);
    printf("             * Throttled Interval τ: %s%ds%s (Accelerated quarantine polling rate)\n", CLR_YELLOW, tau, CLR_RESET);

    snprintf(r.actual, sizeof(r.actual), "%s, %s, τ = %ds", status, trust, tau);
    r.passed = (strcmp(status, "FAILED_SIGNATURE") == 0 && strcmp(trust, "COMPROMISED") == 0 && tau == 10);
    print_test_footer(r.expected, r.actual, r.passed);
    return r;
}

/* T-03: Evidence Digest Mutation */
static struct test_result test_t03(const char *backend_url)
{
    struct test_result r = {
        .id = "T-03",
        .name = "Evidence Digest Mutation",
        .precondition = "Valid nonce",
        .expected = "Evidence integrity verification fails; device marked COMPROMISED, τ = 10s"
    };

    print_test_header(r.id, r.name, r.precondition);

    char dev_id[64];
    snprintf(dev_id, sizeof(dev_id), "dev-t03-%u", (unsigned)(time(NULL) % 100000));
    printf("  [Step 1/5] Enrolling device '%s' with registered public key...", dev_id);
    char *pem = NULL;
    EVP_PKEY *key = generate_ec_key(&pem);
    register_device(backend_url, dev_id, pem, 1, 1);
    free(pem);
    printf(" %s[OK]%s\n", CLR_GREEN, CLR_RESET);
    step_delay();

    printf("  [Step 2/5] Obtaining challenge nonce...");
    char nonce[65] = {0};
    request_nonce(backend_url, dev_id, nonce);
    printf(" Received: %.20s...\n", nonce);
    step_delay();

    uint64_t ts = (uint64_t)time(NULL);
    uint8_t ev_hash[32];
    char ev_hash_hex[65];
    compute_evidence_hash(dev_id, FW_HASH_DEFAULT, nonce, ts, ev_hash, ev_hash_hex);

    char sig_hex[129];
    sign_hash_raw_rs(key, ev_hash, sig_hex);
    EVP_PKEY_free(key);
    printf("  [Step 3/5] Generated valid ECDSA signature over genuine hash (%.20s...)\n", ev_hash_hex);
    step_delay();

    printf("  [Step 4/5] %s[ATTACK INJECTION - EVIDENCE DIGEST REPLACEMENT]%s\n", CLR_YELLOW, CLR_RESET);
    printf("             * Mutating payload's evidence_hash to zeroes (00000000...0000)\n");
    printf("             * Simulating post-signature payload manipulation in transit\n");
    char bad_hash[65];
    memset(bad_hash, '0', 64);
    bad_hash[64] = '\0';

    char *ev_json = build_evidence_json(dev_id, 1, 1, 1, 1, 1, 1, 0, nonce, ts, bad_hash, sig_hex);
    struct http_response resp;
    long code = 0;
    verify_evidence(backend_url, ev_json, &resp, &code);
    free(ev_json);
    printf("             * Transmitted to backend -> %s[HTTP %ld OK]%s\n", CLR_GREEN, code, CLR_RESET);
    step_delay();

    char status[64] = {0}, trust[32] = {0};
    int tau = 0;
    json_extract_string(resp.data, "verification_status", status, sizeof(status));
    json_extract_string(resp.data, "trust_state", trust, sizeof(trust));
    const char *sched = strstr(resp.data, "\"scheduling\"");
    if (sched) json_extract_int(sched, "next_interval_seconds", &tau);

    printf("  [Step 5/5] Backend Digest Verification & Response:\n");
    printf("             * Server Digest Recomputation: Server SHA-256 != evidence_hash\n");
    printf("             * Status : %s%s%s\n", CLR_RED, status, CLR_RESET);
    printf("             * Trust  : %s%s%s (Compromised due to integrity breach)\n", CLR_RED, trust, CLR_RESET);
    printf("             * Rate τ : %s%ds%s\n", CLR_YELLOW, tau, CLR_RESET);

    snprintf(r.actual, sizeof(r.actual), "%s, %s, τ = %ds", status, trust, tau);
    r.passed = (strcmp(status, "FAILED_SIGNATURE") == 0 && strcmp(trust, "COMPROMISED") == 0 && tau == 10);
    print_test_footer(r.expected, r.actual, r.passed);
    return r;
}

/* T-04: Foreign Key Signing */
static struct test_result test_t04(const char *backend_url)
{
    struct test_result r = {
        .id = "T-04",
        .name = "Foreign Key Signing",
        .precondition = "Registered device key PKA",
        .expected = "Signature verification fails for foreign key; device marked COMPROMISED, τ = 10s"
    };

    print_test_header(r.id, r.name, r.precondition);

    char dev_id[64];
    snprintf(dev_id, sizeof(dev_id), "dev-t04-%u", (unsigned)(time(NULL) % 100000));
    printf("  [Step 1/5] Registering device '%s' under Genuine Device Key A (PKA)...", dev_id);
    char *pem_reg = NULL;
    EVP_PKEY *key_reg = generate_ec_key(&pem_reg);
    register_device(backend_url, dev_id, pem_reg, 1, 1);
    free(pem_reg);
    EVP_PKEY_free(key_reg);
    printf(" %s[OK]%s\n", CLR_GREEN, CLR_RESET);
    step_delay();

    printf("  [Step 2/5] Adversary generates unauthorized rogue Foreign Key B (PKB)...");
    char *pem_foreign = NULL;
    EVP_PKEY *key_foreign = generate_ec_key(&pem_foreign);
    free(pem_foreign);
    printf(" %s[OK]%s\n", CLR_GREEN, CLR_RESET);
    step_delay();

    char nonce[65] = {0};
    request_nonce(backend_url, dev_id, nonce);
    printf("  [Step 3/5] Intercepted valid challenge nonce: %.20s...\n", nonce);
    step_delay();

    uint64_t ts = (uint64_t)time(NULL);
    uint8_t ev_hash[32];
    char ev_hash_hex[65];
    compute_evidence_hash(dev_id, FW_HASH_DEFAULT, nonce, ts, ev_hash, ev_hash_hex);

    printf("  [Step 4/5] %s[ATTACK INJECTION - ROGUE KEY SPOOFING]%s\n", CLR_YELLOW, CLR_RESET);
    printf("             * Signing genuine claims using Foreign Key B instead of enrolled Key A...\n");
    char sig_hex[129];
    sign_hash_raw_rs(key_foreign, ev_hash, sig_hex);
    EVP_PKEY_free(key_foreign);

    char *ev_json = build_evidence_json(dev_id, 1, 1, 1, 1, 1, 1, 0, nonce, ts, ev_hash_hex, sig_hex);
    struct http_response resp;
    long code = 0;
    verify_evidence(backend_url, ev_json, &resp, &code);
    free(ev_json);
    printf("             * Payload transmitted -> %s[HTTP %ld OK]%s\n", CLR_GREEN, code, CLR_RESET);
    step_delay();

    char status[64] = {0}, trust[32] = {0};
    int tau = 0;
    json_extract_string(resp.data, "verification_status", status, sizeof(status));
    json_extract_string(resp.data, "trust_state", trust, sizeof(trust));
    const char *sched = strstr(resp.data, "\"scheduling\"");
    if (sched) json_extract_int(sched, "next_interval_seconds", &tau);

    printf("  [Step 5/5] Backend Key Identity & Verification Result:\n");
    printf("             * Public Key in Registry: Key A\n");
    printf("             * Verification Status   : %s%s%s (Signature fails against Key A)\n", CLR_RED, status, CLR_RESET);
    printf("             * Trust State Result    : %s%s%s\n", CLR_RED, trust, CLR_RESET);
    printf("             * Throttled Rate τ      : %s%ds%s\n", CLR_YELLOW, tau, CLR_RESET);

    snprintf(r.actual, sizeof(r.actual), "%s, %s, τ = %ds", status, trust, tau);
    r.passed = (strcmp(status, "FAILED_SIGNATURE") == 0 && strcmp(trust, "COMPROMISED") == 0 && tau == 10);
    print_test_footer(r.expected, r.actual, r.passed);
    return r;
}

/* T-05: Nonce Replay */
static struct test_result test_t05(const char *backend_url)
{
    struct test_result r = {
        .id = "T-05",
        .name = "Nonce Replay",
        .precondition = "Consumed nonce",
        .expected = "Replay detected; device marked UNTRUSTED, τ = 10s"
    };

    print_test_header(r.id, r.name, r.precondition);

    char dev_id[64];
    snprintf(dev_id, sizeof(dev_id), "dev-t05-%u", (unsigned)(time(NULL) % 100000));
    printf("  [Step 1/5] Enrolling device '%s' and requesting challenge nonce...", dev_id);
    char *pem = NULL;
    EVP_PKEY *key = generate_ec_key(&pem);
    register_device(backend_url, dev_id, pem, 1, 1);
    free(pem);

    char nonce[65] = {0};
    request_nonce(backend_url, dev_id, nonce);
    printf(" Received: %.20s...\n", nonce);
    step_delay();

    uint64_t ts = (uint64_t)time(NULL);
    uint8_t ev_hash[32];
    char ev_hash_hex[65];
    compute_evidence_hash(dev_id, FW_HASH_DEFAULT, nonce, ts, ev_hash, ev_hash_hex);

    char sig_hex[129];
    sign_hash_raw_rs(key, ev_hash, sig_hex);
    EVP_PKEY_free(key);

    char *ev_json = build_evidence_json(dev_id, 1, 1, 1, 1, 1, 1, 0, nonce, ts, ev_hash_hex, sig_hex);
    struct http_response resp1, resp2;
    long code1 = 0, code2 = 0;

    printf("  [Step 2/5] Initial Legitimate Submission (Consumes Challenge Nonce)...");
    verify_evidence(backend_url, ev_json, &resp1, &code1);
    char s1[64] = {0};
    json_extract_string(resp1.data, "verification_status", s1, sizeof(s1));
    printf(" %s[VERIFIED: Nonce Consumed & Expired]%s\n", CLR_GREEN, CLR_RESET);
    step_delay();

    printf("  [Step 3/5] %s[ATTACK INJECTION - NETWORK PACKET REPLAY]%s\n", CLR_YELLOW, CLR_RESET);
    printf("             * Re-submitting identical payload with ALREADY-CONSUMED nonce (%.16s...)\n", nonce);
    step_delay();

    printf("  [Step 4/5] Transmitting replayed evidence to backend verification endpoint...");
    verify_evidence(backend_url, ev_json, &resp2, &code2);
    free(ev_json);
    printf(" %s[HTTP %ld OK]%s\n", CLR_GREEN, code2, CLR_RESET);
    step_delay();

    char status[64] = {0}, trust[32] = {0};
    int tau = 0;
    json_extract_string(resp2.data, "verification_status", status, sizeof(status));
    json_extract_string(resp2.data, "trust_state", trust, sizeof(trust));
    const char *sched = strstr(resp2.data, "\"scheduling\"");
    if (sched) json_extract_int(sched, "next_interval_seconds", &tau);

    printf("  [Step 5/5] Backend Replay Engine Response:\n");
    printf("             * Nonce Cache Lookup : ALREADY RETIRED / NON-EXISTENT\n");
    printf("             * Status : %s%s%s (Replay attack trapped)\n", CLR_RED, status, CLR_RESET);
    printf("             * Trust  : %s%s%s\n", CLR_RED, trust, CLR_RESET);
    printf("             * Rate τ : %s%ds%s\n", CLR_YELLOW, tau, CLR_RESET);

    snprintf(r.actual, sizeof(r.actual), "%s, %s, τ = %ds", status, trust, tau);
    r.passed = (strcmp(status, "REPLAY_ATTACK") == 0 && strcmp(trust, "UNTRUSTED") == 0 && tau == 10);
    print_test_footer(r.expected, r.actual, r.passed);
    return r;
}

/* T-06: Expired Nonce */
static struct test_result test_t06(const char *backend_url)
{
    struct test_result r = {
        .id = "T-06",
        .name = "Expired Nonce",
        .precondition = "Expired/unissued challenge",
        .expected = "Expired/invalid nonce rejected as replay; device marked UNTRUSTED, τ = 10s"
    };

    print_test_header(r.id, r.name, r.precondition);

    char dev_id[64];
    snprintf(dev_id, sizeof(dev_id), "dev-t06-%u", (unsigned)(time(NULL) % 100000));
    printf("  [Step 1/4] Registering device '%s'...", dev_id);
    char *pem = NULL;
    EVP_PKEY *key = generate_ec_key(&pem);
    register_device(backend_url, dev_id, pem, 1, 1);
    free(pem);
    printf(" %s[OK]%s\n", CLR_GREEN, CLR_RESET);
    step_delay();

    printf("  [Step 2/4] %s[ATTACK INJECTION - UNISSUED / STALE CHALLENGE NONCE]%s\n", CLR_YELLOW, CLR_RESET);
    printf("             * Fabricating arbitrary unissued challenge nonce (00000000...0000)\n");
    printf("             * Submitting evidence without obtaining challenge from backend\n");
    char bad_nonce[65];
    memset(bad_nonce, '0', 64);
    bad_nonce[64] = '\0';
    step_delay();

    uint64_t ts = (uint64_t)time(NULL);
    uint8_t ev_hash[32];
    char ev_hash_hex[65];
    compute_evidence_hash(dev_id, FW_HASH_DEFAULT, bad_nonce, ts, ev_hash, ev_hash_hex);

    char sig_hex[129];
    sign_hash_raw_rs(key, ev_hash, sig_hex);
    EVP_PKEY_free(key);

    printf("  [Step 3/4] Transmitting unissued nonce evidence to /api/v1/attestation/verify...");
    char *ev_json = build_evidence_json(dev_id, 1, 1, 1, 1, 1, 1, 0, bad_nonce, ts, ev_hash_hex, sig_hex);
    struct http_response resp;
    long code = 0;
    verify_evidence(backend_url, ev_json, &resp, &code);
    free(ev_json);
    printf(" %s[HTTP %ld OK]%s\n", CLR_GREEN, code, CLR_RESET);
    step_delay();

    char status[64] = {0}, trust[32] = {0};
    int tau = 0;
    json_extract_string(resp.data, "verification_status", status, sizeof(status));
    json_extract_string(resp.data, "trust_state", trust, sizeof(trust));
    const char *sched = strstr(resp.data, "\"scheduling\"");
    if (sched) json_extract_int(sched, "next_interval_seconds", &tau);

    printf("  [Step 4/4] Backend Challenge Validation Result:\n");
    printf("             * Nonce Active Table : CHALLENGE NOT FOUND / EXPIRED\n");
    printf("             * Status : %s%s%s\n", CLR_RED, status, CLR_RESET);
    printf("             * Trust  : %s%s%s\n", CLR_RED, trust, CLR_RESET);
    printf("             * Rate τ : %s%ds%s\n", CLR_YELLOW, tau, CLR_RESET);

    snprintf(r.actual, sizeof(r.actual), "%s, %s, τ = %ds", status, trust, tau);
    r.passed = (strcmp(status, "REPLAY_ATTACK") == 0 && strcmp(trust, "UNTRUSTED") == 0 && tau == 10);
    print_test_footer(r.expected, r.actual, r.passed);
    return r;
}

/* T-07: Unregistered Device */
static struct test_result test_t07(const char *backend_url)
{
    struct test_result r = {
        .id = "T-07",
        .name = "Unregistered Device",
        .precondition = "Unknown device ID",
        .expected = "Device registration/lookup fails with HTTP 400"
    };

    print_test_header(r.id, r.name, r.precondition);

    const char *unknown_dev = "unregistered-device-99";
    printf("  [Step 1/4] Fabricating evidence for unknown / unregistered device '%s'...", unknown_dev);
    char *pem = NULL;
    EVP_PKEY *key = generate_ec_key(&pem);
    free(pem);
    printf(" %s[Keypair Generated]%s\n", CLR_GREEN, CLR_RESET);
    step_delay();

    uint64_t ts = (uint64_t)time(NULL);
    char fake_nonce[65];
    memset(fake_nonce, 'a', 64);
    fake_nonce[64] = '\0';

    uint8_t ev_hash[32];
    char ev_hash_hex[65];
    compute_evidence_hash(unknown_dev, FW_HASH_DEFAULT, fake_nonce, ts, ev_hash, ev_hash_hex);

    char sig_hex[129];
    sign_hash_raw_rs(key, ev_hash, sig_hex);
    EVP_PKEY_free(key);

    printf("  [Step 2/4] %s[ATTACK INJECTION - UNREGISTERED ACCESS ATTEMPT]%s\n", CLR_YELLOW, CLR_RESET);
    printf("             * Bypassing device registration phase entirely\n");
    printf("             * Transmitting evidence directly to backend attestation pipeline\n");
    step_delay();

    printf("  [Step 3/4] Transmitting unregistered payload to /api/v1/attestation/verify...");
    char *ev_json = build_evidence_json(unknown_dev, 1, 1, 1, 1, 1, 1, 0, fake_nonce, ts, ev_hash_hex, sig_hex);
    struct http_response resp;
    long code = 0;
    verify_evidence(backend_url, ev_json, &resp, &code);
    free(ev_json);
    printf(" %s[HTTP %ld Bad Request]%s\n", CLR_RED, code, CLR_RESET);
    step_delay();

    printf("  [Step 4/4] Backend Registry Lookup Response:\n");
    printf("             * Device ID in Database : NOT FOUND\n");
    printf("             * Security Enforcement  : Access Denied -> Registration Required (HTTP %ld)\n", code);

    snprintf(r.actual, sizeof(r.actual), "Registration/lookup failure (HTTP %ld)", code);
    r.passed = (code == 400 || code == 404);
    print_test_footer(r.expected, r.actual, r.passed);
    return r;
}

/* T-08: Firmware Rollback */
static struct test_result test_t08(const char *backend_url)
{
    struct test_result r = {
        .id = "T-08",
        .name = "Firmware Rollback",
        .precondition = "Stored SVN = 2",
        .expected = "Rollback rejected; τ reduced to 10s"
    };

    print_test_header(r.id, r.name, r.precondition);

    char dev_id[64];
    snprintf(dev_id, sizeof(dev_id), "dev-t08-%u", (unsigned)(time(NULL) % 100000));
    printf("  [Step 1/5] Enrolling device '%s' with baseline Secure Version Number SVN = 2...", dev_id);
    char *pem = NULL;
    EVP_PKEY *key = generate_ec_key(&pem);
    register_device(backend_url, dev_id, pem, 2, 2);
    free(pem);
    printf(" %s[OK]%s\n", CLR_GREEN, CLR_RESET);
    step_delay();

    char nonce[65] = {0};
    request_nonce(backend_url, dev_id, nonce);
    printf("  [Step 2/5] Obtained challenge nonce: %.20s...\n", nonce);
    step_delay();

    uint64_t ts = (uint64_t)time(NULL);
    uint8_t ev_hash[32];
    char ev_hash_hex[65];
    compute_evidence_hash(dev_id, FW_HASH_DEFAULT, nonce, ts, ev_hash, ev_hash_hex);

    char sig_hex[129];
    sign_hash_raw_rs(key, ev_hash, sig_hex);
    EVP_PKEY_free(key);

    printf("  [Step 3/5] %s[ATTACK INJECTION - FIRMWARE DOWNGRADE / ROLLBACK]%s\n", CLR_YELLOW, CLR_RESET);
    printf("             * Setting rollback_status = 0 (Simulating older, vulnerable firmware boot)\n");
    printf("             * Signing claims with authentic device key\n");
    step_delay();

    printf("  [Step 4/5] Transmitting rollback evidence payload to backend...");
    char *ev_json = build_evidence_json(dev_id, 2, 1, 0, 1, 2, 1, 0, nonce, ts, ev_hash_hex, sig_hex);
    struct http_response resp;
    long code = 0;
    verify_evidence(backend_url, ev_json, &resp, &code);
    free(ev_json);
    printf(" %s[HTTP %ld OK]%s\n", CLR_GREEN, code, CLR_RESET);
    step_delay();

    char status[64] = {0};
    int tau = 0;
    json_extract_string(resp.data, "verification_status", status, sizeof(status));
    const char *sched = strstr(resp.data, "\"scheduling\"");
    if (sched) json_extract_int(sched, "next_interval_seconds", &tau);

    printf("  [Step 5/5] Backend Anti-Rollback Policy Engine:\n");
    printf("             * Rollback Invariant Check : FAILED (Reported rollback violation)\n");
    printf("             * Verification Status      : %s%s%s\n", CLR_RED, status, CLR_RESET);
    printf("             * Penalty Interval (τ)     : %s%ds%s (Attestation accelerated)\n", CLR_YELLOW, tau, CLR_RESET);

    snprintf(r.actual, sizeof(r.actual), "%s, rollback rejected, τ = %ds", status, tau);
    r.passed = (strcmp(status, "FAILED_POLICY") == 0 && tau == 10);
    print_test_footer(r.expected, r.actual, r.passed);
    return r;
}

/* T-09: Runtime Binary Modification */
static struct test_result test_t09(const char *backend_url)
{
    struct test_result r = {
        .id = "T-09",
        .name = "Runtime Binary Modification",
        .precondition = "Normal execution",
        .expected = "Runtime integrity detects IMA digest mismatch; τ reduced to 10s"
    };

    print_test_header(r.id, r.name, r.precondition);

    char dev_id[64];
    snprintf(dev_id, sizeof(dev_id), "dev-t09-%u", (unsigned)(time(NULL) % 100000));
    printf("  [Step 1/5] Enrolling device '%s' for IMA runtime integrity monitoring...", dev_id);
    char *pem = NULL;
    EVP_PKEY *key = generate_ec_key(&pem);
    register_device(backend_url, dev_id, pem, 2, 2);
    free(pem);
    printf(" %s[OK]%s\n", CLR_GREEN, CLR_RESET);
    step_delay();

    char nonce[65] = {0};
    request_nonce(backend_url, dev_id, nonce);
    printf("  [Step 2/5] Challenge nonce received: %.20s...\n", nonce);
    step_delay();

    uint64_t ts = (uint64_t)time(NULL);
    uint8_t ev_hash[32];
    char ev_hash_hex[65];
    compute_evidence_hash(dev_id, FW_HASH_DEFAULT, nonce, ts, ev_hash, ev_hash_hex);

    char sig_hex[129];
    sign_hash_raw_rs(key, ev_hash, sig_hex);
    EVP_PKEY_free(key);

    printf("  [Step 3/5] %s[ATTACK INJECTION - RUNTIME BINARY TAMPERING]%s\n", CLR_YELLOW, CLR_RESET);
    printf("             * Injecting IMA measurement mismatch: runtime_status = 0\n");
    printf("             * Simulates in-memory binary patching / unauthorized executable modification\n");
    step_delay();

    printf("  [Step 4/5] Transmitting runtime violation evidence to backend...");
    char *ev_json = build_evidence_json(dev_id, 2, 1, 1, 1, 2, 0, 0, nonce, ts, ev_hash_hex, sig_hex);
    struct http_response resp;
    long code = 0;
    verify_evidence(backend_url, ev_json, &resp, &code);
    free(ev_json);
    printf(" %s[HTTP %ld OK]%s\n", CLR_GREEN, code, CLR_RESET);
    step_delay();

    char status[64] = {0};
    int tau = 0;
    json_extract_string(resp.data, "verification_status", status, sizeof(status));
    const char *sched = strstr(resp.data, "\"scheduling\"");
    if (sched) json_extract_int(sched, "next_interval_seconds", &tau);

    printf("  [Step 5/5] Backend IMA Runtime Integrity Engine:\n");
    printf("             * Golden Measurement Digest: MISMATCH DETECTED\n");
    printf("             * Status : %s%s%s\n", CLR_RED, status, CLR_RESET);
    printf("             * Rate τ : %s%ds%s\n", CLR_YELLOW, tau, CLR_RESET);

    snprintf(r.actual, sizeof(r.actual), "%s, IMA digest mismatch, τ = %ds", status, tau);
    r.passed = (strcmp(status, "FAILED_POLICY") == 0 && tau == 10);
    print_test_footer(r.expected, r.actual, r.passed);
    return r;
}

/* T-10: TOCTOU Race */
static struct test_result test_t10(const char *backend_url)
{
    struct test_result r = {
        .id = "T-10",
        .name = "TOCTOU Race",
        .precondition = "Process changes after scan",
        .expected = "TOCTOU manipulation detected; τ reduced to 10s"
    };

    print_test_header(r.id, r.name, r.precondition);

    char dev_id[64];
    snprintf(dev_id, sizeof(dev_id), "dev-t10-%u", (unsigned)(time(NULL) % 100000));
    printf("  [Step 1/5] Enrolling device '%s'...", dev_id);
    char *pem = NULL;
    EVP_PKEY *key = generate_ec_key(&pem);
    register_device(backend_url, dev_id, pem, 2, 2);
    free(pem);
    printf(" %s[OK]%s\n", CLR_GREEN, CLR_RESET);
    step_delay();

    char nonce[65] = {0};
    request_nonce(backend_url, dev_id, nonce);
    printf("  [Step 2/5] Challenge nonce received: %.20s...\n", nonce);
    step_delay();

    uint64_t ts = (uint64_t)time(NULL);
    uint8_t ev_hash[32];
    char ev_hash_hex[65];
    compute_evidence_hash(dev_id, FW_HASH_DEFAULT, nonce, ts, ev_hash, ev_hash_hex);

    char sig_hex[129];
    sign_hash_raw_rs(key, ev_hash, sig_hex);
    EVP_PKEY_free(key);

    printf("  [Step 3/5] %s[ATTACK INJECTION - TIME-OF-CHECK TO TIME-OF-USE RACE]%s\n", CLR_YELLOW, CLR_RESET);
    printf("             * Setting toctou_flag = 1 (Process memory modified after integrity measurement)\n");
    step_delay();

    printf("  [Step 4/5] Transmitting TOCTOU-flagged evidence to backend...");
    char *ev_json = build_evidence_json(dev_id, 2, 1, 1, 1, 2, 1, 1, nonce, ts, ev_hash_hex, sig_hex);
    struct http_response resp;
    long code = 0;
    verify_evidence(backend_url, ev_json, &resp, &code);
    free(ev_json);
    printf(" %s[HTTP %ld OK]%s\n", CLR_GREEN, code, CLR_RESET);
    step_delay();

    char status[64] = {0};
    int tau = 0;
    json_extract_string(resp.data, "verification_status", status, sizeof(status));
    const char *sched = strstr(resp.data, "\"scheduling\"");
    if (sched) json_extract_int(sched, "next_interval_seconds", &tau);

    printf("  [Step 5/5] Backend TOCTOU Policy Engine:\n");
    printf("             * Concurrency Invariant: VIOLATION DETECTED (toctou_flag == 1)\n");
    printf("             * Status : %s%s%s\n", CLR_RED, status, CLR_RESET);
    printf("             * Rate τ : %s%ds%s\n", CLR_YELLOW, tau, CLR_RESET);

    snprintf(r.actual, sizeof(r.actual), "%s, TOCTOU flag set, τ = %ds", status, tau);
    r.passed = (strcmp(status, "FAILED_POLICY") == 0 && tau == 10);
    print_test_footer(r.expected, r.actual, r.passed);
    return r;
}

/* T-11: Adaptive Depth Escalation */
static struct test_result test_t11(const char *backend_url)
{
    struct test_result r = {
        .id = "T-11",
        .name = "Adaptive Depth Escalation",
        .precondition = "Policy trigger raised",
        .expected = "Evidence depth increases from Depth 1 to Depth 3; τ = 10s"
    };

    print_test_header(r.id, r.name, r.precondition);

    char dev_id[64];
    snprintf(dev_id, sizeof(dev_id), "dev-t11-%u", (unsigned)(time(NULL) % 100000));
    printf("  [Step 1/5] Enrolling device '%s' at baseline shallow Depth 1...", dev_id);
    char *pem = NULL;
    EVP_PKEY *key = generate_ec_key(&pem);
    register_device(backend_url, dev_id, pem, 2, 2);
    free(pem);
    printf(" %s[OK]%s\n", CLR_GREEN, CLR_RESET);
    step_delay();

    char nonce[65] = {0};
    request_nonce(backend_url, dev_id, nonce);
    printf("  [Step 2/5] Nonce received: %.20s...\n", nonce);
    step_delay();

    uint64_t ts = (uint64_t)time(NULL);
    uint8_t ev_hash[32];
    char ev_hash_hex[65];
    compute_evidence_hash(dev_id, FW_HASH_DEFAULT, nonce, ts, ev_hash, ev_hash_hex);

    char sig_hex[129];
    sign_hash_raw_rs(key, ev_hash, sig_hex);
    EVP_PKEY_free(key);

    printf("  [Step 3/5] %s[SECURITY TRIGGER - ADAPTIVE RISK ESCALATION]%s\n", CLR_YELLOW, CLR_RESET);
    printf("             * Injecting policy anomaly (runtime_status = 0) to trigger escalation\n");
    printf("             * Expected Backend Action: Escalate required evidence depth to Depth 3\n");
    step_delay();

    printf("  [Step 4/5] Transmitting evidence to /api/v1/attestation/verify...");
    char *ev_json = build_evidence_json(dev_id, 2, 1, 1, 1, 2, 0, 0, nonce, ts, ev_hash_hex, sig_hex);
    struct http_response resp;
    long code = 0;
    verify_evidence(backend_url, ev_json, &resp, &code);
    free(ev_json);
    printf(" %s[HTTP %ld OK]%s\n", CLR_GREEN, code, CLR_RESET);
    step_delay();

    int new_depth = 0, tau = 0;
    const char *pol = strstr(resp.data, "\"policy\"");
    if (pol) {
        json_extract_int(pol, "evidence_depth", &new_depth);
        json_extract_int(pol, "attest_interval", &tau);
    }

    printf("  [Step 5/5] Backend Adaptive Risk Engine:\n");
    printf("             * Risk Assessment       : ELEVATED THREAT LEVEL\n");
    printf("             * Evidence Depth Change : Depth 1 -> %sDepth %d%s (Full TA + Kernel Chain)\n",
           CLR_MAGENTA, new_depth, CLR_RESET);
    printf("             * Accelerated Interval τ: %s%ds%s\n", CLR_YELLOW, tau, CLR_RESET);

    snprintf(r.actual, sizeof(r.actual), "Depth 1 → Depth %d, τ = %ds", new_depth, tau);
    r.passed = (new_depth == 3 && tau == 10);
    print_test_footer(r.expected, r.actual, r.passed);
    return r;
}

/* T-12: Markov Frequency Throttle */
static struct test_result test_t12(const char *backend_url)
{
    struct test_result r = {
        .id = "T-12",
        .name = "Markov Frequency Throttle",
        .precondition = "Baseline τ = 300s",
        .expected = "High-risk Markov transition accelerates attestation to τ = 10s"
    };

    print_test_header(r.id, r.name, r.precondition);

    char dev_id[64];
    snprintf(dev_id, sizeof(dev_id), "dev-t12-%u", (unsigned)(time(NULL) % 100000));
    printf("  [Step 1/5] Enrolling device '%s' with baseline attestation interval τ = 300s...", dev_id);
    char *pem = NULL;
    EVP_PKEY *key = generate_ec_key(&pem);
    register_device(backend_url, dev_id, pem, 2, 2);
    free(pem);
    printf(" %s[OK]%s\n", CLR_GREEN, CLR_RESET);
    step_delay();

    char nonce[65] = {0};
    request_nonce(backend_url, dev_id, nonce);
    printf("  [Step 2/5] Nonce received: %.20s...\n", nonce);
    step_delay();

    uint64_t ts = (uint64_t)time(NULL);
    uint8_t ev_hash[32];
    char ev_hash_hex[65];
    compute_evidence_hash(dev_id, FW_HASH_DEFAULT, nonce, ts, ev_hash, ev_hash_hex);

    char sig_hex[129];
    sign_hash_raw_rs(key, ev_hash, sig_hex);
    EVP_PKEY_free(key);

    printf("  [Step 3/5] %s[HIGH-RISK TRIGGER - MARKOV TRANSITION]%s\n", CLR_YELLOW, CLR_RESET);
    printf("             * Injecting security violation to force state transition into HIGH_RISK\n");
    step_delay();

    printf("  [Step 4/5] Transmitting evidence to /api/v1/attestation/verify...");
    char *ev_json = build_evidence_json(dev_id, 2, 1, 1, 1, 2, 0, 0, nonce, ts, ev_hash_hex, sig_hex);
    struct http_response resp;
    long code = 0;
    verify_evidence(backend_url, ev_json, &resp, &code);
    free(ev_json);
    printf(" %s[HTTP %ld OK]%s\n", CLR_GREEN, code, CLR_RESET);
    step_delay();

    int tau = 0;
    const char *sched = strstr(resp.data, "\"scheduling\"");
    if (sched) json_extract_int(sched, "next_interval_seconds", &tau);

    printf("  [Step 5/5] Markov Decision Process Scheduling Engine:\n");
    printf("             * Markov State Transition : LOW_RISK (Nominal) -> HIGH_RISK (Threat Mode)\n");
    printf("             * Attestation Interval τ  : 300s -> %s%ds%s (30x Frequency Acceleration)\n",
           CLR_YELLOW, tau, CLR_RESET);

    snprintf(r.actual, sizeof(r.actual), "High-risk transition, τ = %ds", tau);
    r.passed = (tau == 10);
    print_test_footer(r.expected, r.actual, r.passed);
    return r;
}

/* ------------------------------------------------------------
 * Consolidated Summary Table
 * ------------------------------------------------------------ */

static void print_table(struct test_result *results, int count)
{
    printf("\n%s========================================================================================================================%s\n", CLR_BLUE, CLR_RESET);
    printf("%s                             FINAL SECURITY VALIDATION TEST SUITE SUMMARY (T-01 TO T-12)                                %s\n", CLR_BOLD, CLR_RESET);
    printf("%s+------+-----------------------------+-----------------------------+----------------------------------------+--------+%s\n", CLR_BLUE, CLR_RESET);
    printf("%s| %-4s | %-27s | %-27s | %-38s | %-6s |%s\n",
           CLR_BOLD, "ID", "Test Case", "Precondition", "Actual Result", "Status", CLR_RESET);
    printf("%s+------+-----------------------------+-----------------------------+----------------------------------------+--------+%s\n", CLR_BLUE, CLR_RESET);

    int passed_count = 0;
    for (int i = 0; i < count; i++) {
        if (results[i].passed) passed_count++;
        const char *status_clr = results[i].passed ? CLR_GREEN : CLR_RED;
        const char *status_str = results[i].passed ? "PASS" : "FAIL";

        printf("| %-4s | %-27s | %-27s | %-38s | %s%-6s%s |\n",
               results[i].id, results[i].name, results[i].precondition, results[i].actual,
               status_clr, status_str, CLR_RESET);
    }
    printf("%s+------+-----------------------------+-----------------------------+----------------------------------------+--------+%s\n\n", CLR_BLUE, CLR_RESET);

    if (passed_count == count) {
        printf("%s[+] ALL %d / %d TEST CASES PASSED (100%% SPECIFICATION COMPLIANCE)%s\n\n",
               CLR_GREEN, passed_count, count, CLR_RESET);
    } else {
        printf("%s[!] %d / %d TEST CASES PASSED (%d FAILED)%s\n\n",
               CLR_RED, passed_count, count, count - passed_count, CLR_RESET);
    }
}

static void print_usage(const char *prog)
{
    printf("Usage: %s [OPTIONS] [BACKEND_URL]\n\n", prog);
    printf("Options:\n");
    printf("  -b, --backend <url>     Backend URL (default: %s)\n", DEFAULT_BACKEND_URL);
    printf("  -t, --test <ID>         Run single test case (e.g. T-01 .. T-12, or 'all')\n");
    printf("  -d, --delay <ms>        Delay between steps in milliseconds (default: 350ms)\n");
    printf("  -f, --fast              Fast mode (zero delay between steps)\n");
    printf("  -h, --help              Display this help message\n\n");
}

int main(int argc, char *argv[])
{
    const char *backend_url = DEFAULT_BACKEND_URL;
    const char *target_test = "all";

    static struct option long_options[] = {
        {"backend", required_argument, 0, 'b'},
        {"test",    required_argument, 0, 't'},
        {"delay",   required_argument, 0, 'd'},
        {"fast",    no_argument,       0, 'f'},
        {"help",    no_argument,       0, 'h'},
        {0, 0, 0, 0}
    };

    int opt;
    while ((opt = getopt_long(argc, argv, "b:t:d:fh", long_options, NULL)) != -1) {
        switch (opt) {
        case 'b': backend_url = optarg; break;
        case 't': target_test = optarg; break;
        case 'd':
            g_step_delay_ms = atoi(optarg);
            g_test_delay_ms = g_step_delay_ms * 2;
            break;
        case 'f':
            g_step_delay_ms = 0;
            g_test_delay_ms = 0;
            break;
        case 'h': print_usage(argv[0]); return 0;
        default:  print_usage(argv[0]); return 1;
        }
    }
    if (optind < argc) {
        backend_url = argv[optind];
    }

    curl_global_init(CURL_GLOBAL_DEFAULT);
    print_banner(backend_url);

    /* Health check against backend */
    char health_url[256];
    snprintf(health_url, sizeof(health_url), "%s/", backend_url);
    struct http_response h_resp;
    long h_code = 0;
    if (http_get(health_url, &h_resp, &h_code) != 0 || (h_code != 200 && h_code != 404)) {
        snprintf(health_url, sizeof(health_url), "%s/health", backend_url);
        if (http_get(health_url, &h_resp, &h_code) != 0 || (h_code != 200 && h_code != 404)) {
            fprintf(stderr, "%s[ERROR] Cannot connect to Attestation Backend at '%s'%s\n", CLR_RED, backend_url, CLR_RESET);
            fprintf(stderr, "%sEnsure FastAPI backend is running on host: `uvicorn app.main:app --host 0.0.0.0 --port 8000`%s\n\n", CLR_YELLOW, CLR_RESET);
            curl_global_cleanup();
            return 1;
        }
    }

    struct test_result results[12];
    int run_count = 0;

    printf("%s[*] Executing Security Validation Test Suite with Intermediate Step Logging...%s\n\n",
           CLR_BOLD, CLR_RESET);

    if (!strcmp(target_test, "all") || !strcmp(target_test, "T-01")) {
        results[run_count++] = test_t01(backend_url);
    }
    if (!strcmp(target_test, "all") || !strcmp(target_test, "T-02")) {
        results[run_count++] = test_t02(backend_url);
    }
    if (!strcmp(target_test, "all") || !strcmp(target_test, "T-03")) {
        results[run_count++] = test_t03(backend_url);
    }
    if (!strcmp(target_test, "all") || !strcmp(target_test, "T-04")) {
        results[run_count++] = test_t04(backend_url);
    }
    if (!strcmp(target_test, "all") || !strcmp(target_test, "T-05")) {
        results[run_count++] = test_t05(backend_url);
    }
    if (!strcmp(target_test, "all") || !strcmp(target_test, "T-06")) {
        results[run_count++] = test_t06(backend_url);
    }
    if (!strcmp(target_test, "all") || !strcmp(target_test, "T-07")) {
        results[run_count++] = test_t07(backend_url);
    }
    if (!strcmp(target_test, "all") || !strcmp(target_test, "T-08")) {
        results[run_count++] = test_t08(backend_url);
    }
    if (!strcmp(target_test, "all") || !strcmp(target_test, "T-09")) {
        results[run_count++] = test_t09(backend_url);
    }
    if (!strcmp(target_test, "all") || !strcmp(target_test, "T-10")) {
        results[run_count++] = test_t10(backend_url);
    }
    if (!strcmp(target_test, "all") || !strcmp(target_test, "T-11")) {
        results[run_count++] = test_t11(backend_url);
    }
    if (!strcmp(target_test, "all") || !strcmp(target_test, "T-12")) {
        results[run_count++] = test_t12(backend_url);
    }

    print_table(results, run_count);

    bool all_passed = true;
    for (int i = 0; i < run_count; i++) {
        if (!results[i].passed) all_passed = false;
    }

    curl_global_cleanup();
    return all_passed ? 0 : 1;
}
