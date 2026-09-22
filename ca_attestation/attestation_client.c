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
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <dirent.h>
#include <tee_client_api.h>

#include "attestation_ta.h"

#define RI_COMPONENT_COUNT 2

static const char *measurement_paths[RI_COMPONENT_COUNT] = {
    "/usr/bin/attestation_client",
    "/usr/bin/ota_test_client"
};

static const char *measurement_ids[RI_COMPONENT_COUNT] = {
    "attestation-client",
    "ota-client"
};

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
    struct runtime_measurement measurements[RI_COMPONENT_COUNT])
{
    memset(measurements,
           0,
           sizeof(struct runtime_measurement) *
           RI_COMPONENT_COUNT);

    for (uint32_t i = 0;
         i < RI_COMPONENT_COUNT;
         i++) {

        strncpy(measurements[i].component_id,
                measurement_ids[i],
                RI_COMPONENT_ID_SIZE - 1);

        strncpy(measurements[i].object_path,
                measurement_paths[i],
                RI_PATH_SIZE - 1);

        measurements[i].measurement_version =
            RI_MEASUREMENT_VERSION;

        if (sha256_file(
                measurement_paths[i],
                measurements[i].sha256,
                &measurements[i].object_size) != 0) {

            fprintf(stderr,
                    "Runtime measurement failed for %s\n",
                    measurement_paths[i]);

            return -1;
        }

        char hash_hex[HASH_SIZE * 2 + 1];

        hex_encode(measurements[i].sha256,
                   HASH_SIZE,
                   hash_hex);

        printf("Runtime measurement: %s\n",
               measurement_paths[i]);

        printf("  size  : %u\n",
               measurements[i].object_size);

        printf("  sha256: %s\n",
               hash_hex);
    }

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

    uint32_t fw_version = 1;
    uint32_t patch_level = 1;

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
        }
    }

    uint8_t nonce[NONCE_SIZE];

    if (nonce_hex) {

        if (hex_decode(nonce_hex,
                       nonce,
                       NONCE_SIZE) != 0) {

            errx(1,
                 "invalid --nonce, expected %d hex bytes",
                 NONCE_SIZE);
        }

    } else {

        /* Development fallback nonce. */
        memset(nonce, 0x42, NONCE_SIZE);
    }

    /*
     * Collect runtime measurements in the normal world.
     */
    struct runtime_measurement measurements[RI_COMPONENT_COUNT];

    if (collect_runtime_measurements(measurements) != 0)
        errx(1,
             "runtime integrity collection failed");
    
    struct runtime_system_state runtime_system;
    struct runtime_process_state_set runtime_processes;
    

    if (collect_runtime_system_state(&runtime_system) != 0)
        errx(1,
            "runtime system-state collection failed");
        
    struct runtime_process_state attestation_process;
    struct runtime_process_state ota_process;

    if (collect_process_state(
            "attestation_client",
            &attestation_process) != 0)
        errx(1,
            "attestation process-state collection failed");

    if (collect_process_state(
            "ota_test_client",
            &ota_process) != 0)
        errx(1,
            "OTA process-state collection failed");
    
    printf("\nRuntime process state:\n");

printf("  attestation_client: running=%u pid=%u state=%c\n",
       attestation_process.running,
       attestation_process.pid,
       attestation_process.state ?
           attestation_process.state : 'N');

printf("  ota_test_client: running=%u pid=%u state=%c\n",
       ota_process.running,
       ota_process.pid,
       ota_process.state ?
           ota_process.state : 'N');

    TEEC_Result res;
    TEEC_Context ctx;
    TEEC_Session sess;
    TEEC_UUID uuid = TA_ATTESTATION_UUID;
    uint32_t err_origin;

    res = TEEC_InitializeContext(NULL, &ctx);

    if (res != TEEC_SUCCESS)
        errx(1,
             "TEEC_InitializeContext failed: 0x%x",
             res);

    res = TEEC_OpenSession(&ctx,
                           &sess,
                           &uuid,
                           TEEC_LOGIN_PUBLIC,
                           NULL,
                           NULL,
                           &err_origin);

    if (res != TEEC_SUCCESS)
        errx(1,
             "TEEC_OpenSession failed: "
             "0x%x origin 0x%x",
             res,
             err_origin);

    /*
 * Input format:
 *
 * [nonce:32]
 * [fw_version:4]
 * [patch_level:4]
 * [measurement_count:4]
 * [runtime_measurement[count]]
 * [runtime_system_state]
 */

    uint32_t measurement_count =
        RI_COMPONENT_COUNT;

    size_t measurements_size =
        sizeof(struct runtime_measurement) *
        measurement_count;

    size_t input_size =
    NONCE_SIZE +
    sizeof(uint32_t) +
    sizeof(uint32_t) +
    sizeof(uint32_t) +
    measurements_size +
    sizeof(struct runtime_system_state) +
    sizeof(struct runtime_process_state) +
    sizeof(struct runtime_process_state);

    uint8_t in_buf[input_size];

    size_t offset = 0;

    memcpy(in_buf + offset,
           nonce,
           NONCE_SIZE);

    offset += NONCE_SIZE;

    memcpy(in_buf + offset,
           &fw_version,
           sizeof(fw_version));

    offset += sizeof(fw_version);

    memcpy(in_buf + offset,
           &patch_level,
           sizeof(patch_level));

    offset += sizeof(patch_level);

    memcpy(in_buf + offset,
           &measurement_count,
           sizeof(measurement_count));

    offset += sizeof(measurement_count);

    memcpy(in_buf + offset,
           measurements,
           measurements_size);
    offset += measurements_size;

    /*
     * Runtime system state.
     */
    memcpy(in_buf + offset,
        &runtime_system,
        sizeof(runtime_system));

    

offset += sizeof(runtime_system);

memcpy(in_buf + offset,
       &attestation_process,
       sizeof(attestation_process));

offset += sizeof(attestation_process);

memcpy(in_buf + offset,
       &ota_process,
       sizeof(ota_process));

offset += sizeof(ota_process);


    printf("Measurement count: %u\n",
           measurement_count);

    printf("TA input size: %zu bytes\n",
           input_size);

    struct attestation_evidence ev;

    memset(&ev,
           0,
           sizeof(ev));

    TEEC_Operation op;

    memset(&op,
           0,
           sizeof(op));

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
    "{"
    "\"device_id\":\"%s\","
    "\"firmware_hash\":\"%s\","
    "\"boot_status\":%d,"
    "\"rollback_status\":%d,"
    "\"patch_level_status\":%d,"
    "\"security_patch_level\":%u,"
    "\"runtime_status\":%d,"
    "\"measurement_set_digest\":\"%s\","
    "\"runtime_system\":{"
        "\"uptime_seconds\":%llu,"
        "\"load_1min_x100\":%u,"
        "\"memory_available_kb\":%llu,"
        "\"attestation_client_running\":%u,"
        "\"ota_client_running\":%u"
    "},"
    "\"toctou_flag\":%d,"
    "\"nonce\":\"%s\","
    "\"timestamp\":%llu,"
    "\"evidence_hash\":\"%s\","
    "\"signature\":\"%s\""
    "}\n",

        ev.device_id,
        fw_hash_hex,
        ev.boot_status,
        ev.rollback_status,
        ev.patch_level_status,
        ev.security_patch_level,
        ev.runtime_status,
        measurement_digest_hex,
        (unsigned long long)ev.runtime_system.uptime_seconds,
ev.runtime_system.load_1min_x100,
(unsigned long long)ev.runtime_system.memory_available_kb,
ev.runtime_system.attestation_client_running,
ev.runtime_system.ota_client_running,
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