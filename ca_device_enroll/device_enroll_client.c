#include <curl/curl.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/obj_mac.h>

#include <tee_client_api.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "attestation_ta.h"

#define DEVICE_ID "qemu-device-01"
#define DEVICE_NAME "QEMU OP-TEE IoT Node"

#define FIRMWARE_VERSION 1
#define SECURITY_PATCH_LEVEL 1

#define BACKEND_URL \
    "http://10.0.2.2:8000/api/v1/devices/register"

#define RESPONSE_MAX 8192

static int sec1_to_pem(const uint8_t *sec1,
                       size_t sec1_len,
                       char **pem_out)
{
    EC_KEY *ec_key = NULL;
    EVP_PKEY *pkey = NULL;
    BIO *bio = NULL;
    BUF_MEM *bptr = NULL;

    if (!sec1 || !pem_out || sec1_len != PUBKEY_SEC1_SIZE)
        return -1;

    *pem_out = NULL;

    ec_key = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    if (!ec_key)
        goto fail;

    {
        const uint8_t *p = sec1;

        if (!o2i_ECPublicKey(&ec_key, &p, (long)sec1_len))
            goto fail;
    }

    pkey = EVP_PKEY_new();
    if (!pkey)
        goto fail;

    if (!EVP_PKEY_assign_EC_KEY(pkey, ec_key))
        goto fail;

    /*
     * Ownership of ec_key is transferred to pkey.
     */
    ec_key = NULL;

    bio = BIO_new(BIO_s_mem());
    if (!bio)
        goto fail;

    if (!PEM_write_bio_PUBKEY(bio, pkey))
        goto fail;

    BIO_get_mem_ptr(bio, &bptr);

    if (!bptr || !bptr->data || bptr->length == 0)
        goto fail;

    *pem_out = malloc(bptr->length + 1);
    if (!*pem_out)
        goto fail;

    memcpy(*pem_out, bptr->data, bptr->length);
    (*pem_out)[bptr->length] = '\0';

    BIO_free(bio);
    EVP_PKEY_free(pkey);

    return 0;

fail:
    if (ec_key)
        EC_KEY_free(ec_key);

    if (bio)
        BIO_free(bio);

    if (pkey)
        EVP_PKEY_free(pkey);

    free(*pem_out);
    *pem_out = NULL;

    return -1;
}

static int get_public_key_from_ta(uint8_t public_key[PUBKEY_SEC1_SIZE])
{
    TEEC_Context context;
    TEEC_Session session;
    TEEC_UUID uuid = TA_ATTESTATION_UUID;
    TEEC_Operation operation;
    TEEC_Result result;
    uint32_t origin;

    memset(&context, 0, sizeof(context));
    memset(&session, 0, sizeof(session));
    memset(&operation, 0, sizeof(operation));

    printf("[1] Opening Attestation TA...\n");

    result = TEEC_InitializeContext(NULL, &context);
    if (result != TEEC_SUCCESS) {
        fprintf(stderr,
                "TEEC_InitializeContext failed: 0x%x\n",
                result);
        return -1;
    }

    result = TEEC_OpenSession(
        &context,
        &session,
        &uuid,
        TEEC_LOGIN_PUBLIC,
        NULL,
        NULL,
        &origin);

    if (result != TEEC_SUCCESS) {
        fprintf(stderr,
                "TEEC_OpenSession failed: 0x%x origin=0x%x\n",
                result,
                origin);
        TEEC_FinalizeContext(&context);
        return -1;
    }

    printf("[2] Requesting device public key from secure world...\n");

    operation.paramTypes = TEEC_PARAM_TYPES(
        TEEC_MEMREF_TEMP_OUTPUT,
        TEEC_NONE,
        TEEC_NONE,
        TEEC_NONE);

    operation.params[0].tmpref.buffer = public_key;
    operation.params[0].tmpref.size = PUBKEY_SEC1_SIZE;

    result = TEEC_InvokeCommand(
        &session,
        TA_ATTESTATION_CMD_GET_PUBLIC_KEY,
        &operation,
        &origin);

    if (result != TEEC_SUCCESS) {
        fprintf(stderr,
                "GET_PUBLIC_KEY failed: 0x%x origin=0x%x\n",
                result,
                origin);

        TEEC_CloseSession(&session);
        TEEC_FinalizeContext(&context);
        return -1;
    }

    if (operation.params[0].tmpref.size != PUBKEY_SEC1_SIZE) {
        fprintf(stderr,
                "Unexpected public key size: %zu\n",
                operation.params[0].tmpref.size);

        TEEC_CloseSession(&session);
        TEEC_FinalizeContext(&context);
        return -1;
    }

    printf("[3] Device public key obtained from secure world.\n");

    TEEC_CloseSession(&session);
    TEEC_FinalizeContext(&context);

    return 0;
}

struct response_buffer {
    char data[RESPONSE_MAX];
    size_t length;
};

static size_t response_callback(void *contents,
                                size_t size,
                                size_t nmemb,
                                void *userp)
{
    size_t total = size * nmemb;
    struct response_buffer *response = userp;

    if (response->length + total >= sizeof(response->data))
        return 0;

    memcpy(response->data + response->length,
           contents,
           total);

    response->length += total;
    response->data[response->length] = '\0';

    return total;
}

static int register_device(const char *public_key_pem)
{
    CURL *curl;
    CURLcode curl_result;
    struct curl_slist *headers = NULL;
    struct response_buffer response;

    char *json;
    size_t json_size;

    memset(&response, 0, sizeof(response));

    /*
     * Build registration JSON.
     *
     * PEM contains newlines, so encode them as \n for JSON.
     */
    size_t pem_len = strlen(public_key_pem);

    /*
     * Each newline becomes two characters in JSON.
     */
    json_size =
        512 +
        pem_len * 2;

    json = calloc(1, json_size);
    if (!json)
        return -1;

    char *escaped_pem = calloc(1, pem_len * 2 + 1);
    if (!escaped_pem) {
        free(json);
        return -1;
    }

    size_t j = 0;

    for (size_t i = 0; i < pem_len; i++) {
        if (public_key_pem[i] == '\n') {
            escaped_pem[j++] = '\\';
            escaped_pem[j++] = 'n';
        } else if (public_key_pem[i] == '\r') {
            /*
             * Ignore CR characters.
             */
            continue;
        } else if (public_key_pem[i] == '\\') {
            escaped_pem[j++] = '\\';
            escaped_pem[j++] = '\\';
        } else if (public_key_pem[i] == '"') {
            escaped_pem[j++] = '\\';
            escaped_pem[j++] = '"';
        } else {
            escaped_pem[j++] = public_key_pem[i];
        }
    }

    escaped_pem[j] = '\0';

    snprintf(
        json,
        json_size,
        "{"
        "\"device_id\":\"%s\","
        "\"name\":\"%s\","
        "\"public_key_pem\":\"%s\","
        "\"firmware_version\":%u,"
        "\"security_patch_level\":%u"
        "}",
        DEVICE_ID,
        DEVICE_NAME,
        escaped_pem,
        FIRMWARE_VERSION,
        SECURITY_PATCH_LEVEL);

    free(escaped_pem);

    printf("[4] Registering device with backend...\n");
    printf("    Device ID: %s\n", DEVICE_ID);
    printf("    Backend:   %s\n", BACKEND_URL);

    curl = curl_easy_init();

    if (!curl) {
        fprintf(stderr, "curl_easy_init failed\n");
        free(json);
        return -1;
    }

    headers = curl_slist_append(
        headers,
        "Content-Type: application/json");

    curl_easy_setopt(
        curl,
        CURLOPT_URL,
        BACKEND_URL);

    curl_easy_setopt(
        curl,
        CURLOPT_HTTPHEADER,
        headers);

    curl_easy_setopt(
        curl,
        CURLOPT_POST,
        1L);

    curl_easy_setopt(
        curl,
        CURLOPT_POSTFIELDS,
        json);

    curl_easy_setopt(
        curl,
        CURLOPT_WRITEFUNCTION,
        response_callback);

    curl_easy_setopt(
        curl,
        CURLOPT_WRITEDATA,
        &response);

    curl_easy_setopt(
        curl,
        CURLOPT_TIMEOUT,
        15L);

    curl_result = curl_easy_perform(curl);

    if (curl_result != CURLE_OK) {
        fprintf(stderr,
                "HTTP request failed: %s\n",
                curl_easy_strerror(curl_result));

        curl_slist_free_all(headers);
        curl_easy_cleanup(curl);
        free(json);
        return -1;
    }

    long http_status = 0;

    curl_easy_getinfo(
        curl,
        CURLINFO_RESPONSE_CODE,
        &http_status);

    printf("[5] Backend HTTP status: %ld\n", http_status);

    if (response.length > 0)
        printf("%s\n", response.data);

    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);
    free(json);

    if (http_status >= 200 && http_status < 300) {
        printf("\nDevice enrollment successful.\n");
        return 0;
    }

    if (http_status == 409) {
        printf("\nDevice is already registered.\n");
        return 0;
    }

    fprintf(stderr,
            "\nDevice enrollment failed with HTTP %ld.\n",
            http_status);

    return -1;
}

int main(void)
{
    uint8_t public_key[PUBKEY_SEC1_SIZE];
    char *public_key_pem = NULL;

    printf("========================================\n");
    printf("      QEMU Device Enrollment\n");
    printf("========================================\n");
    printf("Device ID: %s\n\n", DEVICE_ID);

    if (get_public_key_from_ta(public_key) != 0) {
        fprintf(stderr,
                "Failed to obtain device public key.\n");
        return 1;
    }

    if (sec1_to_pem(
            public_key,
            sizeof(public_key),
            &public_key_pem) != 0) {

        fprintf(stderr,
                "Failed to convert public key to PEM.\n");
        return 1;
    }

    printf("[3] Public key converted to PEM.\n");

    if (register_device(public_key_pem) != 0) {
        free(public_key_pem);
        return 1;
    }

    free(public_key_pem);

    printf("========================================\n");
    printf("      Enrollment complete\n");
    printf("========================================\n");

    return 0;
}
