#include <tee_internal_api.h>
#include <tee_internal_api_extensions.h>
#include <string.h>

#include "kms_ta.h"

#define KMS_OBJECT_ID "device_attestation_key"

#define KMS_ALGORITHM_ECDSA_P256_SHA256 1
#define KMS_STATUS_ACTIVE               1

static TEE_ObjectHandle key_handle = TEE_HANDLE_NULL;
static uint32_t key_version = 1;

static TEE_Result generate_key(void)
{
    TEE_Result res;
    TEE_ObjectHandle object = TEE_HANDLE_NULL;
    TEE_Attribute curve_attr;

    res = TEE_AllocateTransientObject(
        TEE_TYPE_ECDSA_KEYPAIR,
        256,
        &object);

    if (res != TEE_SUCCESS) {
        EMSG("KMS: TEE_AllocateTransientObject failed: 0x%08x", res);
        return res;
    }

    IMSG("KMS: transient ECDSA object allocated");

    TEE_InitValueAttribute(&curve_attr,
                            TEE_ATTR_ECC_CURVE,
                            TEE_ECC_CURVE_NIST_P256,
                            0);

    res = TEE_GenerateKey(
        object,
        256,
        &curve_attr,
        1);

    if (res != TEE_SUCCESS) {
        EMSG("KMS: TEE_GenerateKey failed: 0x%08x", res);
        goto out;
    }

    IMSG("KMS: ECDSA P-256 key generated");

    res = TEE_CreatePersistentObject(
        TEE_STORAGE_PRIVATE,
        KMS_OBJECT_ID,
        strlen(KMS_OBJECT_ID),
        TEE_DATA_FLAG_ACCESS_READ |
        TEE_DATA_FLAG_ACCESS_WRITE_META,
        object,
        NULL,
        0,
        &key_handle);

    if (res != TEE_SUCCESS) {
        EMSG("KMS: TEE_CreatePersistentObject failed: 0x%08x", res);
        key_handle = TEE_HANDLE_NULL;
        goto out;
    }

    IMSG("KMS: persistent key created");

out:
    TEE_FreeTransientObject(object);
    return res;
}
static TEE_Result load_key(void)
{
    return TEE_OpenPersistentObject(
        TEE_STORAGE_PRIVATE,
        KMS_OBJECT_ID,
        strlen(KMS_OBJECT_ID),
        TEE_DATA_FLAG_ACCESS_READ |
        TEE_DATA_FLAG_ACCESS_WRITE_META,
        &key_handle);
}

static TEE_Result ensure_key(void)
{
    TEE_Result res;

    if (key_handle != TEE_HANDLE_NULL)
        return TEE_SUCCESS;

    res = load_key();

    if (res == TEE_SUCCESS)
        return TEE_SUCCESS;

    if (res != TEE_ERROR_ITEM_NOT_FOUND)
        return res;

    return generate_key();
}

static TEE_Result cmd_generate_key(void)
{
    return ensure_key();
}

static TEE_Result cmd_get_public_key(uint32_t param_types,
                                      TEE_Param params[4])
{
    TEE_Result res;
    uint8_t public_key[KMS_PUBLIC_KEY_SIZE];
    size_t x_size = 32;
    size_t y_size = 32;
    if (param_types !=
        TEE_PARAM_TYPES(
            TEE_PARAM_TYPE_MEMREF_OUTPUT,
            TEE_PARAM_TYPE_NONE,
            TEE_PARAM_TYPE_NONE,
            TEE_PARAM_TYPE_NONE))
        return TEE_ERROR_BAD_PARAMETERS;

    if (!params[0].memref.buffer ||
        params[0].memref.size < KMS_PUBLIC_KEY_SIZE) {
        params[0].memref.size = KMS_PUBLIC_KEY_SIZE;
        return TEE_ERROR_SHORT_BUFFER;
    }

    res = ensure_key();
    if (res != TEE_SUCCESS)
        return res;

    memset(public_key, 0, sizeof(public_key));

    res = TEE_GetObjectBufferAttribute(
        key_handle,
        TEE_ATTR_ECC_PUBLIC_VALUE_X,
        public_key + 1,
        &x_size);

    if (res != TEE_SUCCESS)
        return res;

    if (x_size != 32)
        return TEE_ERROR_GENERIC;

    res = TEE_GetObjectBufferAttribute(
        key_handle,
        TEE_ATTR_ECC_PUBLIC_VALUE_Y,
        public_key + 33,
        &y_size);

    if (res != TEE_SUCCESS)
        return res;

    if (y_size != 32)
        return TEE_ERROR_GENERIC;

    public_key[0] = 0x04;

    memcpy(params[0].memref.buffer,
           public_key,
           KMS_PUBLIC_KEY_SIZE);

    params[0].memref.size = KMS_PUBLIC_KEY_SIZE;

    return TEE_SUCCESS;
}


static TEE_Result cmd_sign(uint32_t param_types,
                           TEE_Param params[4])
{
    TEE_Result res;
    TEE_OperationHandle operation = TEE_HANDLE_NULL;
    uint8_t signature[KMS_SIGNATURE_SIZE];
    size_t signature_size = sizeof(signature);

    if (param_types !=
        TEE_PARAM_TYPES(
            TEE_PARAM_TYPE_MEMREF_INPUT,
            TEE_PARAM_TYPE_MEMREF_OUTPUT,
            TEE_PARAM_TYPE_NONE,
            TEE_PARAM_TYPE_NONE))
        return TEE_ERROR_BAD_PARAMETERS;

    if (!params[0].memref.buffer ||
        params[0].memref.size != KMS_HASH_SIZE)
        return TEE_ERROR_BAD_PARAMETERS;

    if (!params[1].memref.buffer ||
        params[1].memref.size < KMS_SIGNATURE_SIZE)
        return TEE_ERROR_SHORT_BUFFER;

    res = ensure_key();
    if (res != TEE_SUCCESS)
        return res;

    res = TEE_AllocateOperation(
        &operation,
        TEE_ALG_ECDSA_P256,
        TEE_MODE_SIGN,
        256);

    if (res != TEE_SUCCESS)
        return res;

    res = TEE_SetOperationKey(operation, key_handle);
    if (res != TEE_SUCCESS)
        goto out;

    res = TEE_AsymmetricSignDigest(
        operation,
        NULL,
        0,
        params[0].memref.buffer,
        params[0].memref.size,
        signature,
        &signature_size);

    if (res != TEE_SUCCESS)
        goto out;

    if (signature_size > params[1].memref.size) {
        params[1].memref.size = signature_size;
        res = TEE_ERROR_SHORT_BUFFER;
        goto out;
    }

    memcpy(params[1].memref.buffer,
           signature,
           signature_size);

    params[1].memref.size = signature_size;

out:
    TEE_FreeOperation(operation);
    return res;
}

static TEE_Result cmd_get_key_info(uint32_t param_types,
                                    TEE_Param params[4])
{
    struct kms_key_info info;

    if (param_types !=
        TEE_PARAM_TYPES(
            TEE_PARAM_TYPE_MEMREF_OUTPUT,
            TEE_PARAM_TYPE_NONE,
            TEE_PARAM_TYPE_NONE,
            TEE_PARAM_TYPE_NONE))
        return TEE_ERROR_BAD_PARAMETERS;

    if (params[0].memref.size < sizeof(info)) {
        params[0].memref.size = sizeof(info);
        return TEE_ERROR_SHORT_BUFFER;
    }

    if (ensure_key() != TEE_SUCCESS)
        return TEE_ERROR_GENERIC;

    memset(&info, 0, sizeof(info));

    info.key_version = key_version;
    info.algorithm = KMS_ALGORITHM_ECDSA_P256_SHA256;
    info.status = KMS_STATUS_ACTIVE;
    info.key_bits = 256;

    strncpy(info.key_id,
            KMS_OBJECT_ID,
            KMS_KEY_ID_SIZE - 1);

    memcpy(params[0].memref.buffer,
           &info,
           sizeof(info));

    params[0].memref.size = sizeof(info);

    return TEE_SUCCESS;
}

TEE_Result TA_CreateEntryPoint(void)
{
    TEE_Result res;

    IMSG("KMS: TA_CreateEntryPoint");

    key_handle = TEE_HANDLE_NULL;

    res = load_key();

    IMSG("KMS: load_key() -> 0x%08x", res);

    if (res == TEE_SUCCESS) {
        IMSG("KMS: existing key loaded");
        return TEE_SUCCESS;
    }

    if (res != TEE_ERROR_ITEM_NOT_FOUND) {
        EMSG("KMS: unexpected load error 0x%08x", res);
        return res;
    }

    IMSG("KMS: key not found, generating new key");

    res = generate_key();

    IMSG("KMS: generate_key() -> 0x%08x", res);

    return res;
}

void TA_DestroyEntryPoint(void)
{
    if (key_handle != TEE_HANDLE_NULL) {
        TEE_CloseObject(key_handle);
        key_handle = TEE_HANDLE_NULL;
    }
}

TEE_Result TA_OpenSessionEntryPoint(
    uint32_t param_types,
    TEE_Param params[4],
    void **session_context)
{
    (void)params;
    (void)session_context;

    if (param_types !=
        TEE_PARAM_TYPES(
            TEE_PARAM_TYPE_NONE,
            TEE_PARAM_TYPE_NONE,
            TEE_PARAM_TYPE_NONE,
            TEE_PARAM_TYPE_NONE))
        return TEE_ERROR_BAD_PARAMETERS;

    return ensure_key();
}

void TA_CloseSessionEntryPoint(void *session_context)
{
    (void)session_context;
}

TEE_Result TA_InvokeCommandEntryPoint(
    void *session_context,
    uint32_t command_id,
    uint32_t param_types,
    TEE_Param params[4])
{
    (void)session_context;

    switch (command_id) {
    case KMS_CMD_GENERATE_KEY:
        return cmd_generate_key();

    case KMS_CMD_GET_PUBLIC_KEY:
        return cmd_get_public_key(param_types, params);

    case KMS_CMD_SIGN:
        return cmd_sign(param_types, params);

    case KMS_CMD_GET_KEY_INFO:
        return cmd_get_key_info(param_types, params);

    default:
        return TEE_ERROR_BAD_PARAMETERS;
    }
}