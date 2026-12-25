#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <linux/keyctl.h>
#include <sodium.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "crypto.h"

typedef struct {
    size_t size;
    unsigned char data[];
} sk_result;

static uint64_t
result_of(const unsigned char *data, size_t size)
{
    sk_result *result = malloc(sizeof *result + (size ? size : 1));
    if (!result)
        return 0;
    result->size = size;
    if (size)
        memcpy(result->data, data, size);
    return (uint64_t) (uintptr_t) result;
}

static uint64_t
result_taking(unsigned char *data, size_t size)
{
    uint64_t result = result_of(data, size);
    sodium_memzero(data, size);
    sk_crypto_free(data);
    return result;
}

const uint8_t *
sk_result_data(uint64_t handle)
{
    return ((sk_result *) (uintptr_t) handle)->data;
}

uint64_t
sk_result_size(uint64_t handle)
{
    return ((sk_result *) (uintptr_t) handle)->size;
}

void
sk_result_free(uint64_t handle)
{
    sk_result *result = (sk_result *) (uintptr_t) handle;
    if (!result)
        return;
    sodium_memzero(result->data, result->size);
    free(result);
}

uint8_t *
sk_input(uint64_t size)
{
    return calloc(1, size ? size : 1);
}

void
sk_input_free(uint8_t *data, uint64_t size)
{
    if (!data)
        return;
    sodium_memzero(data, size);
    free(data);
}

uint64_t
sk_random(uint64_t size)
{
    unsigned char buffer[64];
    if (size > sizeof buffer)
        return 0;
    sk_crypto_random(buffer, size);
    uint64_t result = result_of(buffer, size);
    sodium_memzero(buffer, sizeof buffer);
    return result;
}

uint8_t *
sk_input_at(uint8_t *data, uint64_t offset)
{
    return data + offset;
}

typedef struct {
    uint64_t size;
    unsigned char data[32];
} sk_key;

static sk_key *
key_of(uint64_t handle)
{
    return (sk_key *) (uintptr_t) handle;
}

uint64_t
sk_key_new(void)
{
    if (sodium_init() < 0)
        return 0;
    sk_key *key = sodium_malloc(sizeof *key);
    if (!key)
        return 0;
    sodium_memzero(key, sizeof *key);
    return (uint64_t) (uintptr_t) key;
}

void
sk_key_free(uint64_t handle)
{
    sodium_free(key_of(handle));
}

void
sk_key_clear(uint64_t handle)
{
    if (handle)
        sodium_memzero(key_of(handle), sizeof(sk_key));
}

int32_t
sk_key_empty(uint64_t handle)
{
    return !handle || sodium_is_zero((const unsigned char *) key_of(handle), sizeof(sk_key));
}

int32_t
sk_key_same(uint64_t first, uint64_t second)
{
    return first && second && sodium_memcmp(key_of(first), key_of(second), sizeof(sk_key)) == 0;
}

int32_t
sk_key_set(uint64_t handle, const uint8_t *data, uint64_t size)
{
    sk_key *key = key_of(handle);
    if (!key || (size != 16 && size != 32))
        return 0;
    sodium_memzero(key, sizeof *key);
    memcpy(key->data, data, size);
    key->size = size;
    return 1;
}

int32_t
sk_key_random(uint64_t handle, uint64_t size)
{
    sk_key *key = key_of(handle);
    if (!key || (size != 16 && size != 32))
        return 0;
    sodium_memzero(key, sizeof *key);
    sk_crypto_random(key->data, size);
    key->size = size;
    return 1;
}

uint64_t
sk_key_copy(uint64_t handle)
{
    sk_key *key = key_of(handle);
    return key && key->size ? result_of(key->data, key->size) : 0;
}

int32_t
sk_key_derive(uint64_t handle, const uint8_t *input, uint64_t salt, uint64_t passphrase)
{
    sk_key *key = key_of(handle);
    if (!key || salt != 16)
        return 0;
    sodium_memzero(key, sizeof *key);
    if (sk_crypto_argon2id((const char *) input + salt, passphrase, input, key->data) != 0) {
        sodium_memzero(key, sizeof *key);
        return 0;
    }
    key->size = 32;
    return 1;
}

int32_t
sk_key_load(uint64_t handle, const char *path)
{
    unsigned char stored[37];
    size_t size = 0;
    int32_t loaded = 0;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return 0;
    while (size < sizeof stored) {
        ssize_t count = read(fd, stored + size, sizeof stored - size);
        if (count < 0 && errno == EINTR)
            continue;
        if (count <= 0)
            break;
        size += (size_t) count;
    }
    close(fd);
    if (size == 36 && memcmp(stored, "SKL1", 4) == 0)
        loaded = sk_key_set(handle, stored + 4, 32);
    sodium_memzero(stored, sizeof stored);
    return loaded;
}

uint64_t
sk_key_run(int32_t operation, uint64_t handle, const uint8_t *input, uint64_t first, uint64_t second)
{
    sk_key *key = key_of(handle);
    const uint8_t *b = input + first;
    unsigned char *out = NULL;
    size_t size = 0;

    if (!key || key->size != (operation <= 2 ? 32u : 16u))
        return 0;
    switch (operation) {
    case 1:
        if (sk_crypto_secretstream_seal(key->data, input, first, &out, &size) != 0)
            return 0;
        return result_taking(out, size);
    case 2:
        if (sk_crypto_secretstream_open(key->data, input, first, &out, &size) != 0)
            return 0;
        return result_taking(out, size);
    case 3:
        if (first != 16 || sk_crypto_aes128_cbc_enc(key->data, input, b, second, &out, &size) != 0)
            return 0;
        return result_taking(out, size);
    case 4:
        if (first != 16 || sk_crypto_aes128_cbc_dec(key->data, input, b, second, &out, &size) != 0)
            return 0;
        return result_taking(out, size);
    }
    return 0;
}

typedef struct {
    void *secret;
    unsigned char *public_key;
    size_t public_size;
} sk_pair;

uint64_t
sk_pair_new(void)
{
    sk_pair *pair = calloc(1, sizeof *pair);
    if (!pair)
        return 0;
    if (sk_crypto_dh_keypair(&pair->public_key, &pair->public_size, &pair->secret) != 0) {
        free(pair);
        return 0;
    }
    return (uint64_t) (uintptr_t) pair;
}

uint64_t
sk_pair_public(uint64_t handle)
{
    sk_pair *pair = (sk_pair *) (uintptr_t) handle;
    return result_of(pair->public_key, pair->public_size);
}

int32_t
sk_pair_session(uint64_t handle, uint64_t target, const uint8_t *peer, uint64_t size)
{
    sk_pair *pair = (sk_pair *) (uintptr_t) handle;
    sk_key *key = key_of(target);
    unsigned char *shared = NULL;
    size_t length = 0;
    if (!key || sk_crypto_dh_shared(peer, size, pair->secret, &shared, &length) != 0)
        return 1;
    sodium_memzero(key, sizeof *key);
    int failed = sk_crypto_hkdf_sha256_aes128(shared, length, key->data);
    sodium_memzero(shared, length);
    sk_crypto_free(shared);
    if (failed) {
        sodium_memzero(key, sizeof *key);
        return 2;
    }
    key->size = 16;
    return 0;
}

void
sk_pair_free(uint64_t handle)
{
    sk_pair *pair = (sk_pair *) (uintptr_t) handle;
    if (!pair)
        return;
    sk_crypto_dh_priv_free(pair->secret);
    sk_crypto_free(pair->public_key);
    free(pair);
}

/* The password pam_singularity_keyring left at the login, once. */
uint64_t
sk_login_password(void)
{
    unsigned char *data;
    uint64_t result = 0;
    long size;
    long key = syscall(SYS_keyctl, KEYCTL_SEARCH, KEY_SPEC_USER_KEYRING, "user",
                       "singularity-keyring:login", 0);
    if (key < 0)
        return 0;
    size = syscall(SYS_keyctl, KEYCTL_READ, key, NULL, 0);
    data = size > 0 ? malloc((size_t) size) : NULL;
    if (data) {
        if (syscall(SYS_keyctl, KEYCTL_READ, key, data, (size_t) size) == size)
            result = result_of(data, (size_t) size);
        sodium_memzero(data, (size_t) size);
        free(data);
    }
    syscall(SYS_keyctl, KEYCTL_INVALIDATE, key);
    return result;
}
