#pragma once

#include "hal/crypto.h"
#include "hal/crypto_platform.h"

enum { CRYPTO_VERSION = 1, KEY_SIZE = 32, NONCE_SIZE = 12,
       TAG_SIZE = 16, SEAL_OVERHEAD = NONCE_SIZE + TAG_SIZE, CHECK_SIZE = 76, PIN_MATERIAL_SIZE = 16,
       PBKDF2_V1_ITERATIONS = 1000 };

#define BLUEKEY_PIN_PREKEY_LABEL "BlueKey vault PIN"

typedef bluekey_result (*vault_root_mac)(const void *input, size_t length, uint8_t output[KEY_SIZE]);

typedef struct {
    uint8_t data[KEY_SIZE];
    uint8_t check[KEY_SIZE];
} vault_keys;

bluekey_result vault_derive(vault_root_mac root_mac, const uint8_t material[PIN_MATERIAL_SIZE],
                          vault_keys *keys);
bluekey_result vault_pin_check(bool create, const uint8_t key[KEY_SIZE], uint8_t record[CHECK_SIZE]);
bluekey_result vault_seal(const uint8_t key[KEY_SIZE], const void *aad, size_t aad_length,
                        const void *plain, size_t length, uint8_t *sealed, size_t capacity);
bluekey_result vault_unseal(const uint8_t key[KEY_SIZE], const void *aad, size_t aad_length,
                          const uint8_t *sealed, size_t length, void *plain, size_t capacity);
