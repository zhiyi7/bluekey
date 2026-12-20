#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* ClientPIN secure-channel operations, not PIN verification or retry policy. */
void bluekey_ctap_pin_clear_agreement(void);
bool bluekey_ctap_pin_agreement_public(uint8_t point[65]);
int bluekey_ctap_pin_agreement_secret(const uint8_t point[65], uint8_t protocol, uint8_t *key);
bool bluekey_ctap_pin_verify_proof(uint8_t protocol, const uint8_t key[32],
    const uint8_t *data, size_t length, const uint8_t *proof, size_t proof_length);
size_t bluekey_ctap_pin_encrypted_length(uint8_t protocol, size_t plaintext_length);
int bluekey_ctap_pin_cipher(uint8_t protocol, bool encrypt, const uint8_t *key,
    const uint8_t *input, uint8_t *output, size_t plaintext_length);
int bluekey_ctap_ppuat_encrypt_field(const uint8_t ppuat[32], const char *info,
    const uint8_t plain[16], uint8_t out[32]);
