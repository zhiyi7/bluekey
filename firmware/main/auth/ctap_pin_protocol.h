#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* ClientPIN secure-channel operations, not PIN verification or retry policy. */
void steadkey_ctap_pin_clear_agreement(void);
bool steadkey_ctap_pin_agreement_public(uint8_t point[65]);
int steadkey_ctap_pin_agreement_secret(const uint8_t point[65], uint8_t protocol, uint8_t *key);
bool steadkey_ctap_pin_verify_proof(uint8_t protocol, const uint8_t key[32],
    const uint8_t *data, size_t length, const uint8_t *proof, size_t proof_length);
size_t steadkey_ctap_pin_encrypted_length(uint8_t protocol, size_t plaintext_length);
int steadkey_ctap_pin_cipher(uint8_t protocol, bool encrypt, const uint8_t *key,
    const uint8_t *input, uint8_t *output, size_t plaintext_length);
int steadkey_ctap_ppuat_encrypt_field(const uint8_t ppuat[32], const char *info,
    const uint8_t plain[16], uint8_t out[32]);
