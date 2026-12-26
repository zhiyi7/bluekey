#pragma once
#include "hal/crypto.h"

/* The standard import carries P || Q. PIV also supplies DP || DQ || QP.
 * All supported keys use public exponent 65537. */
steadkey_result steadkey_rsa_generate(size_t bytes, uint8_t *key);
steadkey_result steadkey_rsa_import(size_t bytes, const uint8_t *components, size_t length, uint8_t *key);
typedef enum { BK_RSA_RAW, BK_RSA_SIGN, BK_RSA_DECRYPT, BK_RSA_SIGN_CERT } steadkey_rsa_operation;
steadkey_result steadkey_rsa_use(steadkey_rsa_operation op, size_t bytes, const uint8_t *key,
    const uint8_t *input, size_t length, uint8_t *output, size_t *written);
