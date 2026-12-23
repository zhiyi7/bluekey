#pragma once
#include "hal/crypto.h"

/* The standard import carries P || Q. PIV also supplies DP || DQ || QP.
 * All supported keys use public exponent 65537. */
bluekey_result bluekey_rsa_generate(size_t bytes, uint8_t *key);
bluekey_result bluekey_rsa_import(size_t bytes, const uint8_t *components, size_t length, uint8_t *key);
typedef enum { BK_RSA_RAW, BK_RSA_SIGN, BK_RSA_DECRYPT, BK_RSA_SIGN_CERT } bluekey_rsa_operation;
bluekey_result bluekey_rsa_use(bluekey_rsa_operation op, size_t bytes, const uint8_t *key,
    const uint8_t *input, size_t length, uint8_t *output, size_t *written);
bluekey_result bluekey_p384_public(const uint8_t *scalar, uint8_t *generated, uint8_t *point);
bluekey_result bluekey_p384_sign_cert(const uint8_t *scalar, const uint8_t *message, size_t length, uint8_t *output);
bluekey_result bluekey_p384_use(const uint8_t *scalar, bool agree, const uint8_t *input,
    size_t length, uint8_t *output);
