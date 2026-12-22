#pragma once

#include "bluekey_errors.h"
#include <stddef.h>
#include <stdint.h>

enum {
    BLUEKEY_MLKEM768_PK_BYTES = 1184,
    BLUEKEY_MLKEM768_SK_BYTES = 2400,
    BLUEKEY_MLKEM768_CT_BYTES = 1088,
    BLUEKEY_MLKEM768_SS_BYTES = 32,
};

/* Validates ek (FIPS 203 §7.2 modulus check) and encapsulates a fresh random
 * shared secret using the platform CSPRNG. Clears all secret intermediates. */
bluekey_result bluekey_mlkem768_encaps(
    uint8_t ciphertext[BLUEKEY_MLKEM768_CT_BYTES],
    uint8_t shared_secret[BLUEKEY_MLKEM768_SS_BYTES],
    const uint8_t encapsulation_key[BLUEKEY_MLKEM768_PK_BYTES]);

/* Deterministic encapsulation for KAT/interop verification. */
bluekey_result bluekey_mlkem768_encaps_derand(
    uint8_t ciphertext[BLUEKEY_MLKEM768_CT_BYTES],
    uint8_t shared_secret[BLUEKEY_MLKEM768_SS_BYTES],
    const uint8_t encapsulation_key[BLUEKEY_MLKEM768_PK_BYTES],
    const uint8_t coins[32]);

#ifdef BLUEKEY_MLKEM768_INCLUDE_DECAPS
/* Host/test-only key generation and decapsulation for FIPS 203 verification. */
bluekey_result bluekey_mlkem768_keypair_derand(
    uint8_t encapsulation_key[BLUEKEY_MLKEM768_PK_BYTES],
    uint8_t decapsulation_key[BLUEKEY_MLKEM768_SK_BYTES],
    const uint8_t d[32],
    const uint8_t z[32]);

bluekey_result bluekey_mlkem768_decaps(
    uint8_t shared_secret[BLUEKEY_MLKEM768_SS_BYTES],
    const uint8_t ciphertext[BLUEKEY_MLKEM768_CT_BYTES],
    const uint8_t decapsulation_key[BLUEKEY_MLKEM768_SK_BYTES]);
#endif
