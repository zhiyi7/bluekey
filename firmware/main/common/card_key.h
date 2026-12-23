#pragma once
#include <stdbool.h>
#include <stdint.h>

/* PIV algorithm identifiers are APDU values. PGP values are persistent slot tags, not OIDs. */
enum { BLUEKEY_PIV_P256 = 0x11, BLUEKEY_PIV_ED25519 = 0xe0, BLUEKEY_PIV_X25519 = 0xe1,
       BLUEKEY_PIV_ATTESTATION = 0xf9 };
typedef enum { PGP_ALG_P256 = 0, PGP_ALG_ED25519 = 1, PGP_ALG_X25519 = 2 } pgp_key_algorithm;
typedef enum { PGP_KEY_ABSENT, PGP_KEY_GENERATED, PGP_KEY_IMPORTED } pgp_key_origin;

static inline bool pgp_algorithm_allowed(uint8_t algorithm, bool decryption)
{
    return algorithm == PGP_ALG_P256 || algorithm == (decryption ? PGP_ALG_X25519 : PGP_ALG_ED25519);
}
