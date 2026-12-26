#pragma once
#include <stdbool.h>
#include <stdint.h>

/* PIV algorithm identifiers are APDU values. PGP values are persistent slot tags, not OIDs. */
enum { STEADKEY_PIV_RSA2048 = 0x07, STEADKEY_PIV_RSA3072 = 0x05, STEADKEY_PIV_RSA4096 = 0x16,
       STEADKEY_PIV_P384 = 0x14, STEADKEY_PIV_P256 = 0x11, STEADKEY_PIV_ED25519 = 0xe0, STEADKEY_PIV_X25519 = 0xe1,
       STEADKEY_PIV_ATTESTATION = 0xf9 };
typedef enum { PGP_ALG_P256 = 0, PGP_ALG_ED25519 = 1, PGP_ALG_X25519 = 2,
    PGP_ALG_RSA2048, PGP_ALG_RSA3072, PGP_ALG_RSA4096, PGP_ALG_P384, PGP_ALG_P521 } pgp_key_algorithm;
enum { PGP_KDF_MAX = 174, PGP_SPECIAL_DO_MAX = 255, STEADKEY_PIV_CERT_MAX = 2560 };
typedef struct {
    const uint8_t *initial_user, *initial_admin;
    uint8_t hash_length;
} pgp_kdf_initial;

typedef enum { PGP_KEY_ABSENT, PGP_KEY_GENERATED, PGP_KEY_IMPORTED } pgp_key_origin;

static inline unsigned pgp_rsa_bytes(uint8_t alg)
{
    return alg == PGP_ALG_RSA2048 ? 256 : alg == PGP_ALG_RSA3072 ? 384 : alg == PGP_ALG_RSA4096 ? 512 : 0;
}

static inline unsigned piv_rsa_bytes(uint8_t alg)
{
    return alg == STEADKEY_PIV_RSA2048 ? 256 : alg == STEADKEY_PIV_RSA3072 ? 384 : alg == STEADKEY_PIV_RSA4096 ? 512 : 0;
}

/* Authenticated storage holds N, D, P, Q, DP, DQ, QP, all fixed-width.
 * N and D use the modulus width, the other components use half. */
enum { CARD_RSA_MAX = 512, CARD_KEY_MAX = CARD_RSA_MAX * 9 / 2 };

static inline unsigned card_rsa_key_size(unsigned bytes)
{
    return bytes * 9 / 2;
}

static inline bool piv_algorithm_allowed(uint8_t alg)
{
    return piv_rsa_bytes(alg) || alg == STEADKEY_PIV_P384 || alg == STEADKEY_PIV_P256 ||
        alg == STEADKEY_PIV_ED25519 || alg == STEADKEY_PIV_X25519;
}

static inline unsigned piv_private_bytes(uint8_t alg)
{
    return piv_rsa_bytes(alg) ? card_rsa_key_size(piv_rsa_bytes(alg)) : alg == STEADKEY_PIV_P384 ? 48 : 32;
}

static inline unsigned pgp_nist_bytes(uint8_t alg)
{
    return alg == PGP_ALG_P256 ? 32 : alg == PGP_ALG_P384 ? 48 : alg == PGP_ALG_P521 ? 66 : 0;
}

static inline bool pgp_algorithm_allowed(uint8_t algorithm, bool decryption)
{
    return pgp_rsa_bytes(algorithm) || pgp_nist_bytes(algorithm) || algorithm == (decryption ? PGP_ALG_X25519 : PGP_ALG_ED25519);
}
