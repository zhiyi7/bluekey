/* Compact, constant-time, zero-heap FIPS 203 ML-KEM-768 implementation.
 * Firmware builds compile only encapsulation (plus the FIPS 203 §7.2
 * encapsulation-key check) because the client generates ephemeral keypairs.
 * Host/test builds define STEADKEY_MLKEM768_INCLUDE_DECAPS for full KAT checks. */
#include "hal/mlkem768.h"
#include "hal/random.h"
#include "mbedtls/constant_time.h"
#include "mbedtls/platform_util.h"
#include <stdbool.h>
#include <string.h>

enum {
    MLKEM_N = 256,
    MLKEM_K = 3,
    MLKEM_Q = 3329,
    MLKEM_QINV = -3327, /* q * qinv == 1 mod 2^16 */
    MLKEM_MONT_SQ = 1353, /* 2^32 mod 3329 */
    MLKEM_INVNTT_F = 1441, /* 2^32 / 128 mod 3329 */
    MLKEM_POLY_BYTES = 384,
    MLKEM_POLY_VEC_BYTES = MLKEM_K * MLKEM_POLY_BYTES,
    MLKEM_POLY_COMP_U = 320, /* 256 * 10 / 8 */
    MLKEM_POLY_COMP_V = 128, /* 256 * 4 / 8 */
};

/* ---------------- Compact Keccak-f[1600] (SHA-3 / SHAKE) ---------------- */

static uint64_t rotl64(uint64_t x, unsigned n)
{
    return (x << n) | (x >> (64u - n));
}

static const uint64_t keccak_rc[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
    0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
    0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
    0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
    0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL,
};

static const uint8_t keccak_rho[24] = {
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
};

static const uint8_t keccak_pi[24] = {
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
};

static void keccak_f1600(uint64_t st[25])
{
    for (unsigned r = 0; r < 24; ++r) {
        uint64_t bc[5];
        for (unsigned i = 0; i < 5; ++i)
            bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
        for (unsigned i = 0; i < 5; ++i) {
            uint64_t t = bc[(i + 4) % 5] ^ rotl64(bc[(i + 1) % 5], 1);
            for (unsigned j = 0; j < 25; j += 5) st[j + i] ^= t;
        }
        uint64_t t = st[1];
        for (unsigned i = 0; i < 24; ++i) {
            unsigned j = keccak_pi[i];
            bc[0] = st[j];
            st[j] = rotl64(t, keccak_rho[i]);
            t = bc[0];
        }
        for (unsigned j = 0; j < 25; j += 5) {
            for (unsigned i = 0; i < 5; ++i) bc[i] = st[j + i];
            for (unsigned i = 0; i < 5; ++i) st[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
        }
        st[0] ^= keccak_rc[r];
    }
}

typedef struct {
    uint64_t st[25];
    unsigned rate;
    unsigned pos;
} keccak_ctx;

static void keccak_init(keccak_ctx *ctx, unsigned rate)
{
    memset(ctx->st, 0, sizeof(ctx->st));
    ctx->rate = rate;
    ctx->pos = 0;
}

static void keccak_absorb(keccak_ctx *ctx, const uint8_t *in, size_t len)
{
    while (len) {
        size_t take = ctx->rate - ctx->pos;
        if (take > len) take = len;
        for (size_t i = 0; i < take; ++i) {
            unsigned idx = ctx->pos + (unsigned)i;
            ctx->st[idx >> 3] ^= (uint64_t)in[i] << ((idx & 7u) * 8u);
        }
        ctx->pos += (unsigned)take;
        in += take;
        len -= take;
        if (ctx->pos == ctx->rate) {
            keccak_f1600(ctx->st);
            ctx->pos = 0;
        }
    }
}

static void keccak_finalize(keccak_ctx *ctx, uint8_t domain)
{
    unsigned idx = ctx->pos;
    ctx->st[idx >> 3] ^= (uint64_t)domain << ((idx & 7u) * 8u);
    idx = ctx->rate - 1u;
    ctx->st[idx >> 3] ^= (uint64_t)0x80u << ((idx & 7u) * 8u);
    keccak_f1600(ctx->st);
    ctx->pos = 0;
}

static void keccak_squeeze(keccak_ctx *ctx, uint8_t *out, size_t len)
{
    while (len) {
        if (ctx->pos == ctx->rate) {
            keccak_f1600(ctx->st);
            ctx->pos = 0;
        }
        size_t take = ctx->rate - ctx->pos;
        if (take > len) take = len;
        for (size_t i = 0; i < take; ++i) {
            unsigned idx = ctx->pos + (unsigned)i;
            out[i] = (uint8_t)(ctx->st[idx >> 3] >> ((idx & 7u) * 8u));
        }
        ctx->pos += (unsigned)take;
        out += take;
        len -= take;
    }
}

static void sha3_256(uint8_t out[32], const uint8_t *in, size_t len)
{
    keccak_ctx ctx;
    keccak_init(&ctx, 136);
    keccak_absorb(&ctx, in, len);
    keccak_finalize(&ctx, 0x06);
    keccak_squeeze(&ctx, out, 32);
    mbedtls_platform_zeroize(&ctx, sizeof(ctx));
}

static void sha3_512_pair(uint8_t out[64], const uint8_t *a, size_t alen, const uint8_t *b, size_t blen)
{
    keccak_ctx ctx;
    keccak_init(&ctx, 72);
    keccak_absorb(&ctx, a, alen);
    if (b && blen) keccak_absorb(&ctx, b, blen);
    keccak_finalize(&ctx, 0x06);
    keccak_squeeze(&ctx, out, 64);
    mbedtls_platform_zeroize(&ctx, sizeof(ctx));
}

static void prf_eta2(uint8_t out[128], const uint8_t seed[32], uint8_t nonce)
{
    keccak_ctx ctx;
    keccak_init(&ctx, 136);
    keccak_absorb(&ctx, seed, 32);
    keccak_absorb(&ctx, &nonce, 1);
    keccak_finalize(&ctx, 0x1f);
    keccak_squeeze(&ctx, out, 128);
    mbedtls_platform_zeroize(&ctx, sizeof(ctx));
}

static void xof_init(keccak_ctx *ctx, const uint8_t seed[32], uint8_t x, uint8_t y)
{
    uint8_t xy[2] = {x, y};
    keccak_init(ctx, 168);
    keccak_absorb(ctx, seed, 32);
    keccak_absorb(ctx, xy, 2);
    keccak_finalize(ctx, 0x1f);
}

#ifdef STEADKEY_MLKEM768_INCLUDE_DECAPS
static void shake256_j(uint8_t out[32], const uint8_t z[32], const uint8_t ct[STEADKEY_MLKEM768_CT_BYTES])
{
    keccak_ctx ctx;
    keccak_init(&ctx, 136);
    keccak_absorb(&ctx, z, 32);
    keccak_absorb(&ctx, ct, STEADKEY_MLKEM768_CT_BYTES);
    keccak_finalize(&ctx, 0x1f);
    keccak_squeeze(&ctx, out, 32);
    mbedtls_platform_zeroize(&ctx, sizeof(ctx));
}
#endif

/* ---------------- Polynomial Arithmetic (FIPS 203, q = 3329) ---------------- */

typedef struct {
    int16_t c[MLKEM_N];
} poly;

static const int16_t zetas[128] = {
    -1044,  -758,  -359, -1517,  1493,  1422,   287,   202,  -171,   622,  1577,   182,   962, -1202, -1474,  1468,
      573, -1325,   264,   383,  -829,  1458, -1602,  -130,  -681,  1017,   732,   608, -1542,   411,  -205, -1571,
     1223,   652,  -552,  1015, -1293,  1491,  -282, -1544,   516,    -8,  -320,  -666, -1618, -1162,   126,  1469,
     -853,   -90,  -271,   830,   107, -1421,  -247,  -951,  -398,   961, -1508,  -725,   448, -1065,   677, -1275,
    -1103,   430,   555,   843, -1251,   871,  1550,   105,   422,   587,   177,  -235,  -291,  -460,  1574,  1653,
     -246,   778,  1159,  -147,  -777,  1483,  -602,  1119, -1590,   644,  -872,   349,   418,   329,  -156,   -75,
      817,  1097,   603,   610,  1322, -1285, -1465,   384, -1215,  -136,  1218, -1335,  -874,   220, -1187, -1659,
    -1185, -1530, -1278,   794, -1510,  -854,  -870,   478,  -108,  -308,   996,   991,   958, -1460,  1522,  1628,
};

static int16_t montgomery_reduce(int32_t a)
{
    int16_t t = (int16_t)a * (int16_t)MLKEM_QINV;
    return (int16_t)((a - (int32_t)t * MLKEM_Q) >> 16);
}

static int16_t barrett_reduce(int16_t a)
{
    const int32_t v = 20159; /* round(2^26 / 3329) */
    int16_t t = (int16_t)((v * (int32_t)a + (1 << 25)) >> 26);
    return (int16_t)(a - t * MLKEM_Q);
}

static int16_t fqmul(int16_t a, int16_t b)
{
    return montgomery_reduce((int32_t)a * (int32_t)b);
}

static uint16_t to_canonical_u16(int16_t a)
{
    int16_t r = barrett_reduce(a);
    r += (int16_t)((r >> 15) & MLKEM_Q);
    return (uint16_t)r;
}

static void poly_reduce(poly *p)
{
    for (unsigned i = 0; i < MLKEM_N; ++i) p->c[i] = barrett_reduce(p->c[i]);
}

static void poly_add(poly *r, const poly *a, const poly *b)
{
    for (unsigned i = 0; i < MLKEM_N; ++i) r->c[i] = (int16_t)(a->c[i] + b->c[i]);
}

#ifdef STEADKEY_MLKEM768_INCLUDE_DECAPS
static void poly_sub(poly *r, const poly *a, const poly *b)
{
    for (unsigned i = 0; i < MLKEM_N; ++i) r->c[i] = (int16_t)(a->c[i] - b->c[i]);
}
#endif

static void poly_ntt(poly *p)
{
    unsigned k = 1, j;
    for (unsigned len = 128; len >= 2; len >>= 1) {
        for (unsigned start = 0; start < MLKEM_N; start = j + len) {
            int16_t zeta = zetas[k++];
            for (j = start; j < start + len; ++j) {
                int16_t t = fqmul(zeta, p->c[j + len]);
                p->c[j + len] = (int16_t)(p->c[j] - t);
                p->c[j] = (int16_t)(p->c[j] + t);
            }
        }
    }
    poly_reduce(p);
}

static void poly_invntt(poly *p)
{
    unsigned k = 127, j;
    for (unsigned len = 2; len <= 128; len <<= 1) {
        for (unsigned start = 0; start < MLKEM_N; start = j + len) {
            int16_t zeta = zetas[k--];
            for (j = start; j < start + len; ++j) {
                int16_t t = p->c[j];
                p->c[j] = barrett_reduce((int16_t)(t + p->c[j + len]));
                p->c[j + len] = fqmul(zeta, (int16_t)(p->c[j + len] - t));
            }
        }
    }
    for (unsigned i = 0; i < MLKEM_N; ++i) p->c[i] = fqmul(p->c[i], MLKEM_INVNTT_F);
}

static void poly_basemul_acc(poly *acc, const poly *a, const poly *b, bool accumulate)
{
    for (unsigned i = 0; i < MLKEM_N / 4; ++i) {
        int16_t zeta = zetas[64 + i];
        unsigned base = 4 * i;
        int16_t r0 = (int16_t)(fqmul(fqmul(a->c[base + 1], b->c[base + 1]), zeta) +
                               fqmul(a->c[base], b->c[base]));
        int16_t r1 = (int16_t)(fqmul(a->c[base], b->c[base + 1]) +
                               fqmul(a->c[base + 1], b->c[base]));
        int16_t r2 = (int16_t)(fqmul(fqmul(a->c[base + 3], b->c[base + 3]), (int16_t)(-zeta)) +
                               fqmul(a->c[base + 2], b->c[base + 2]));
        int16_t r3 = (int16_t)(fqmul(a->c[base + 2], b->c[base + 3]) +
                               fqmul(a->c[base + 3], b->c[base + 2]));
        if (accumulate) {
            acc->c[base] = (int16_t)(acc->c[base] + r0);
            acc->c[base + 1] = (int16_t)(acc->c[base + 1] + r1);
            acc->c[base + 2] = (int16_t)(acc->c[base + 2] + r2);
            acc->c[base + 3] = (int16_t)(acc->c[base + 3] + r3);
        } else {
            acc->c[base] = r0;
            acc->c[base + 1] = r1;
            acc->c[base + 2] = r2;
            acc->c[base + 3] = r3;
        }
    }
}

#ifdef STEADKEY_MLKEM768_INCLUDE_DECAPS
static void poly_tomont(poly *p)
{
    for (unsigned i = 0; i < MLKEM_N; ++i) p->c[i] = fqmul(p->c[i], MLKEM_MONT_SQ);
}
#endif

/* Constant-time FIPS 203 Compress_d(x) = round(2^d * x / q) mod 2^d for d in {1,4,10}. */
static uint32_t compress_d(int16_t a, unsigned d)
{
    uint32_t u = to_canonical_u16(a);
    uint64_t num = ((uint64_t)u << d) + (MLKEM_Q / 2u);
    return (uint32_t)((num * 1290168ULL) >> 32) & ((1u << d) - 1u);
}

/* SampleNTT(XOF(rho || x || y)) - inputs are public per FIPS 203. */
static void sample_ntt(poly *a, const uint8_t rho[32], uint8_t x, uint8_t y)
{
    keccak_ctx ctx;
    uint8_t buf[3];
    unsigned ctr = 0;
    xof_init(&ctx, rho, x, y);
    while (ctr < MLKEM_N) {
        keccak_squeeze(&ctx, buf, 3);
        uint16_t d1 = (uint16_t)buf[0] | (((uint16_t)buf[1] & 0x0fu) << 8);
        uint16_t d2 = ((uint16_t)buf[1] >> 4) | ((uint16_t)buf[2] << 4);
        if (d1 < MLKEM_Q) a->c[ctr++] = (int16_t)d1;
        if (d2 < MLKEM_Q && ctr < MLKEM_N) a->c[ctr++] = (int16_t)d2;
    }
}

/* Constant-time SamplePolyCBD_2(PRF_2(seed, nonce)) */
static void sample_cbd2(poly *p, const uint8_t seed[32], uint8_t nonce)
{
    uint8_t buf[128];
    prf_eta2(buf, seed, nonce);
    for (unsigned i = 0; i < MLKEM_N / 8; ++i) {
        uint32_t t = (uint32_t)buf[4 * i] | ((uint32_t)buf[4 * i + 1] << 8) |
                     ((uint32_t)buf[4 * i + 2] << 16) | ((uint32_t)buf[4 * i + 3] << 24);
        uint32_t d = t & 0x55555555u;
        d += (t >> 1) & 0x55555555u;
        for (unsigned j = 0; j < 8; ++j) {
            int16_t a = (int16_t)((d >> (4 * j)) & 0x3u);
            int16_t b = (int16_t)((d >> (4 * j + 2)) & 0x3u);
            p->c[8 * i + j] = (int16_t)(a - b);
        }
    }
    mbedtls_platform_zeroize(buf, sizeof(buf));
}

/* Decode 12-bit polynomial. If check_modulus is true, rejects any coeff >= Q. */
static bool poly_frombytes_12(poly *p, const uint8_t in[MLKEM_POLY_BYTES], bool check_modulus)
{
    for (unsigned i = 0; i < MLKEM_N / 2; ++i) {
        uint16_t t0 = (uint16_t)in[3 * i] | (((uint16_t)in[3 * i + 1] & 0x0fu) << 8);
        uint16_t t1 = ((uint16_t)in[3 * i + 1] >> 4) | ((uint16_t)in[3 * i + 2] << 4);
        if (check_modulus && (t0 >= MLKEM_Q || t1 >= MLKEM_Q)) return false;
        p->c[2 * i] = (int16_t)t0;
        p->c[2 * i + 1] = (int16_t)t1;
    }
    return true;
}

static void poly_frommsg(poly *p, const uint8_t msg[32])
{
    for (unsigned i = 0; i < 32; ++i) {
        for (unsigned j = 0; j < 8; ++j) {
            int16_t mask = (int16_t)(-((int16_t)((msg[i] >> j) & 1u)));
            p->c[8 * i + j] = (int16_t)(mask & ((MLKEM_Q + 1) / 2));
        }
    }
}

static void poly_compress_10(uint8_t out[MLKEM_POLY_COMP_U], const poly *p)
{
    for (unsigned i = 0; i < MLKEM_N / 4; ++i) {
        uint32_t t0 = compress_d(p->c[4 * i], 10);
        uint32_t t1 = compress_d(p->c[4 * i + 1], 10);
        uint32_t t2 = compress_d(p->c[4 * i + 2], 10);
        uint32_t t3 = compress_d(p->c[4 * i + 3], 10);
        out[5 * i] = (uint8_t)t0;
        out[5 * i + 1] = (uint8_t)((t0 >> 8) | (t1 << 2));
        out[5 * i + 2] = (uint8_t)((t1 >> 6) | (t2 << 4));
        out[5 * i + 3] = (uint8_t)((t2 >> 4) | (t3 << 6));
        out[5 * i + 4] = (uint8_t)(t3 >> 2);
    }
}

static void poly_compress_4(uint8_t out[MLKEM_POLY_COMP_V], const poly *p)
{
    for (unsigned i = 0; i < MLKEM_N / 2; ++i) {
        uint32_t t0 = compress_d(p->c[2 * i], 4);
        uint32_t t1 = compress_d(p->c[2 * i + 1], 4);
        out[i] = (uint8_t)(t0 | (t1 << 4));
    }
}

/* K-PKE.Encrypt with streamed matrix generation to keep stack usage tiny. */
static bool kpke_encrypt(
    uint8_t ct[STEADKEY_MLKEM768_CT_BYTES],
    const uint8_t ek[STEADKEY_MLKEM768_PK_BYTES],
    const uint8_t msg[32],
    const uint8_t coins[32],
    bool check_ek)
{
    const uint8_t *rho = ek + MLKEM_POLY_VEC_BYTES;
    poly r[MLKEM_K], acc, a, tmp;
    bool ok = true;

    for (unsigned i = 0; i < MLKEM_K; ++i) {
        if (!poly_frombytes_12(&tmp, ek + i * MLKEM_POLY_BYTES, check_ek)) {
            ok = false;
            goto cleanup;
        }
    }

    for (unsigned i = 0; i < MLKEM_K; ++i) {
        sample_cbd2(&r[i], coins, (uint8_t)i);
        poly_ntt(&r[i]);
    }

    /* u[i] = InvNTT(sum_j A^T[i][j] * r[j]) + e1[i] */
    for (unsigned i = 0; i < MLKEM_K; ++i) {
        for (unsigned j = 0; j < MLKEM_K; ++j) {
            sample_ntt(&a, rho, (uint8_t)i, (uint8_t)j);
            poly_basemul_acc(&acc, &a, &r[j], j != 0);
        }
        poly_invntt(&acc);
        sample_cbd2(&tmp, coins, (uint8_t)(MLKEM_K + i));
        poly_add(&acc, &acc, &tmp);
        poly_compress_10(ct + i * MLKEM_POLY_COMP_U, &acc);
    }

    /* v = InvNTT(sum_j t_hat[j] * r[j]) + e2 + Decompress_1(msg) */
    for (unsigned j = 0; j < MLKEM_K; ++j) {
        poly_frombytes_12(&a, ek + j * MLKEM_POLY_BYTES, false);
        poly_basemul_acc(&acc, &a, &r[j], j != 0);
    }
    poly_invntt(&acc);
    sample_cbd2(&tmp, coins, (uint8_t)(2 * MLKEM_K));
    poly_add(&acc, &acc, &tmp);
    poly_frommsg(&tmp, msg);
    poly_add(&acc, &acc, &tmp);
    poly_compress_4(ct + MLKEM_K * MLKEM_POLY_COMP_U, &acc);

cleanup:
    mbedtls_platform_zeroize(r, sizeof(r));
    mbedtls_platform_zeroize(&acc, sizeof(acc));
    mbedtls_platform_zeroize(&a, sizeof(a));
    mbedtls_platform_zeroize(&tmp, sizeof(tmp));
    return ok;
}

steadkey_result steadkey_mlkem768_encaps_derand(
    uint8_t ciphertext[STEADKEY_MLKEM768_CT_BYTES],
    uint8_t shared_secret[STEADKEY_MLKEM768_SS_BYTES],
    const uint8_t encapsulation_key[STEADKEY_MLKEM768_PK_BYTES],
    const uint8_t coins[32])
{
    if (!ciphertext || !shared_secret || !encapsulation_key || !coins)
        return STEADKEY_ERR_INVALID_ARGUMENT;
    uint8_t ek_hash[32], kr[64];
    sha3_256(ek_hash, encapsulation_key, STEADKEY_MLKEM768_PK_BYTES);
    sha3_512_pair(kr, coins, 32, ek_hash, sizeof(ek_hash));
    const bool ok = kpke_encrypt(ciphertext, encapsulation_key, coins, kr + 32, true);
    if (ok) {
        memcpy(shared_secret, kr, STEADKEY_MLKEM768_SS_BYTES);
    } else {
        mbedtls_platform_zeroize(ciphertext, STEADKEY_MLKEM768_CT_BYTES);
        mbedtls_platform_zeroize(shared_secret, STEADKEY_MLKEM768_SS_BYTES);
    }
    mbedtls_platform_zeroize(ek_hash, sizeof(ek_hash));
    mbedtls_platform_zeroize(kr, sizeof(kr));
    return ok ? STEADKEY_OK : STEADKEY_ERR_CRYPTO_DATA_INVALID;
}

steadkey_result steadkey_mlkem768_encaps(
    uint8_t ciphertext[STEADKEY_MLKEM768_CT_BYTES],
    uint8_t shared_secret[STEADKEY_MLKEM768_SS_BYTES],
    const uint8_t encapsulation_key[STEADKEY_MLKEM768_PK_BYTES])
{
    if (!ciphertext || !shared_secret || !encapsulation_key)
        return STEADKEY_ERR_INVALID_ARGUMENT;
    uint8_t coins[32];
    steadkey_result rc = random_bytes(coins, sizeof(coins));
    if (rc == STEADKEY_OK)
        rc = steadkey_mlkem768_encaps_derand(ciphertext, shared_secret, encapsulation_key, coins);
    mbedtls_platform_zeroize(coins, sizeof(coins));
    return rc;
}

#ifdef STEADKEY_MLKEM768_INCLUDE_DECAPS
static void poly_tobytes_12(uint8_t out[MLKEM_POLY_BYTES], const poly *p)
{
    for (unsigned i = 0; i < MLKEM_N / 2; ++i) {
        uint16_t t0 = to_canonical_u16(p->c[2 * i]);
        uint16_t t1 = to_canonical_u16(p->c[2 * i + 1]);
        out[3 * i] = (uint8_t)t0;
        out[3 * i + 1] = (uint8_t)((t0 >> 8) | (t1 << 4));
        out[3 * i + 2] = (uint8_t)(t1 >> 4);
    }
}

static void poly_decompress_10(poly *p, const uint8_t in[MLKEM_POLY_COMP_U])
{
    for (unsigned i = 0; i < MLKEM_N / 4; ++i) {
        uint32_t t0 = (uint32_t)in[5 * i] | (((uint32_t)in[5 * i + 1] & 0x03u) << 8);
        uint32_t t1 = ((uint32_t)in[5 * i + 1] >> 2) | (((uint32_t)in[5 * i + 2] & 0x0fu) << 6);
        uint32_t t2 = ((uint32_t)in[5 * i + 2] >> 4) | (((uint32_t)in[5 * i + 3] & 0x3fu) << 4);
        uint32_t t3 = ((uint32_t)in[5 * i + 3] >> 6) | ((uint32_t)in[5 * i + 4] << 2);
        p->c[4 * i] = (int16_t)((t0 * MLKEM_Q + 512u) >> 10);
        p->c[4 * i + 1] = (int16_t)((t1 * MLKEM_Q + 512u) >> 10);
        p->c[4 * i + 2] = (int16_t)((t2 * MLKEM_Q + 512u) >> 10);
        p->c[4 * i + 3] = (int16_t)((t3 * MLKEM_Q + 512u) >> 10);
    }
}

static void poly_decompress_4(poly *p, const uint8_t in[MLKEM_POLY_COMP_V])
{
    for (unsigned i = 0; i < MLKEM_N / 2; ++i) {
        uint32_t t0 = in[i] & 0x0fu;
        uint32_t t1 = in[i] >> 4;
        p->c[2 * i] = (int16_t)((t0 * MLKEM_Q + 8u) >> 4);
        p->c[2 * i + 1] = (int16_t)((t1 * MLKEM_Q + 8u) >> 4);
    }
}

static void poly_tomsg(uint8_t msg[32], const poly *p)
{
    memset(msg, 0, 32);
    for (unsigned i = 0; i < MLKEM_N; ++i) {
        uint32_t bit = compress_d(p->c[i], 1);
        msg[i >> 3] |= (uint8_t)(bit << (i & 7u));
    }
}

steadkey_result steadkey_mlkem768_keypair_derand(
    uint8_t ek[STEADKEY_MLKEM768_PK_BYTES],
    uint8_t dk[STEADKEY_MLKEM768_SK_BYTES],
    const uint8_t d[32],
    const uint8_t z[32])
{
    if (!ek || !dk || !d || !z) return STEADKEY_ERR_INVALID_ARGUMENT;
    uint8_t k_byte = MLKEM_K;
    uint8_t seed_buf[64];
    sha3_512_pair(seed_buf, d, 32, &k_byte, 1);
    const uint8_t *rho = seed_buf;
    const uint8_t *sigma = seed_buf + 32;
    poly s[MLKEM_K], acc, a, e;

    for (unsigned i = 0; i < MLKEM_K; ++i) {
        sample_cbd2(&s[i], sigma, (uint8_t)i);
        poly_ntt(&s[i]);
        poly_tobytes_12(dk + i * MLKEM_POLY_BYTES, &s[i]);
    }
    for (unsigned i = 0; i < MLKEM_K; ++i) {
        for (unsigned j = 0; j < MLKEM_K; ++j) {
            sample_ntt(&a, rho, (uint8_t)j, (uint8_t)i);
            poly_basemul_acc(&acc, &a, &s[j], j != 0);
        }
        poly_tomont(&acc);
        sample_cbd2(&e, sigma, (uint8_t)(MLKEM_K + i));
        poly_ntt(&e);
        poly_add(&acc, &acc, &e);
        poly_tobytes_12(ek + i * MLKEM_POLY_BYTES, &acc);
    }
    memcpy(ek + MLKEM_POLY_VEC_BYTES, rho, 32);
    memcpy(dk + MLKEM_POLY_VEC_BYTES, ek, STEADKEY_MLKEM768_PK_BYTES);
    sha3_256(dk + MLKEM_POLY_VEC_BYTES + STEADKEY_MLKEM768_PK_BYTES, ek, STEADKEY_MLKEM768_PK_BYTES);
    memcpy(dk + MLKEM_POLY_VEC_BYTES + STEADKEY_MLKEM768_PK_BYTES + 32, z, 32);

    mbedtls_platform_zeroize(seed_buf, sizeof(seed_buf));
    mbedtls_platform_zeroize(s, sizeof(s));
    mbedtls_platform_zeroize(&acc, sizeof(acc));
    mbedtls_platform_zeroize(&a, sizeof(a));
    mbedtls_platform_zeroize(&e, sizeof(e));
    return STEADKEY_OK;
}

steadkey_result steadkey_mlkem768_decaps(
    uint8_t shared_secret[STEADKEY_MLKEM768_SS_BYTES],
    const uint8_t ciphertext[STEADKEY_MLKEM768_CT_BYTES],
    const uint8_t dk[STEADKEY_MLKEM768_SK_BYTES])
{
    if (!shared_secret || !ciphertext || !dk) return STEADKEY_ERR_INVALID_ARGUMENT;
    const uint8_t *ek = dk + MLKEM_POLY_VEC_BYTES;
    const uint8_t *h = ek + STEADKEY_MLKEM768_PK_BYTES;
    const uint8_t *z = h + 32;
    poly s, u, acc;
    uint8_t msg[32], kr[64], kbar[32], c_check[STEADKEY_MLKEM768_CT_BYTES];

    for (unsigned i = 0; i < MLKEM_K; ++i) {
        poly_frombytes_12(&s, dk + i * MLKEM_POLY_BYTES, false);
        poly_decompress_10(&u, ciphertext + i * MLKEM_POLY_COMP_U);
        poly_ntt(&u);
        poly_basemul_acc(&acc, &s, &u, i != 0);
    }
    poly_invntt(&acc);
    poly_decompress_4(&u, ciphertext + MLKEM_K * MLKEM_POLY_COMP_U);
    poly_sub(&u, &u, &acc);
    poly_tomsg(msg, &u);

    sha3_512_pair(kr, msg, 32, h, 32);
    shake256_j(kbar, z, ciphertext);
    kpke_encrypt(c_check, ek, msg, kr + 32, false);

    /* Constant-time implicit rejection: choose kbar if c_check != ciphertext. */
    uint8_t diff = 0;
    for (unsigned i = 0; i < STEADKEY_MLKEM768_CT_BYTES; ++i) diff |= (uint8_t)(ciphertext[i] ^ c_check[i]);
    uint8_t mask = (uint8_t)(-((int)((diff | (uint8_t)(-diff)) >> 7)));
    for (unsigned i = 0; i < STEADKEY_MLKEM768_SS_BYTES; ++i)
        shared_secret[i] = (uint8_t)(kr[i] ^ (mask & (kr[i] ^ kbar[i])));

    mbedtls_platform_zeroize(&s, sizeof(s));
    mbedtls_platform_zeroize(&u, sizeof(u));
    mbedtls_platform_zeroize(&acc, sizeof(acc));
    mbedtls_platform_zeroize(msg, sizeof(msg));
    mbedtls_platform_zeroize(kr, sizeof(kr));
    mbedtls_platform_zeroize(kbar, sizeof(kbar));
    mbedtls_platform_zeroize(c_check, sizeof(c_check));
    return STEADKEY_OK;
}
#endif
