#define MBEDTLS_ALLOW_PRIVATE_ACCESS

#include "hal/crypto_backend.h"
#include "hardware/resets.h"
#include "hardware/sha256.h"
#include "mbedtls/platform_util.h"
#include "mbedtls/private/sha256.h"
#include "psa/crypto.h"

#include <string.h>

extern int __real_mbedtls_sha256_starts(mbedtls_sha256_context *ctx, int is224);
extern int __real_mbedtls_sha256_update(mbedtls_sha256_context *ctx, const unsigned char *input, size_t ilen);
extern int __real_mbedtls_sha256_finish(mbedtls_sha256_context *ctx, unsigned char *output);
extern void __real_mbedtls_sha256_clone(mbedtls_sha256_context *dst, const mbedtls_sha256_context *src);
extern void __real_mbedtls_sha256_free(mbedtls_sha256_context *ctx);

#define HW_CTX_DIRECT ((const mbedtls_sha256_context *)1)

static const mbedtls_sha256_context *hw_ctx;
static bool sha256_unreset;

static inline void hw_ensure_ready(void)
{
    if (!sha256_unreset) {
        unreset_block_wait(RESETS_RESET_SHA256_BITS);
        sha256_unreset = true;
    }
}

static inline void hw_begin(void)
{
    hw_ensure_ready();
    sha256_err_not_ready_clear();
    sha256_set_bswap(true);
    sha256_start();
}

static inline void hw_scrub(void)
{
    sha256_start();
}

static inline void hw_feed_block(const uint8_t *block)
{
    sha256_wait_ready_blocking();
    if (((uintptr_t)block & 3u) == 0) {
        const uint32_t *words = (const uint32_t *)(const void *)block;
        for (unsigned i = 0; i < 16; i++) {
            sha256_hw->wdata = words[i];
        }
    } else {
        for (unsigned i = 0; i < 16; i++) {
            uint32_t word;
            memcpy(&word, block + i * 4, sizeof(word));
            sha256_hw->wdata = word;
        }
    }
}

static inline void hw_read_digest(uint8_t output[32])
{
    sha256_wait_valid_blocking();
    for (unsigned i = 0; i < 8; i++) {
        uint32_t word = __builtin_bswap32(sha256_hw->sum[i]);
        memcpy(output + i * 4, &word, sizeof(word));
    }
}

static void hw_finish_padded(uint8_t buffer[64], uint32_t total_low, uint32_t total_high, uint8_t output[32])
{
    uint32_t used = total_low & 0x3fu;
    buffer[used++] = 0x80u;
    if (used <= 56u) {
        memset(buffer + used, 0, 56u - used);
    } else {
        memset(buffer + used, 0, 64u - used);
        hw_feed_block(buffer);
        memset(buffer, 0, 56u);
    }
    uint32_t high_be = __builtin_bswap32((total_low >> 29) | (total_high << 3));
    uint32_t low_be = __builtin_bswap32(total_low << 3);
    memcpy(buffer + 56, &high_be, 4);
    memcpy(buffer + 60, &low_be, 4);
    hw_feed_block(buffer);
    hw_read_digest(output);
}

int __wrap_mbedtls_sha256_starts(mbedtls_sha256_context *ctx, int is224)
{
    if (ctx && ctx == hw_ctx) {
        hw_scrub();
        hw_ctx = NULL;
    }
    if (ctx && !is224 && hw_ctx == NULL) {
        hw_ctx = ctx;
        ctx->total[0] = 0;
        ctx->total[1] = 0;
#if defined(MBEDTLS_SHA224_C)
        ctx->is224 = 0;
#endif
        hw_begin();
        return 0;
    }
    return __real_mbedtls_sha256_starts(ctx, is224);
}

int __wrap_mbedtls_sha256_update(mbedtls_sha256_context *ctx, const unsigned char *input, size_t ilen)
{
    if (!ctx || ctx != hw_ctx) {
        return __real_mbedtls_sha256_update(ctx, input, ilen);
    }
    if (ilen == 0) return 0;

    uint32_t left = ctx->total[0] & 0x3fu;
    size_t fill = 64u - left;
    ctx->total[0] += (uint32_t)ilen;
    if (ctx->total[0] < (uint32_t)ilen) ctx->total[1]++;

    if (left && ilen >= fill) {
        memcpy(ctx->buffer + left, input, fill);
        hw_feed_block(ctx->buffer);
        input += fill;
        ilen -= fill;
        left = 0;
    }
    while (ilen >= 64u) {
        hw_feed_block(input);
        input += 64u;
        ilen -= 64u;
    }
    if (ilen > 0) {
        memcpy(ctx->buffer + left, input, ilen);
    }
    return 0;
}

int __wrap_mbedtls_sha256_finish(mbedtls_sha256_context *ctx, unsigned char *output)
{
    if (!ctx || ctx != hw_ctx) {
        return __real_mbedtls_sha256_finish(ctx, output);
    }
    hw_finish_padded(ctx->buffer, ctx->total[0], ctx->total[1], output);
    hw_scrub();
    mbedtls_platform_zeroize(ctx->buffer, sizeof(ctx->buffer));
    hw_ctx = NULL;
    return 0;
}

void __wrap_mbedtls_sha256_clone(mbedtls_sha256_context *dst, const mbedtls_sha256_context *src)
{
    if (dst && dst == hw_ctx) {
        hw_scrub();
        hw_ctx = NULL;
    }
    if (dst && src && src == hw_ctx) {
        sha256_wait_valid_blocking();
        memcpy(dst->buffer, src->buffer, sizeof(dst->buffer));
        dst->total[0] = src->total[0];
        dst->total[1] = src->total[1];
        for (unsigned i = 0; i < 8; i++) {
            dst->state[i] = sha256_hw->sum[i];
        }
#if defined(MBEDTLS_SHA224_C)
        dst->is224 = 0;
#endif
        return;
    }
    __real_mbedtls_sha256_clone(dst, src);
}

void __wrap_mbedtls_sha256_free(mbedtls_sha256_context *ctx)
{
    if (ctx && ctx == hw_ctx) {
        hw_scrub();
        hw_ctx = NULL;
    }
    __real_mbedtls_sha256_free(ctx);
}

static void hw_sha256_stream_segments(const uint8_t *prefix64, const uint8_t *in1, size_t len1,
                                      const uint8_t *in2, size_t len2, uint8_t output[32])
{
    uint8_t buffer[64];
    uint32_t total_low = 0, total_high = 0;
    hw_begin();
    if (prefix64) {
        hw_feed_block(prefix64);
        total_low = 64u;
    }
    const uint8_t *inputs[2] = {in1, in2};
    const size_t lengths[2] = {len1, len2};
    uint32_t left = 0;
    for (unsigned s = 0; s < 2; s++) {
        const uint8_t *p = inputs[s];
        size_t n = lengths[s];
        if (!n) continue;
        total_low += (uint32_t)n;
        if (total_low < (uint32_t)n) total_high++;
        if (left && n >= 64u - left) {
            size_t fill = 64u - left;
            memcpy(buffer + left, p, fill);
            hw_feed_block(buffer);
            p += fill;
            n -= fill;
            left = 0;
        }
        while (n >= 64u) {
            hw_feed_block(p);
            p += 64u;
            n -= 64u;
        }
        if (n > 0) {
            memcpy(buffer + left, p, n);
            left += (uint32_t)n;
        }
    }
    hw_finish_padded(buffer, total_low, total_high, output);
    mbedtls_platform_zeroize(buffer, sizeof(buffer));
}

static void hw_sha256_pad_plus_32(const uint8_t pad[64], const uint8_t data[32], uint8_t output[32])
{
    uint8_t tail[64];
    hw_begin();
    hw_feed_block(pad);
    memcpy(tail, data, 32);
    tail[32] = 0x80u;
    memset(tail + 33, 0, 23);
    const uint32_t high_be = 0;
    const uint32_t low_be = __builtin_bswap32(96u * 8u);
    memcpy(tail + 56, &high_be, 4);
    memcpy(tail + 60, &low_be, 4);
    hw_feed_block(tail);
    hw_read_digest(output);
    mbedtls_platform_zeroize(tail, sizeof(tail));
}

static void hw_hmac_prepare_pads(const uint8_t *key, size_t key_length, uint8_t ipad[64], uint8_t opad[64])
{
    uint8_t kbuf[64] = {0};
    if (key_length > 64u) {
        hw_sha256_stream_segments(NULL, key, key_length, NULL, 0, kbuf);
    } else if (key_length > 0) {
        memcpy(kbuf, key, key_length);
    }
    for (unsigned i = 0; i < 64; i++) {
        ipad[i] = kbuf[i] ^ 0x36u;
        opad[i] = kbuf[i] ^ 0x5cu;
    }
    mbedtls_platform_zeroize(kbuf, sizeof(kbuf));
}

psa_status_t steadkey_backend_sha256(const uint8_t *input, size_t length, uint8_t output[32])
{
    if ((!input && length) || !output) return PSA_ERROR_INVALID_ARGUMENT;
    if (hw_ctx != NULL) return steadkey_psa_sha256(input, length, output);
    hw_ctx = HW_CTX_DIRECT;
    hw_sha256_stream_segments(NULL, input, length, NULL, 0, output);
    hw_scrub();
    hw_ctx = NULL;
    return PSA_SUCCESS;
}

psa_status_t steadkey_backend_hmac_sha256(const uint8_t *key, size_t key_length,
                                    const uint8_t *input, size_t length, uint8_t output[32])
{
    if ((!key && key_length) || (!input && length) || !output) return PSA_ERROR_INVALID_ARGUMENT;
    if (hw_ctx != NULL)
        return steadkey_psa_hmac(PSA_ALG_SHA_256, 32, key, key_length, input, length, output);
    hw_ctx = HW_CTX_DIRECT;
    uint8_t ipad[64], opad[64], inner[32];
    hw_hmac_prepare_pads(key, key_length, ipad, opad);
    hw_sha256_stream_segments(ipad, input, length, NULL, 0, inner);
    hw_sha256_pad_plus_32(opad, inner, output);
    hw_scrub();
    mbedtls_platform_zeroize(ipad, sizeof(ipad));
    mbedtls_platform_zeroize(opad, sizeof(opad));
    mbedtls_platform_zeroize(inner, sizeof(inner));
    hw_ctx = NULL;
    return PSA_SUCCESS;
}

psa_status_t steadkey_backend_pbkdf2_sha256(const uint8_t *password, size_t password_length,
                                      const uint8_t *salt, size_t salt_length,
                                      uint32_t iterations, uint8_t output[32])
{
    if (!iterations || (!password && password_length) || (!salt && salt_length) || !output) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if (hw_ctx != NULL)
        return steadkey_psa_pbkdf2_sha256(password, password_length, salt, salt_length, iterations, output);
    hw_ctx = HW_CTX_DIRECT;
    uint8_t ipad[64], opad[64], inner[32], u[32], t[32];
    const uint8_t block_index[4] = {0, 0, 0, 1};
    hw_hmac_prepare_pads(password, password_length, ipad, opad);
    hw_sha256_stream_segments(ipad, salt, salt_length, block_index, sizeof(block_index), inner);
    hw_sha256_pad_plus_32(opad, inner, u);
    memcpy(t, u, sizeof(t));
    for (uint32_t iter = 1; iter < iterations; iter++) {
        hw_sha256_pad_plus_32(ipad, u, inner);
        hw_sha256_pad_plus_32(opad, inner, u);
        for (unsigned i = 0; i < 32; i++) {
            t[i] ^= u[i];
        }
    }
    memcpy(output, t, sizeof(t));
    hw_scrub();
    mbedtls_platform_zeroize(ipad, sizeof(ipad));
    mbedtls_platform_zeroize(opad, sizeof(opad));
    mbedtls_platform_zeroize(inner, sizeof(inner));
    mbedtls_platform_zeroize(u, sizeof(u));
    mbedtls_platform_zeroize(t, sizeof(t));
    hw_ctx = NULL;
    return PSA_SUCCESS;
}
