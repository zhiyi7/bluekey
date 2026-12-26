#include "psa/crypto.h"
#include "hal/crypto.h"
#include "hal/crypto_platform.h"
#include "mbedtls/platform_util.h"

#include "hardware/regs/addressmap.h"
#include "hardware/regs/otp.h"
#include "hardware/regs/otp_data.h"
#include "hardware/structs/otp.h"

/*
 * RP2350 Plan A hardware device root stored in dedicated OTP pages 48..51
 * (strictly avoiding pages 62/63 due to RP2350-E15 on A2 silicon).
 *
 * Each root block b (0..3) maps to OTP page (48 + b), base row = (48 + b) * 64:
 *   rows +0..+15 : 16 ECC-coded 16-bit words (32-byte hardware root key)
 *   row  +16     : ECC-coded validity marker (0xB10E)
 *   PAGE_LOCK1   : LOCK_BL = INACCESSIBLE (3), LOCK_NS = INACCESSIBLE (3),
 *                  LOCK_S = READ_ONLY (1)
 */
enum {
    RP2350_ROOT_PAGE_BASE = 48,
    RP2350_ROOT_BLOCK_COUNT = 4,
    RP2350_OTP_ROWS_PER_PAGE = 64,
    RP2350_ROOT_WORDS = 16,
    RP2350_ROOT_MAGIC = 0xB10Eu
};

static uint8_t otp_vote3(uint32_t raw24)
{
    uint8_t b0 = (uint8_t)(raw24 & 0xffu);
    uint8_t b1 = (uint8_t)((raw24 >> 8) & 0xffu);
    uint8_t b2 = (uint8_t)((raw24 >> 16) & 0xffu);
    return (uint8_t)((b0 & b1) | (b1 & b2) | (b0 & b2));
}

static bool root_page_locked_correctly(unsigned page)
{
    const volatile uint32_t *otp_raw = (const volatile uint32_t *)OTP_DATA_RAW_BASE;
    uint32_t lock1_row = OTP_DATA_PAGE0_LOCK1_ROW + page * 2u;
    uint8_t lock1 = otp_vote3(otp_raw[lock1_row]);
    uint8_t lock_bl = (uint8_t)((lock1 & OTP_DATA_PAGE0_LOCK1_LOCK_BL_BITS) >> OTP_DATA_PAGE0_LOCK1_LOCK_BL_LSB);
    uint8_t lock_ns = (uint8_t)((lock1 & OTP_DATA_PAGE0_LOCK1_LOCK_NS_BITS) >> OTP_DATA_PAGE0_LOCK1_LOCK_NS_LSB);
    uint8_t lock_s = (uint8_t)((lock1 & OTP_DATA_PAGE0_LOCK1_LOCK_S_BITS) >> OTP_DATA_PAGE0_LOCK1_LOCK_S_LSB);
    return lock_bl == OTP_DATA_PAGE0_LOCK1_LOCK_BL_VALUE_INACCESSIBLE &&
           lock_ns == 0x3u &&
           lock_s == 0x1u;
}

static bool read_root_key(uint8_t block, uint8_t key[32])
{
    if (block >= RP2350_ROOT_BLOCK_COUNT) return false;
    unsigned page = RP2350_ROOT_PAGE_BASE + block;
    if (!root_page_locked_correctly(page)) return false;

    const volatile uint16_t *otp_ecc = (const volatile uint16_t *)OTP_DATA_BASE;
    uint32_t base_row = page * RP2350_OTP_ROWS_PER_PAGE;
    if (otp_ecc[base_row + RP2350_ROOT_WORDS] != RP2350_ROOT_MAGIC) return false;

    bool all_zero = true, all_ff = true;
    for (unsigned i = 0; i < RP2350_ROOT_WORDS; i++) {
        uint16_t word = otp_ecc[base_row + i];
        key[i * 2] = (uint8_t)(word & 0xffu);
        key[i * 2 + 1] = (uint8_t)(word >> 8);
        if (word != 0x0000u) all_zero = false;
        if (word != 0xffffu) all_ff = false;
    }
    if (all_zero || all_ff) {
        mbedtls_platform_zeroize(key, 32);
        return false;
    }
    return true;
}

bool platform_root_available(uint8_t block)
{
    uint8_t key[32];
    bool ok = read_root_key(block, key);
    mbedtls_platform_zeroize(key, sizeof(key));
    return ok;
}

steadkey_result platform_root_hmac(uint8_t block, const void *input, size_t length, uint8_t output[32])
{
    if ((!input && length) || !output) return STEADKEY_ERR_INVALID_ARGUMENT;
    uint8_t key[32];
    if (!read_root_key(block, key)) return STEADKEY_ERR_ROOT_BINDING_HARDWARE_SLOT_UNAVAILABLE;
    steadkey_result status = steadkey_hmac(STEADKEY_HASH_SHA256, key, sizeof(key), input, length, output);
    mbedtls_platform_zeroize(key, sizeof(key));
    return status == STEADKEY_OK ? STEADKEY_OK : STEADKEY_ERR_IO_FAILURE;
}



static bool platform_secure_boot_enabled(void)
{
    return (otp_hw->critical & OTP_CRITICAL_SECURE_BOOT_ENABLE_BITS) != 0;
}

static bool hardware_root_policy_enabled(void)
{
    const uint32_t debug_locked = OTP_CRITICAL_DEBUG_DISABLE_BITS | OTP_CRITICAL_SECURE_DEBUG_DISABLE_BITS;
    return platform_secure_boot_enabled() && (otp_hw->critical & debug_locked) == debug_locked;
}

bool platform_root_usable(uint8_t block)
{
    return hardware_root_policy_enabled() && platform_root_available(block);
}

steadkey_result platform_root_candidates(platform_root_candidate *list, size_t capacity, size_t *count)
{
    if (!list || !count) return STEADKEY_ERR_INVALID_ARGUMENT;
    *count = 0;
    if (!hardware_root_policy_enabled()) return STEADKEY_OK;
    for (uint8_t i = 0; i < RP2350_ROOT_BLOCK_COUNT; ++i) {
        if (!platform_root_available(i)) continue;
        static const uint8_t label[] = "SteadKey vault root probe v1";
        uint8_t actual[32];
        steadkey_result rc = platform_root_hmac(i, label, sizeof(label) - 1, actual);
        mbedtls_platform_zeroize(actual, sizeof(actual));
        if (rc != STEADKEY_OK) return rc;
        if (*count == capacity) return STEADKEY_ERR_BUFFER_TOO_SMALL;
        list[(*count)++].slot = i;
    }
    return STEADKEY_OK;
}
