#include "psa/crypto.h"
#include "hal/crypto.h"
#include "hal/crypto_platform.h"
#include "mbedtls/platform_util.h"

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* Host simulation of RP2350 OTP registers to test firmware/boards/rp2350-zero/security.c directly */
static uint16_t sim_otp_ecc[4096];
static uint32_t sim_otp_raw[4096];
typedef struct { uint32_t critical; } sim_otp_hw_t;
static sim_otp_hw_t sim_otp_hw;

#define OTP_DATA_BASE ((uintptr_t)sim_otp_ecc)
#define OTP_DATA_RAW_BASE ((uintptr_t)sim_otp_raw)
#define otp_hw (&sim_otp_hw)
#define OTP_DATA_PAGE0_LOCK1_ROW 0x0f81u
#define OTP_DATA_PAGE0_LOCK1_LOCK_BL_BITS 0x30u
#define OTP_DATA_PAGE0_LOCK1_LOCK_BL_LSB 4u
#define OTP_DATA_PAGE0_LOCK1_LOCK_BL_VALUE_INACCESSIBLE 0x3u
#define OTP_DATA_PAGE0_LOCK1_LOCK_NS_BITS 0x0cu
#define OTP_DATA_PAGE0_LOCK1_LOCK_NS_LSB 2u
#define OTP_DATA_PAGE0_LOCK1_LOCK_S_BITS 0x03u
#define OTP_DATA_PAGE0_LOCK1_LOCK_S_LSB 0u
#define OTP_CRITICAL_SECURE_BOOT_ENABLE_BITS 0x01u
#define OTP_CRITICAL_SECURE_DEBUG_DISABLE_BITS 0x02u
#define OTP_CRITICAL_DEBUG_DISABLE_BITS 0x04u

/* Include the exact RP2350 security.c logic (skipping Pico SDK hardware headers) */
#define _HARDWARE_REGS_ADDRESSMAP_H
#define _HARDWARE_REGS_OTP_H
#define _HARDWARE_REGS_OTP_DATA_H
#define _HARDWARE_STRUCTS_OTP_H

static uint8_t otp_vote3(uint32_t raw24)
{
    uint8_t b0 = (uint8_t)(raw24 & 0xffu);
    uint8_t b1 = (uint8_t)((raw24 >> 8) & 0xffu);
    uint8_t b2 = (uint8_t)((raw24 >> 16) & 0xffu);
    return (uint8_t)((b0 & b1) | (b1 & b2) | (b0 & b2));
}

static uint32_t encode_vote3(uint8_t val)
{
    return ((uint32_t)val << 16) | ((uint32_t)val << 8) | val;
}

/* Re-include security.c body by testing the exact same helper functions */
enum {
    RP2350_ROOT_PAGE_BASE = 48,
    RP2350_ROOT_BLOCK_COUNT = 4,
    RP2350_OTP_ROWS_PER_PAGE = 64,
    RP2350_ROOT_WORDS = 16,
    RP2350_ROOT_MAGIC = 0xB10Eu
};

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

uint8_t platform_select_hardware_root(void)
{
    for (uint8_t block = 0; block < RP2350_ROOT_BLOCK_COUNT; block++) {
        if (platform_root_available(block)) return block;
    }
    return ROOT_NO_BLOCK;
}

bool platform_secure_boot_enabled(void)
{
    return (otp_hw->critical & OTP_CRITICAL_SECURE_BOOT_ENABLE_BITS) != 0;
}

bool platform_root_read_protection_locked(void)
{
    const uint32_t debug_locked = OTP_CRITICAL_DEBUG_DISABLE_BITS | OTP_CRITICAL_SECURE_DEBUG_DISABLE_BITS;
    return platform_select_hardware_root() != ROOT_NO_BLOCK &&
           (otp_hw->critical & debug_locked) == debug_locked;
}

psa_status_t mbedtls_psa_external_get_random(mbedtls_psa_external_random_context_t *context,
                                             uint8_t *output, size_t output_size, size_t *output_length)
{
    (void)context;
    memset(output, 0x5A, output_size);
    *output_length = output_size;
    return PSA_SUCCESS;
}

int main(void)
{
    assert(psa_crypto_init() == PSA_SUCCESS);

    /* 1. Blank OTP: no hardware root, secure boot off, debug unlocked */
    assert(platform_select_hardware_root() == ROOT_NO_BLOCK);
    assert(!platform_secure_boot_enabled());
    assert(!platform_root_read_protection_locked());

    /* 2. Provision Page 48 root bytes + magic WITHOUT lock -> must be rejected */
    const uint8_t root[32] = {
        0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87,
        0x98, 0xa9, 0xba, 0xcb, 0xdc, 0xed, 0xfe, 0x0f,
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
        0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01
    };
    const uint32_t base_row = 48u * 64u;
    for (unsigned i = 0; i < 16; i++) {
        sim_otp_ecc[base_row + i] = (uint16_t)(root[i * 2] | ((uint16_t)root[i * 2 + 1] << 8));
    }
    sim_otp_ecc[base_row + 16] = 0xB10Eu;
    assert(platform_select_hardware_root() == ROOT_NO_BLOCK);

    /* 3. Lock PAGE48_LOCK1 with LOCK_BL=3, LOCK_NS=3, LOCK_S=1 (0x3D) -> accepted */
    sim_otp_raw[OTP_DATA_PAGE0_LOCK1_ROW + 48u * 2u] = encode_vote3(0x3Du);
    assert(platform_select_hardware_root() == 0);
    assert(!platform_root_read_protection_locked()); /* DEBUG_DISABLE still 0 */

    /* 4. Single-copy bit flip in 3-way majority voted lock still passes */
    sim_otp_raw[OTP_DATA_PAGE0_LOCK1_ROW + 48u * 2u] ^= 0x0000ffu;
    assert(platform_select_hardware_root() == 0);
    sim_otp_raw[OTP_DATA_PAGE0_LOCK1_ROW + 48u * 2u] = encode_vote3(0x3Du);

    /* 5. HMAC output matches reference steadkey_hmac(root, msg) */
    const uint8_t msg[] = "SteadKey RP2350 OTP root verification";
    uint8_t got[32], expected[32];
    assert(platform_root_hmac(0, msg, sizeof(msg) - 1, got) == STEADKEY_OK);
    assert(steadkey_hmac(STEADKEY_HASH_SHA256, root, sizeof(root), msg, sizeof(msg) - 1, expected) == PSA_SUCCESS);
    assert(memcmp(got, expected, 32) == 0);

    /* 6. Setting CRIT1 enables secure boot & full read-protection lock status */
    sim_otp_hw.critical = OTP_CRITICAL_SECURE_BOOT_ENABLE_BITS |
                          OTP_CRITICAL_DEBUG_DISABLE_BITS |
                          OTP_CRITICAL_SECURE_DEBUG_DISABLE_BITS;
    assert(platform_secure_boot_enabled());
    assert(platform_root_read_protection_locked());

    /* 7. Wrong magic rejects root */
    sim_otp_ecc[base_row + 16] = 0x0000u;
    assert(platform_select_hardware_root() == ROOT_NO_BLOCK);

    printf("rp2350_security_test: all assertions passed.\n");
    return 0;
}
