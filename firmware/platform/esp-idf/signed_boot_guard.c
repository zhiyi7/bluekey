#include "sdkconfig.h"
#if CONFIG_SECURE_BOOT_V1_ENABLED || \
    CONFIG_SECURE_DISABLE_ROM_DL_MODE || CONFIG_BOOTLOADER_ANTI_ROLLBACK_ENABLE || \
    CONFIG_BOOT_ROM_LOG_ALWAYS_OFF || CONFIG_BOOT_ROM_LOG_ON_GPIO_LOW || CONFIG_BOOT_ROM_LOG_ON_GPIO_HIGH
#error Unsupported SteadKey bootloader security configuration
#endif
#if !CONFIG_SECURE_BOOT_V2_ENABLED && !defined(STEADKEY_ALLOW_UNSIGNED)
#error SteadKey requires the same gated Secure Boot V2 bootloader unless built with STEADKEY_UNSIGNED=ON
#endif
#if CONFIG_SECURE_BOOT_V2_ENABLED
#include "esp_image_format.h"
#include "esp_secure_boot.h"
#include "bootloader_sha.h"
#include "esp_rom_crc.h"
#include "rom/secure_boot.h"

#if !CONFIG_SECURE_SIGNED_APPS_RSA_SCHEME || !CONFIG_SECURE_SIGNED_ON_BOOT || \
    !CONFIG_SECURE_SIGNED_ON_UPDATE || !CONFIG_SECURE_BOOT_V2_ALLOW_EFUSE_RD_DIS || \
    CONFIG_SECURE_BOOT_REQUIRE_ALREADY_ENABLED || CONFIG_SECURE_BOOT_ALLOW_UNUSED_DIGEST_SLOTS || \
    CONFIG_SECURE_BOOT_ENABLE_AGGRESSIVE_KEY_REVOKE || CONFIG_SECURE_BOOT_ALLOW_JTAG || \
    !CONFIG_SECURE_ENABLE_SECURE_ROM_DL_MODE || CONFIG_BOOTLOADER_SKIP_VALIDATE_IN_DEEP_SLEEP || \
    CONFIG_SECURE_FLASH_ENC_ENABLED || CONFIG_BOOTLOADER_APP_ANTI_ROLLBACK || CONFIG_NVS_SEC_KEY_PROTECT_USING_HMAC
#error Unsupported SteadKey bootloader security configuration
#endif

// ROM and the second stage still enforce signature verification. Firmware
// cannot change permanent security state; provisioning is external only.
esp_err_t __wrap_esp_secure_boot_v2_permanently_enable(const esp_image_metadata_t *image)
{
    (void)image;
    return ESP_OK;
}

#include "steadkey_boot_digest.h"

static bool bytes_match(const void *left, const void *right, size_t length)
{
    const uint8_t *a = left, *b = right;
    uint8_t diff = 0;
    for (size_t i = 0; i < length; i++) diff |= a[i] ^ b[i];
    return diff == 0;
}

static bool verify_pinned(const ets_secure_boot_signature_t *sig, const uint8_t digest[32], uint8_t verified[32])
{
    const ets_secure_boot_sig_block_t *block = &sig->block[0];
    if (block->magic_byte != ETS_SECURE_BOOT_V2_SIGNATURE_MAGIC || block->version != ESP_SECURE_BOOT_SCHEME ||
        block->block_crc != esp_rom_crc32_le(0, (const uint8_t *)block, CRC_SIGN_BLOCK_LEN) ||
        !bytes_match(block->image_digest, digest, 32)) return false;
    // Before hardware Secure Boot is enabled, accept only the pinned signing key.
    for (size_t i = sizeof(*block); i < sizeof(*sig); i++) {
        if (((const uint8_t *)sig)[i] != 0xff) return false;
    }
    uint8_t digest_key[32];
    bootloader_sha256_handle_t sha = bootloader_sha256_start();
    if (!sha) return false;
    bootloader_sha256_data(sha, &block->key, sizeof(block->key));
    bootloader_sha256_finish(sha, digest_key);
    return bytes_match(digest_key, public_key_digest, sizeof(digest_key)) &&
           ets_rsa_pss_verify(&block->key, block->signature, digest, verified) && bytes_match(digest, verified, 32);
}

esp_err_t __real_esp_secure_boot_verify_sbv2_signature_block(const ets_secure_boot_signature_t *sig,
                                                             const uint8_t *digest, uint8_t *verified);

esp_err_t __wrap_esp_secure_boot_verify_sbv2_signature_block(const ets_secure_boot_signature_t *sig,
                                                             const uint8_t *digest, uint8_t *verified)
{
    if (esp_secure_boot_enabled()) return __real_esp_secure_boot_verify_sbv2_signature_block(sig, digest, verified);
    return verify_pinned(sig, digest, verified) ? ESP_OK : ESP_ERR_IMAGE_INVALID;
}

#endif
