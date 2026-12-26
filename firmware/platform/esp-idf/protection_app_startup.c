#include "sdkconfig.h"
#include "esp_err.h"

#if CONFIG_SECURE_DISABLE_ROM_DL_MODE || CONFIG_BOOTLOADER_APP_ANTI_ROLLBACK || \
    CONFIG_SECURE_FLASH_ENC_ENABLED || CONFIG_NVS_SEC_KEY_PROTECT_USING_HMAC || \
    CONFIG_BOOTLOADER_ANTI_ROLLBACK_ENABLE || CONFIG_BOOT_ROM_LOG_ALWAYS_OFF || \
    CONFIG_BOOT_ROM_LOG_ON_GPIO_LOW || CONFIG_BOOT_ROM_LOG_ON_GPIO_HIGH
#error The SteadKey signed trial application must not provision eFuses at startup
#endif

// ESP-IDF calls both functions before app_main. The gated second-stage
// bootloader owns the entire Secure Boot and ROM download policy.
esp_err_t __wrap_esp_efuse_enable_rom_secure_download_mode(void)
{
    return ESP_OK;
}

void __wrap_esp_secure_boot_init_checks(void)
{
}
