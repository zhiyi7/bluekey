#include "hal/platform_runtime.h"

#include <string.h>
#include "esp_app_desc.h"
#include "esp_log.h"
#include "esp_chip_info.h"
#include "esp_efuse.h"
#include "esp_flash.h"
#include "sdkconfig.h"
#include "esp_mac.h"
#include "esp_ota_ops.h"
#include "esp_secure_boot.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"

static StaticSemaphore_t random_lock_buffer;
static SemaphoreHandle_t random_lock;
static portMUX_TYPE private_link_lock = portMUX_INITIALIZER_UNLOCKED;

int64_t platform_time_us(void) { return esp_timer_get_time(); }
void platform_restart(void) { esp_restart(); }

bool platform_random_lock_init(void)
{
    if (!random_lock) random_lock = xSemaphoreCreateMutexStatic(&random_lock_buffer);
    return random_lock != NULL;
}

bool platform_random_lock_take(void)
{
    return random_lock && xSemaphoreTake(random_lock, portMAX_DELAY) == pdTRUE;
}

void platform_random_lock_release(void) { xSemaphoreGive(random_lock); }
void platform_private_link_lock(void) { portENTER_CRITICAL(&private_link_lock); }
void platform_private_link_unlock(void) { portEXIT_CRITICAL(&private_link_lock); }

static const char *reset_reason_name(esp_reset_reason_t reason)
{
    switch (reason) {
        case ESP_RST_POWERON: return "poweron";
        case ESP_RST_SW: return "software";
        case ESP_RST_PANIC: return "panic";
        case ESP_RST_INT_WDT: return "int_wdt";
        case ESP_RST_TASK_WDT: return "task_wdt";
        case ESP_RST_WDT: return "wdt";
        case ESP_RST_DEEPSLEEP: return "deepsleep";
        case ESP_RST_BROWNOUT: return "brownout";
        case ESP_RST_SDIO: return "sdio";
        default: return "unknown";
    }
}

void platform_read_device_info(platform_device_info *info)
{
    const esp_app_desc_t *app = esp_app_get_description();
    esp_chip_info_t chip;
    esp_ota_img_states_t state;
    esp_chip_info(&chip);
    *info = (platform_device_info){
        .version = app->version, .date = app->date, .time = app->time, .sdk = app->idf_ver,
        .model = "ESP32-S3",
        .revision = chip.revision, .cores = chip.cores, .reset_reason = reset_reason_name(esp_reset_reason()),
        .storage_backend = "LittleFS",
        .free_heap = esp_get_free_heap_size(), .minimum_heap = esp_get_minimum_free_heap_size(),
        .secure_boot = esp_secure_boot_enabled(), .flash_encrypted = esp_efuse_is_flash_encryption_enabled(),
        .image_confirmed = esp_ota_get_state_partition(esp_ota_get_running_partition(), &state) == ESP_OK &&
                           state == ESP_OTA_IMG_VALID,
    };
    (void)esp_flash_get_size(NULL, &info->flash_bytes);
    (void)esp_read_mac(info->radio_id, ESP_MAC_BT);
    memcpy(info->image_hash, app->app_elf_sha256, sizeof(info->image_hash));
}

void platform_report_startup(steadkey_startup_event event, long detail)
{
    switch (event) {
        case STEADKEY_STARTUP_CRYPTO_FAILED:
            ESP_LOGE("steadkey", "PSA Crypto initialization failed: %ld", detail); break;
        case STEADKEY_STARTUP_ENTROPY_REQUIRED:
            ESP_LOGE("steadkey", "Board entropy unavailable; credential services not started"); break;
        case STEADKEY_STARTUP_ENTROPY_DEGRADED:
            ESP_LOGE("steadkey", "Board entropy unavailable. Operations needing fresh randomness will fail"); break;
        case STEADKEY_STARTUP_ROOT_FAILED:
            ESP_LOGE("steadkey", "Vault root unavailable: %ld", detail); break;
        case STEADKEY_STARTUP_RESET_STATE_FAILED:
            ESP_LOGE("steadkey", "Vault reset state unavailable: %ld", detail); break;
        case STEADKEY_STARTUP_PIN_MIGRATION_PENDING:
            ESP_LOGW("steadkey", "Main PIN migration pending: %ld", detail); break;
        case STEADKEY_STARTUP_OATH_MIGRATION_PENDING:
            ESP_LOGW("steadkey", "OATH password migration unavailable: %ld", detail); break;
        case STEADKEY_STARTUP_BONDS_FAILED:
            ESP_LOGE("steadkey", "Bond storage unavailable: %ld", detail); break;
    }
}

void platform_report_reset_failure(uint8_t stage, steadkey_result result)
{
    ESP_LOGE("steadkey", "Vault reset stopped at checkpoint %u (%ld)", stage, (long)result);
}

bool platform_secure_notes_supported(void) { return STEADKEY_SECURE_NOTES; }
unsigned platform_credential_capacity(void)
{
#ifdef CREDENTIAL_CAPACITY
    return CREDENTIAL_CAPACITY;
#else
    return 512; /* Existing information report default, not a write quota. */
#endif
}
