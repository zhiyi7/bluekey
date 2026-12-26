#include "hal/crypto_platform.h"
#include "../../platform/common/entropy_fallback.h"

#include "bootloader_random.h"
#include "esp_random.h"
#include "esp_cpu.h"
#include "sdkconfig.h"
#if CONFIG_BT_ENABLED
#include "esp_bt.h"
#endif
#include "soc/apb_saradc_reg.h"
#include "soc/soc.h"
#if CONFIG_STEADKEY_TRANSPORT_BLE && CONFIG_STEADKEY_TRANSPORT_USB
#include "s3_radio_entropy.h"
#endif

static esp_err_t hardware_entropy(uint8_t output[32])
{
#if CONFIG_BT_ENABLED
    esp_bt_controller_status_t controller = esp_bt_controller_get_status();
    if (controller == ESP_BT_CONTROLLER_STATUS_ENABLED) {
#if CONFIG_BT_CTRL_MODEM_SLEEP
        return ESP_ERR_INVALID_STATE;
#else
        // The running controller keeps the RF entropy source available.
        esp_fill_random(output, 32);
        return ESP_OK;
#endif
    }
    // SAR ADC is safe only before RF controller initialization. Refuse the
    // intermediate state rather than using an unconfirmed entropy source.
    if (controller != ESP_BT_CONTROLLER_STATUS_IDLE) return ESP_ERR_INVALID_STATE;
#endif
    /* Retry the qualified SAR source once. Do not sample RNG with the ADC
     * trigger off, and do not turn on a radio to recover from this. */
    for (unsigned attempt = 0; attempt < 2; ++attempt) {
        bootloader_random_enable();
        if (REG_GET_BIT(APB_SARADC_CTRL2_REG, APB_SARADC_TIMER_EN)) {
            esp_fill_random(output, 32);
            bootloader_random_disable();
            return ESP_OK;
        }
        bootloader_random_disable();
    }
    return ESP_ERR_INVALID_STATE;
}

steadkey_result platform_hardware_entropy(uint8_t output[32])
{
#if CONFIG_STEADKEY_TRANSPORT_BLE && CONFIG_STEADKEY_TRANSPORT_USB
    esp_err_t rc = ESP_ERR_INVALID_STATE;
    if (s3_radio_entropy_claim()) {
        rc = hardware_entropy(output);
        s3_radio_entropy_release();
    }
#else
    const esp_err_t rc = hardware_entropy(output);
#endif
    return rc == ESP_OK || board_entropy_fallback_read(output, true, esp_cpu_get_cycle_count()) == ESP_OK
        ? STEADKEY_OK : STEADKEY_ERR_RANDOM_GENERATION_FAILED;
}
