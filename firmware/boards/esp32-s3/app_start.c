#include "app.h"
#include "hal/board_hardware.h"
#include "state_machine/light_state.h"
#include "s3_application_gate.h"
#include "usb_s3.h"
#include "usecase/settings.h"
#include "sdkconfig.h"

#include "esp_idf_version.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

void bluekey_app_board_startup_failed(void)
{
    bluekey_load_default_lights();
    board_event(LIGHT_AUTH_FAILURE);
    for (;;) {
        board_lights(esp_timer_get_time(), false, false, false);
        vTaskDelay(pdMS_TO_TICKS(20));
    }
}

bool bluekey_app_board_prepare(void)
{
    if (bluekey_s3_application_init()) return true;
    ESP_LOGE("bluekey", "S3 application lock unavailable");
    return false;
}

#ifdef BLUEKEY_APP_USB
void bluekey_app_board_start_usb(int64_t boot_time)
{
    (void)boot_time;
    const esp_err_t rc = bluekey_s3_usb_start();
    if (rc != ESP_OK) ESP_LOGE("bluekey", "USB startup failed: %s", esp_err_to_name(rc));
#if !CONFIG_BLUEKEY_TRANSPORT_BLE
    else board_startup_indicator(false, esp_timer_get_time());
#endif
}
#endif

void app_main(void)
{
    ESP_LOGI("bluekey", "BlueKey ESP32-S3 starting, ESP-IDF %s", esp_get_idf_version());
    bluekey_app_run((bluekey_app_start_options){.require_entropy = true, .initialize_usb_session = true});
}
