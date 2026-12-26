#include "usb_s3.h"
#include "sdkconfig.h"

#if CONFIG_STEADKEY_TRANSPORT_USB
#include <stdatomic.h>
#include "hal/crypto_platform.h"
#include "esp_private/usb_phy.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "tusb.h"
#include "protocol/usb_dispatch.h"
#include "app.h"
#include "protocol/usb_device.h"
#include "common/usb_serial.h"
#include "hal/usb_platform.h"
#include "hal/platform_runtime.h"
#include "s3_application_gate.h"

#ifdef CONFIG_STEADKEY_TRANSPORT_BLE
enum { USB_HAS_PEER = 1 };
#else
enum { USB_HAS_PEER = 0 };
#endif

static usb_phy_handle_t phy;
static atomic_int startup_result;
static bool started;
static portMUX_TYPE reset_lock = portMUX_INITIALIZER_UNLOCKED;
static bool reset_pending;
static int64_t link_end_at;
static uint32_t serial_number;
static TaskHandle_t usb_task;

uint32_t usb_device_serial(void)
{
    return serial_number;
}

void usb_platform_note_event(bool reset, bool in_isr)
{
    if (reset) {
        if (in_isr) portENTER_CRITICAL_ISR(&reset_lock);
        else portENTER_CRITICAL(&reset_lock);
        reset_pending = true;
        if (in_isr) portEXIT_CRITICAL_ISR(&reset_lock);
        else portEXIT_CRITICAL(&reset_lock);
    }
    if (in_isr) {
        BaseType_t higher = pdFALSE;
        vTaskNotifyGiveFromISR(usb_task, &higher);
        if (higher) portYIELD_FROM_ISR();
    } else {
        (void)xTaskNotifyGive(usb_task);
    }
}

void usb_platform_bus_event(bool reset, bool disconnect, bool in_isr)
{
    if (reset || disconnect) {
        usb_platform_note_link_end(esp_timer_get_time(), in_isr);
        usb_platform_set_attached(false);
        usb_platform_bump_reset_epoch();
    }
    usb_platform_note_event(reset, in_isr);
}

void usb_platform_note_link_end(int64_t at_us, bool in_isr)
{
    if (in_isr) portENTER_CRITICAL_ISR(&reset_lock);
    else portENTER_CRITICAL(&reset_lock);
    if (usb_platform_reset_epoch() == usb_platform_handled_epoch() || !link_end_at)
        link_end_at = at_us;
    if (in_isr) portEXIT_CRITICAL_ISR(&reset_lock);
    else portEXIT_CRITICAL(&reset_lock);
}

int64_t usb_platform_link_end_at(void)
{
    portENTER_CRITICAL(&reset_lock);
    const int64_t at = link_end_at;
    portEXIT_CRITICAL(&reset_lock);
    return at;
}

void usb_platform_wait_activity(void)
{
    // USB DCD events wake the task immediately. The tick is only a fallback
    // for physical-touch/deadline work when the wire is otherwise idle.
    (void)ulTaskNotifyTake(pdTRUE, 1);
}

void usb_platform_wait_runtime(bool keep_polling)
{
    (void)ulTaskNotifyTake(pdTRUE, keep_polling ? 1 : portMAX_DELAY);
}

void usb_platform_start(void) { /* The worker has already initialized TinyUSB. */ }
void usb_platform_pump(void) { tud_task_ext(0, false); }
void usb_platform_report_retry(void)
{
    usb_platform_wait_activity();
}
bool usb_platform_enter_transport(bool needs_application)
{
    return needs_application && steadkey_s3_application_try_enter();
}

bool usb_platform_enter_application(bool has_work)
{
    return (!USB_HAS_PEER || has_work) && steadkey_s3_application_try_enter();
}

void usb_platform_leave_application(void) { steadkey_s3_application_leave(); }
bool usb_platform_defer_feature_reports(void) { return true; }
bool usb_platform_shares_application(void) { return USB_HAS_PEER; }
bool usb_platform_reset_shared_session(void) { return false; }

bool usb_platform_touch_waiting(void)
{
    return USB_HAS_PEER && steadkey_s3_application_touch_waiting();
}

bool usb_platform_touch_cancelled(void)
{
    return USB_HAS_PEER && steadkey_s3_application_touch_cancelled();
}

void usb_platform_begin_touch(void)
{
    if (USB_HAS_PEER) {
        steadkey_s3_application_clear_cancel();
        steadkey_s3_application_set_touch_waiting(true);
    }
}

void usb_platform_end_touch(void)
{
    if (USB_HAS_PEER) steadkey_s3_application_set_touch_waiting(false);
}

uint32_t usb_platform_next_generation(uint32_t *generation)
{
    *generation = (*generation + 1) & STEADKEY_S3_BLE_OWNER_MASK;
    if (!*generation) *generation = 1;
    return *generation | STEADKEY_S3_USB_OWNER_BIT;
}

/* The worker owns its idle wait; this board does not implement BOOTSEL. */
void usb_platform_idle(void) {}
const char *usb_platform_bootloader_request(void) { return NULL; }
void usb_platform_schedule_bootloader(void) {}
void usb_platform_poll_bootloader(void) {}
uint32_t platform_usb_serial(void) { return usb_device_serial(); }
void platform_schedule_bootloader(void) { usb_platform_schedule_bootloader(); }

bool usb_platform_take_reset(void)
{
    portENTER_CRITICAL(&reset_lock);
    bool reset = reset_pending;
    reset_pending = false;
    portEXIT_CRITICAL(&reset_lock);
    return reset;
}

typedef struct {
    TaskHandle_t app;
} usb_task_request;

static usb_task_request task_request;

/* Keep TinyUSB initialization and all event processing on the same core:
 * its DWC2 interrupt is allocated on the initializing core. */
static void usb_worker(void *arg)
{
    const usb_task_request request = *(const usb_task_request *)arg;
    usb_task = xTaskGetCurrentTaskHandle();
    const usb_phy_config_t config = {
        .controller = USB_PHY_CTRL_OTG, .target = USB_PHY_TARGET_INT,
        .otg_mode = USB_OTG_MODE_DEVICE, .otg_speed = USB_PHY_SPEED_FULL,
    };
    esp_err_t result = usb_new_phy(&config, &phy);
    if (result == ESP_OK) {
        const tusb_rhport_init_t port = {.role = TUSB_ROLE_DEVICE, .speed = TUSB_SPEED_FULL};
        if (!tusb_rhport_init(0, &port)) {
            (void)usb_del_phy(phy);
            phy = NULL;
            result = ESP_FAIL;
        }
    }
    if (result == ESP_OK) {
        steadkey_usb_worker_start(0); // esp_timer is relative to application boot.
    }
    atomic_store(&startup_result, result);
    (void)xTaskNotifyGive(request.app);
    if (result != ESP_OK) vTaskDelete(NULL);
    steadkey_app_usb_loop();
}

esp_err_t steadkey_s3_usb_start(void)
{
    if (started) return ESP_ERR_INVALID_STATE;
    uint8_t mac[6];
    if (platform_device_id(mac) != STEADKEY_OK) return ESP_FAIL;
    serial_number = steadkey_usb_serial_from_id(mac, sizeof(mac));
    task_request = (usb_task_request){.app = xTaskGetCurrentTaskHandle()};
    started = true;
#if CONFIG_FREERTOS_UNICORE
    const BaseType_t core = 0;
#else
    const BaseType_t core = 1;
#endif
    if (xTaskCreatePinnedToCore(usb_worker, "steadkey-usb", 28672, &task_request, 5, NULL, core) != pdPASS) {
        started = false;
        return ESP_ERR_NO_MEM;
    }
    /* A timeout does not stop the worker. Never start a second USB task. */
    if (!ulTaskNotifyTake(pdTRUE, pdMS_TO_TICKS(2000))) return ESP_ERR_TIMEOUT;
    const esp_err_t rc = (esp_err_t)atomic_load(&startup_result);
    if (rc != ESP_OK) started = false;
    return rc;
}

#endif
