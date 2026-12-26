#include "board_radio_switch.h"
#include "auth/credential_sessions.h"
#include "esp_bt.h"
#include "nimble/nimble_port.h"
#include "nimble/nimble_port_freertos.h"
#include "s3_application_gate.h"

#if CONFIG_STEADKEY_TRANSPORT_USB
bool board_radio_enter_application(void) { return steadkey_s3_application_try_enter(); }
void board_radio_leave_application(void) { steadkey_s3_application_leave(); }
void board_radio_set_touch_waiting(bool waiting) { steadkey_s3_application_set_touch_waiting(waiting); }
void board_radio_cancel_touch(void) { steadkey_s3_application_cancel_touch(); }
bool board_radio_controller_idle(void) { return esp_bt_controller_get_status() == ESP_BT_CONTROLLER_STATUS_IDLE; }
void board_radio_init_session(void) {}
void board_radio_host_disable(void) { (void)esp_nimble_disable(); }
esp_err_t board_radio_host_enable(void (*host_task)(void *), TaskFunction_t worker_loop,
                                  TaskHandle_t *worker, uint32_t stack_size)
{
    (void)worker_loop;
    (void)worker;
    (void)stack_size;
    return esp_nimble_enable(host_task);
}
#else
bool board_radio_enter_application(void) { return true; }
void board_radio_leave_application(void) {}
void board_radio_set_touch_waiting(bool waiting) { (void)waiting; }
void board_radio_cancel_touch(void) {}
bool board_radio_controller_idle(void) { return true; }
void board_radio_init_session(void) { ctap_new_session(); }
void board_radio_host_disable(void) {}
esp_err_t board_radio_host_enable(void (*host_task)(void *), TaskFunction_t worker_loop,
                                  TaskHandle_t *worker, uint32_t stack_size)
{
    if (xTaskCreate(worker_loop, "ctap", stack_size, NULL, 4, worker) != pdPASS) return ESP_ERR_NO_MEM;
    nimble_port_freertos_init(host_task);
    return ESP_OK;
}
#endif
