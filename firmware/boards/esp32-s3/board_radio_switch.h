#pragma once

#include "esp_err.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include <stdbool.h>
#include <stdint.h>

#if CONFIG_STEADKEY_TRANSPORT_USB
#define STEADKEY_BOARD_RADIO_SWITCH 1
#if CONFIG_BT_CTRL_MODEM_SLEEP
#error "S3 radio switch requires the existing non-sleep BLE hardware entropy policy"
#endif
#else
#define STEADKEY_BOARD_RADIO_SWITCH 0
#endif

bool board_radio_enter_application(void);
void board_radio_leave_application(void);
void board_radio_set_touch_waiting(bool waiting);
void board_radio_cancel_touch(void);
bool board_radio_controller_idle(void);
void board_radio_init_session(void);
void board_radio_host_disable(void);
esp_err_t board_radio_host_enable(void (*host_task)(void *), TaskFunction_t worker_loop,
                                  TaskHandle_t *worker, uint32_t stack_size);
