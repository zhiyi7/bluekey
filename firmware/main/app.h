#pragma once

#include <stdbool.h>
#include <stdint.h>

typedef struct {
    bool allow_crypto_failure;
    bool require_entropy;
    bool initialize_usb_session;
    bool skip_vault;
} steadkey_app_start_options;

/* Board SDK entry passes startup policy; the App owns bootstrap and dispatch. */
void steadkey_app_run(steadkey_app_start_options options);

/* Called on the task/core that owns the corresponding SDK. */
void steadkey_app_usb_loop(void);
void steadkey_app_ble_loop(void *context);

/* Board lifecycle hooks. Board code retains controller, task and failure I/O. */
bool steadkey_app_board_prepare(void);
void steadkey_app_board_startup_failed(void);
#ifdef STEADKEY_APP_BLE
void steadkey_app_board_start_ble(bool bonds_ready);
void steadkey_app_ble_step(void);
#endif
#ifdef STEADKEY_APP_USB
void steadkey_app_board_start_usb(int64_t boot_time);
void steadkey_usb_worker_poll(void);
bool steadkey_usb_worker_needs_idle_tick(void);
#endif
