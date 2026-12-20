#pragma once

#include <stdbool.h>
#include <stdint.h>

typedef struct {
    bool allow_crypto_failure;
    bool require_entropy;
    bool initialize_usb_session;
    bool skip_vault;
} bluekey_app_start_options;

/* Board SDK entry passes startup policy; the App owns bootstrap and dispatch. */
void bluekey_app_run(bluekey_app_start_options options);

/* Called on the task/core that owns the corresponding SDK. */
void bluekey_app_usb_loop(void);
void bluekey_app_ble_loop(void *context);

/* Board lifecycle hooks. Board code retains controller, task and failure I/O. */
bool bluekey_app_board_prepare(void);
void bluekey_app_board_startup_failed(void);
#ifdef BLUEKEY_APP_BLE
void bluekey_app_board_start_ble(bool bonds_ready);
void bluekey_app_ble_step(void);
#endif
#ifdef BLUEKEY_APP_USB
void bluekey_app_board_start_usb(int64_t boot_time);
void bluekey_usb_worker_poll(void);
bool bluekey_usb_worker_needs_idle_tick(void);
#endif
