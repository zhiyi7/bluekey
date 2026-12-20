#include "app.h"
#include "bootstrap.h"
#include "auth/credential_sessions.h"
#include "hal/platform_runtime.h"
#include "hal/board_buttons.h"
#include "input/local_buttons.h"

#ifdef BLUEKEY_APP_BLE
#include "auth/ble_access.h"
#include "hal/ble_platform.h"
#include "protocol/ble_dispatch.h"
#include "state_machine/light_state.h"
#include "usecase/device_reset.h"
#include "usecase/shortcut.h"
#endif
#ifdef BLUEKEY_APP_USB
#include "hal/usb_platform.h"
#include "protocol/usb_dispatch.h"
#endif

void bluekey_app_run(bluekey_app_start_options options)
{
    const int64_t boot_time = platform_time_us();
#ifndef BLUEKEY_APP_USB
    (void)boot_time;
#endif
    const bluekey_bootstrap_outcome startup = bluekey_bootstrap_start(options.allow_crypto_failure,
        options.require_entropy, options.skip_vault);
    if (startup != BLUEKEY_BOOTSTRAP_READY) {
        if (startup == BLUEKEY_BOOTSTRAP_FAILED) bluekey_app_board_startup_failed();
        return;
    }
    if (!bluekey_app_board_prepare()) return;
    if (options.initialize_usb_session) ctap_new_session();
#ifdef BLUEKEY_APP_BLE
    bluekey_app_board_start_ble(bluekey_runtime_initialize_bonds());
#endif
#ifdef BLUEKEY_APP_USB
    bluekey_app_board_start_usb(boot_time);
#endif
}

#ifdef BLUEKEY_APP_USB
void bluekey_app_usb_loop(void)
{
#ifndef BLUEKEY_APP_BLE
    board_buttons_attach_consumer();
#endif
    for (;;) {
        bluekey_usb_worker_poll();
        usb_platform_wait_runtime(bluekey_usb_worker_needs_idle_tick());
    }
}
#endif

#ifdef BLUEKEY_APP_BLE
void bluekey_app_ble_step(void)
{
    if (!ble_platform_enter_application()) {
        ble_platform_service_busy();
        ble_platform_wait_activity(-1);
        return;
    }

    const int64_t now = platform_time_us();
    if (!bluekey_device_reset_pending() && ble_platform_take_radio_toggle()) {
        bluekey_ble_shortcut_cancel();
        local_buttons_select(LOCAL_BUTTONS_SUPPRESSED, 0, false);
        /* Do not hold the shared USB/BLE gate during controller shutdown. */
        ble_platform_leave_application();
        ble_platform_toggle_radio();
        if (ble_platform_enter_application()) {
            bluekey_ble_auth_expire_grants(platform_time_us());
            ble_platform_leave_application();
        }
        return;
    }

    bluekey_ble_auth_step(now);
    if (bluekey_device_reset_step(platform_time_us())) platform_restart();
    if (bluekey_ble_dispatch_poll(board_success)) board_event(LIGHT_AUTH_FAILURE);
    const int64_t deadline = local_buttons_deadline();
    ble_platform_leave_application();
    ble_platform_wait_activity(deadline);
}

void bluekey_app_ble_loop(void *context)
{
    (void)context;
    board_buttons_attach_consumer();
    for (;;) bluekey_app_ble_step();
}
#endif
