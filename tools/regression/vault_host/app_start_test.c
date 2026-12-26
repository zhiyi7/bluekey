#include "app.h"
#include "auth/credential_sessions.h"
#include "bootstrap.h"
#include "hal/ble_platform.h"
#include "hal/board_hardware.h"
#include "hal/crypto.h"
#include "hal/protection_bonds.h"
#include "root_key/root_service.h"
#include "usecase/device_reset.h"
#include "usecase/oath.h"
#include "usecase/pin_vault.h"
#include "usecase/shortcut.h"
#include "hal/platform_runtime.h"
#include "hal/random.h"
#include "usecase/settings.h"
#include "input/local_buttons.h"
#include "protocol/private_confirmation.h"
#include "protocol/private_record.h"
#include "protocol/ble_dispatch.h"
#include "state_machine/light_state.h"
#include "auth/private_session.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static char calls[48];
static size_t used;
static bool crypto = true, entropy = true, vault = true, prepare = true;

static void record(char event)
{
    assert(used < sizeof(calls) - 1);
    calls[used++] = event;
    calls[used] = 0;
}

int64_t platform_time_us(void) { return 42; }
void board_hardware_init(void) { record('H'); }
steadkey_result steadkey_crypto_init(void) { record('C'); return crypto ? STEADKEY_OK : STEADKEY_ERR_CRYPTO_OPERATION_FAILED; }
steadkey_result random_init(void) { record('R'); return entropy ? STEADKEY_OK : STEADKEY_ERR_IO_FAILURE; }
void root_service_close(void) {}
steadkey_result root_service_start(void) { record('V'); return vault ? STEADKEY_OK : STEADKEY_ERR_IO_FAILURE; }
void pin_vault_lock(void) {}
steadkey_result pin_vault_resume_change(void) { return STEADKEY_OK; }
steadkey_result oath_bootstrap(void) { return STEADKEY_OK; }
steadkey_result steadkey_device_reset_initialize(void) { return STEADKEY_OK; }
bool steadkey_device_reset_pending(void) { return false; }
bool steadkey_device_reset_step(int64_t now) { assert(now == 42); record('D'); return true; }
void platform_restart(void) { record('X'); }
void steadkey_shortcut_revoke(void) {}
void platform_report_startup(steadkey_startup_event event, long detail) { (void)event; (void)detail; }
void steadkey_load_settings(void) { record('S'); }
bool local_buttons_start(bool single, uint32_t hold_ms, uint32_t output_hold_ms) {
    assert(!single && hold_ms == 5000 && output_hold_ms == 3000); return true;
}
bool local_buttons_select(local_button_owner owner, int64_t since, bool single)
{ (void)owner; (void)since; (void)single; }
bool steadkey_app_board_prepare(void) { record('G'); return prepare; }
void steadkey_app_board_startup_failed(void) { record('F'); }
void ctap_new_session(void) { record('N'); }
steadkey_result protection_bonds_initialize(void) { record('B'); return STEADKEY_OK; }
void steadkey_app_board_start_ble(bool bonds_ready) { assert(bonds_ready == steadkey_runtime_available()); record('L'); }
void steadkey_app_board_start_usb(int64_t boot_time) { assert(boot_time == 42); record('U'); }

void board_buttons_attach_consumer(void) {}
void steadkey_usb_worker_poll(void) { assert(0); }
bool steadkey_usb_worker_needs_idle_tick(void) { return false; }
void usb_platform_wait_runtime(bool keep_polling) { (void)keep_polling; }
static bool gate_ready = true, radio_pending;
bool ble_platform_enter_application(void) { record('E'); return gate_ready; }
void ble_platform_leave_application(void) { record('L'); }
int64_t local_buttons_deadline(void) { return -1; }
void ble_platform_wait_activity(int64_t until) { assert(until == -1); record('W'); }
void ble_platform_service_busy(void) { record('B'); }
bool ble_platform_take_radio_toggle(void) { return radio_pending; }
void steadkey_ble_shortcut_cancel(void) {}
void ble_platform_toggle_radio(void) { record('R'); }
void steadkey_ble_auth_step(int64_t now) { assert(now == 42); record('A'); }
void steadkey_ble_auth_expire_grants(int64_t now) { assert(now == 42); record('G'); }
static bool fido_failed, auth_succeeded;
void board_event(uint8_t event) { assert(event == LIGHT_AUTH_FAILURE); record('F'); }
void board_success(void) { record('S'); }
bool steadkey_ble_dispatch_poll(void (*succeeded)(void))
{
    record('I');
    if (auth_succeeded) succeeded();
    return fido_failed;
}

static void expect_ble(const char *expected)
{
    used = 0;
    calls[0] = 0;
    steadkey_app_ble_step();
    assert(!strcmp(calls, expected));
}

static void expect(steadkey_app_start_options options, const char *expected)
{
    used = 0;
    calls[0] = 0;
    steadkey_app_run(options);
    assert(!strcmp(calls, expected));
}

int main(void)
{
    const steadkey_app_start_options normal = {.initialize_usb_session = true, .require_entropy = true};
    expect(normal, "HCRVSGNBLU");
    vault = false;
    expect(normal, "HCRVSGNLU"); /* BLE starts without pairing storage; USB stays available. */
    vault = true;
    prepare = false;
    expect(normal, "HCRVSG");
    prepare = true;
    entropy = false;
    expect(normal, "HCRF");
    expect((steadkey_app_start_options){0}, "HCRVSGBLU");
    entropy = true;
    crypto = false;
    expect(normal, "HCF");
    crypto = true;
    vault = false;
    expect(normal, "HCRVSGNLU");
    entropy = false;
    expect((steadkey_app_start_options){.allow_crypto_failure = true, .initialize_usb_session = true},
           "HCRSGNLU");  /* No Vault boot when the USB-only board has no entropy. */
    entropy = true;
    expect((steadkey_app_start_options){.skip_vault = true, .initialize_usb_session = true},
           "HCRGNLU");  /* Card-only fixture does not load Vault or settings. */
    expect_ble("EADXILW");
    fido_failed = true;
    expect_ble("EADXIFLW");
    fido_failed = false;
    auth_succeeded = true;
    expect_ble("EADXISLW");
    auth_succeeded = false;
    gate_ready = false;
    expect_ble("EBW");
    gate_ready = true;
    radio_pending = true;
    expect_ble("ELREGL");
    puts("PASS App startup and BLE loop scheduling, gate contention, and radio handoff");
}
