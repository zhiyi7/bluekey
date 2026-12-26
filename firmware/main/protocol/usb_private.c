#include "protocol/usb_private.h"
#include "auth/credential_sessions.h"
#include "auth/usb_fido_access.h"
#include "hal/platform_runtime.h"
#include "hal/platform_wait.h"
#include "protocol/ble_frames.h"
#include "protocol/private_carrier.generated.h"
#include "protocol/private_confirmation.h"
#include "protocol/private_dispatch.h"
#include "protocol/private_record.h"
#include "transport/usb.h"
#include "usecase/device_reset.h"
#ifdef STEADKEY_APP_BLE
#include "hal/ble_platform.h"
#include "usecase/settings.h"
#endif

// Byte zero is the unpadded frame length or a control code shorter than a header.
// The sender waits for CONSUMED between records of a fragmented request.
enum { OPEN = 1, CLOSE, READY, CLOSED, CONSUMED, HEARTBEAT, FRAME_BYTES = USB_WEB_REPORT - 1 };
static steadkey_ble_rx rx;
static uint8_t control;
static bool active, logged_in;
static int64_t last_activity;

void usb_private_report(const uint8_t report[USB_WEB_REPORT])
{
    const size_t n = report[0];
    if (n == HEARTBEAT && logged_in && platform_time_us() - last_activity < INT64_C(60000000)) {
        last_activity = platform_time_us();
    } else if (n == CLOSE || n == OPEN) {
        control = n;
    } else if (active && !control && n > STEADKEY_PRIVATE_FRAME_HEADER_BYTES &&
               n <= FRAME_BYTES && report[1] == 1 && !steadkey_ble_message_ready(&rx)) {
        steadkey_ble_receive_private(&rx, report + 1, n, false, platform_time_us());
    }
}

bool usb_private_pending(void) { return control || steadkey_ble_message_ready(&rx); }

static void end_link(void)
{
    steadkey_ble_clear_request(&rx);
    active = logged_in = false;
    ctap_pin_cache *grant = usb_web_grant();
    if (!grant->generation) return;
    steadkey_private_disconnect(STEADKEY_PRIVATE_CARRIER_USB, 0, grant->generation);
    *grant = (ctap_pin_cache){0};
    steadkey_private_tick();
    steadkey_credential_sessions_sync_private();
}

void usb_private_reset(void)
{
    control = 0;
    if (active && usb_web_requested()) usb_web_close_window();
    end_link();
}

// A HID handle can disappear without a USB bus reset. Bound the time spent
// in this profile even when the browser exits without sending CLOSE.
bool usb_private_wanted(int64_t now)
{
    if (usb_web_requested() && usb_web_window_until() > now) return true;
    if (usb_web_requested()) usb_web_close_window();
    if (!active) return false;
    if (!logged_in) return steadkey_management_confirmation_kind() == STEADKEY_CONFIRMATION_LOGIN;
    return now - last_activity < INT64_C(60000000) &&
           steadkey_management_owner() == usb_web_grant()->generation && steadkey_management_session_live();
}

static bool cancelled(void *context)
{
    (void)context;
    return control || !platform_link_active();
}

static bool send_report(const uint8_t *report)
{
    return !cancelled(NULL) && usb_hid_send(USB_WEB_HID, 0, report, USB_WEB_REPORT, 1000000);
}

static bool send_record(void *context, const uint8_t *data, size_t length)
{
    bool *responded = context;
    *responded = true;
    steadkey_ble_tx tx = {0};
    while (tx.offset < length) {
        uint8_t report[USB_WEB_REPORT] = {0};
        report[0] = steadkey_private_next_frame(&tx, 3, rx.request_id, data, length,
                                               report + 1, FRAME_BYTES);
        if (!report[0] || !send_report(report)) return false;
    }
    return true;
}

static size_t dispatch(void *context, const steadkey_private_link *link, bool encrypted,
    const char *op, const uint8_t *data, size_t length, uint8_t *out, size_t capacity)
{
    (void)context;
    const ctap_ui ui = usb_web_context(link->peer, FRAME_BYTES, cancelled);
    return steadkey_private_dispatch_message(link, encrypted, op, data, length, out, capacity, &ui);
}

void usb_private_poll(void)
{
#ifndef STEADKEY_APP_BLE
    steadkey_private_tick();
    steadkey_credential_sessions_sync_private();
#endif
    if (control) {
        const bool open = control == OPEN;
        control = 0;
        if (!open) {
            usb_private_reset();
            return;
        }
        if (!usb_web_requested() || usb_web_window_until() <= platform_time_us() || steadkey_device_reset_pending()) {
            send_report((uint8_t[USB_WEB_REPORT]){CLOSED});
            return;
        }
        end_link();
        usb_web_new_grant();
        active = send_report((uint8_t[USB_WEB_REPORT]){READY});
        if (!active) end_link();
        return;
    }
    if (!active || !steadkey_ble_message_ready(&rx)) return;
    const steadkey_private_link link = {
        .carrier = STEADKEY_PRIVATE_CARRIER_USB, .generation = usb_web_grant()->generation,
        .peer = {0xff, 'U', 'S', 'B'}, .record_limit = STEADKEY_PRIVATE_MAX_RECORD_BYTES,
    };
    bool responded = false;
    steadkey_private_receive(&link, rx.incoming, rx.total, dispatch, send_record, &responded);
    steadkey_ble_clear_request(&rx);
    if (responded) last_activity = platform_time_us();
    if (steadkey_private_confirmation_take_login()) {
        logged_in = true;
        usb_web_close_window();
    }
#ifdef STEADKEY_APP_BLE
    ble_platform_sync_device_name(steadkey_config.name);
    ble_platform_notify_input();
#endif
    if (!responded) send_report((uint8_t[USB_WEB_REPORT]){CONSUMED});
}
