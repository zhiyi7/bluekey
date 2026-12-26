/* Schedule USB protocol adapters under application ownership without TinyUSB dependencies. */
#include "protocol/usb_dispatch.h"
#ifdef STEADKEY_USB_WEB
#include "protocol/usb_private.h"
#endif
#include "auth/credential_sessions.h"
#include "auth/usb_fido_access.h"
#include "auth/usb_local_input.h"
#include "hal/platform_runtime.h"
#include "hal/platform_wait.h"
#include "hal/usb_platform.h"
#ifdef STEADKEY_APP_BLE
#include "hal/ble_platform.h"
#endif
#include "protocol/steadkey_status.h"
#include "protocol/ctap_wire.h"
#include "protocol/usb_ctaphid_dispatch.h"
#include "transport/usb.h"
#include "usecase/device_reset.h"
#ifdef STEADKEY_USB_CCID
#include "protocol/ccid_dispatch.h"
#include "protocol/usb_ccid_service.h"
#include "usb_ccid.h"
#endif
#ifdef STEADKEY_USB_U2F
#include "auth/u2f_presence.h"
#include <string.h>
#endif
#ifdef STEADKEY_USB_OTP
#include "protocol/usb_keyboard.h"
#include "protocol/usb_otp.h"
#include "protocol/usb_otp_reports.h"
#endif

#ifdef STEADKEY_USB_WEB
static int64_t reconnect_at, profile_check_at, restore_at;
static bool next_profile;

// Only the USB worker changes descriptors. Invalidate all old endpoints
// before reconnecting, leaving time for the host to observe the detach.
static void check_profile(int64_t now)
{
    const bool web = usb_private_wanted(now);
    profile_check_at = now + 100000;
    if (web == usb_platform_web_mode()) {
        restore_at = 0;
        return;
    }
    if (!web && !restore_at) {
        // Allow the last IN transfer to finish before disconnecting.
        restore_at = now + 100000;
        return;
    }
    if (!web && now < restore_at) return;
    restore_at = 0;
    next_profile = web;
    usb_platform_detach();
    steadkey_usb_on_umount();
    reconnect_at = now + 250000;
}
#endif

static bool servicing;
static bool shared_reset_pending;
static unsigned opened_channels;
#ifdef STEADKEY_USB_U2F
static uint32_t cancelled_cids[USB_HID_CHANNEL_COUNT];
static unsigned cancelled_count;
static bool cancel_all;
#endif

static bool link_reset_pending(void)
{
    return usb_platform_reset_epoch() != usb_platform_handled_epoch();
}

void platform_touch_begin(void) { usb_platform_begin_touch(); }
void platform_touch_end(void) { usb_platform_end_touch(); }
bool platform_touch_cancelled(void) { return usb_platform_touch_cancelled(); }
void platform_wait_service(void) { usb_platform_service_wait(); }
void platform_wait_activity(void) { usb_platform_wait_activity(); }
bool platform_shares_application(void) { return usb_platform_shares_application(); }
bool platform_link_active(void) { return usb_platform_attached() && !link_reset_pending(); }
bool platform_link_reset_pending(void) { return link_reset_pending(); }
uint32_t platform_next_generation(uint32_t *generation) { return usb_platform_next_generation(generation); }

#ifdef STEADKEY_USB_U2F
static void wake_input_owner(void)
{
#ifdef STEADKEY_APP_BLE
    ble_platform_notify_input();
#endif
}

static void defer_cancel(uint32_t cid)
{
    if (!cid) return;
    if (cancelled_count == USB_HID_CHANNEL_COUNT) cancel_all = true;
    else cancelled_cids[cancelled_count++] = cid;
}
#endif

/* TinyUSB can be pumped without the shared application lock. Keep its
 * immediate replies transport-only and defer changes to shared grants. */
static void apply_channel_changes(void)
{
    if (!opened_channels
#ifdef STEADKEY_USB_U2F
        && !cancelled_count
#endif
    ) return;
    for (unsigned i = 0; i < USB_HID_CHANNEL_COUNT; ++i)
        if (opened_channels & (1u << i)) steadkey_usb_fido_open_channel(i);
    opened_channels = 0;
#ifdef STEADKEY_USB_U2F
    if (cancel_all) steadkey_u2f_presence_reset();
    else for (unsigned i = 0; i < cancelled_count; ++i)
        steadkey_u2f_presence_cancel_channel(cancelled_cids[i]);
    if (cancelled_count) wake_input_owner();
    cancelled_count = 0;
    cancel_all = false;
#endif
}

static void on_hid_link_event(const usb_hid_link_event *event)
{
    if (event->kind == USB_HID_CHANNEL_OPENED) {
#ifdef STEADKEY_USB_U2F
        defer_cancel(event->replaced_cid);
#endif
        opened_channels |= 1u << event->slot;
        steadkey_usb_ctaphid_send_init(event);
    } else if (event->kind == USB_HID_CHANNEL_CANCELLED) {
#ifdef STEADKEY_USB_U2F
        defer_cancel(event->cid);
#endif
        if (event->cancelled_command == USB_HID_CBOR) {
            const uint8_t stopped = STEADKEY_CTAP_STATUS_CANCELLED;
            usb_hid_link_send(event->cid, USB_HID_CBOR, &stopped, 1);
        } else if (event->cancelled_command == USB_HID_MSG) {
            const uint8_t stopped[2] = {
                (uint8_t)(STEADKEY_APDU_SW_CONDITIONS_NOT_SATISFIED >> 8),
                (uint8_t)STEADKEY_APDU_SW_CONDITIONS_NOT_SATISFIED,
            };
            usb_hid_link_send(event->cid, USB_HID_MSG, stopped, sizeof(stopped));
        }
    }
}

static bool reject_waiting_request(void)
{
    /* Used only when a peer owns the shared application worker. */
    return usb_platform_touch_waiting() || steadkey_usb_interaction_busy();
}

void usb_platform_service_wait(void)
{
    if (!servicing) return;
    usb_platform_pump();
    bool reset = usb_platform_take_reset();
    if (reset) {
        if (!link_reset_pending()) usb_platform_bump_reset_epoch();
        usb_platform_set_attached(usb_bus_mounted());
    }
    if (link_reset_pending()) return;
    usb_hid_link_event event;
    /* Sending a report can pump more input. Yield to the button and reset checks. */
    const int64_t service_until = platform_time_us() + 5000;
    while (usb_hid_link_next(platform_time_us(), USB_HID_CBOR, CTAP_LIMIT, &event)) {
        if (link_reset_pending()) return;
        on_hid_link_event(&event);
        if (link_reset_pending()) return;
        if (platform_time_us() >= service_until) break;
    }
    const int64_t now = platform_time_us();
    usb_hid_link_expire_input(now);
    if (usb_hid_link_keepalive_due(now) && !steadkey_usb_fido_cancelled(NULL)) usb_hid_link_active_keepalive(now);
#ifdef STEADKEY_USB_CCID
    usb_ccid_service_time_extension(now);
#endif
}

void steadkey_usb_worker_start(int64_t boot_time)
{
    steadkey_usb_fido_startup_window(boot_time);
    usb_platform_start();
    servicing = true;
}

bool steadkey_usb_worker_needs_idle_tick(void)
{
#ifdef STEADKEY_USB_WEB
    if (reconnect_at || usb_platform_web_mode()) return true;
#endif
    bool ccid_pending = false;
#ifdef STEADKEY_USB_CCID
    ccid_pending = usb_ccid_pending();
#endif
    return !usb_platform_shares_application() || shared_reset_pending || ccid_pending ||
           usb_platform_attached() || link_reset_pending() || usb_hid_link_peek(NULL);
}

static void run_shared_reset_cleanup(void)
{
#ifdef STEADKEY_USB_WEB
    usb_private_reset();
#endif
    steadkey_usb_fido_clear_channels();
    usb_local_input_link_ended();
    if (usb_platform_reset_shared_session()) ctap_new_session();
#ifdef STEADKEY_USB_OTP
    usb_local_input_reset_queue();
    usb_otp_reset_session();
#endif
#ifdef STEADKEY_USB_U2F
    steadkey_u2f_presence_reset();
#endif
    shared_reset_pending = false;
}

void steadkey_usb_worker_poll(void)
{
    usb_platform_service_wait();
    if (link_reset_pending()) {
        unsigned target_epoch = usb_platform_reset_epoch();
#ifdef STEADKEY_USB_OTP
        if (usb_platform_defer_feature_reports()) steadkey_usb_otp_feature_discard_before(target_epoch);
#endif
        opened_channels = 0;
#ifdef STEADKEY_USB_U2F
        /* Drop only the old epoch's events, before shared cleanup can be deferred. */
        memset(cancelled_cids, 0, sizeof(cancelled_cids));
        cancelled_count = 0;
        cancel_all = false;
#endif
        usb_hid_link_reset(target_epoch);
        if (usb_platform_shares_application()) {
            shared_reset_pending = true;
        } else {
            run_shared_reset_cleanup();
        }
        usb_platform_set_handled_epoch(target_epoch);
    }

#ifdef STEADKEY_USB_WEB
    if (reconnect_at) {
        if (platform_time_us() >= reconnect_at) {
            reconnect_at = 0;
            usb_platform_set_attached(false);
            usb_platform_reconnect(next_profile);
        }
        return;
    }
#endif
    usb_hid_message message;
    const bool input_ready = usb_hid_link_peek(&message);
    const bool transport_command = input_ready && steadkey_usb_ctaphid_can_run_early(&message);
    if (transport_command && usb_hid_link_take(&message)) {
        bool transport_gate = usb_platform_enter_transport(message.command == USB_HID_WINK);
        steadkey_usb_ctaphid_dispatch(&message, transport_gate, usb_platform_bootloader_request());
        if (transport_gate) usb_platform_leave_application();
        usb_hid_link_release(&message);
    }

    bool need_app = shared_reset_pending || opened_channels || usb_hid_link_peek(NULL);
#ifdef STEADKEY_USB_WEB
    need_app |= usb_private_pending() ||
        ((usb_web_requested() || usb_platform_web_mode()) && platform_time_us() >= profile_check_at);
#endif
#ifdef STEADKEY_USB_U2F
    need_app |= cancelled_count != 0;
#endif
#ifdef STEADKEY_USB_CCID
    need_app |= usb_ccid_pending();
#endif
    if (usb_platform_defer_feature_reports())
        need_app |= (usb_platform_attached() && !link_reset_pending() && !steadkey_usb_ctaphid_device_info_ready());
#ifdef STEADKEY_USB_OTP
    if (usb_platform_defer_feature_reports()) need_app |= (steadkey_usb_otp_feature_peek() != NULL || steadkey_usb_otp_status_pending());
#endif
    need_app |= usb_local_input_needs_service();

    bool have_gate = usb_platform_enter_application(need_app);
    if (have_gate && shared_reset_pending) run_shared_reset_cleanup();
    if (have_gate && usb_platform_defer_feature_reports()) {
#ifdef STEADKEY_USB_OTP
        steadkey_usb_otp_service_status(usb_platform_attached(), link_reset_pending(), true);
        steadkey_usb_otp_feature_allow_control(true);
#endif
        usb_platform_service_wait();
#ifdef STEADKEY_USB_OTP
        steadkey_usb_otp_feature_allow_control(false);
#endif
    }

    if (have_gate) {
#ifdef STEADKEY_USB_CCID
        if (!usb_fido_device_info_ready()) (void)usb_fido_cbor_admitted();
        if (!usb_platform_shares_application()) {
            steadkey_usb_fido_expire_grants(platform_time_us());
            steadkey_ccid_maintain_session();
            usb_ccid_poll();
        } else if (!steadkey_usb_interaction_busy()) {
            steadkey_ccid_maintain_session();
            usb_ccid_poll();
        }
        if (link_reset_pending()) {
            usb_platform_leave_application();
            return;
        }
#endif
#ifdef STEADKEY_USB_OTP
        if (usb_platform_defer_feature_reports())
            steadkey_usb_otp_feature_drain(usb_platform_attached(), link_reset_pending());
#endif
        apply_channel_changes();
#ifdef STEADKEY_USB_WEB
        if (usb_platform_web_mode() && !link_reset_pending()) usb_private_poll();
#endif
        if (usb_hid_link_take(&message)) {
            steadkey_usb_ctaphid_dispatch(&message, true, usb_platform_bootloader_request());
            usb_hid_link_release(&message);
        }
        int64_t now = platform_time_us();
        if (!usb_platform_shares_application()) steadkey_usb_fido_expire_grants(now);
        usb_local_input_service(now);
        if (!usb_platform_shares_application() && steadkey_device_reset_step(now)) platform_restart();
#ifdef STEADKEY_USB_WEB
        if (!link_reset_pending() && now >= profile_check_at &&
            (usb_web_requested() || usb_platform_web_mode())) check_profile(now);
#endif
        usb_platform_leave_application();
    } else if (usb_platform_shares_application() && usb_hid_link_peek(NULL)) {
        if (reject_waiting_request()) {
            if (usb_hid_link_take(&message)) {
                steadkey_usb_ctaphid_dispatch(&message, false, usb_platform_bootloader_request());
                usb_hid_link_release(&message);
            }
        } else {
            usb_hid_link_pending_keepalive(platform_time_us(), USB_HID_CBOR);
        }
    }
    usb_platform_poll_bootloader();
    bool ccid_pending = false;
#ifdef STEADKEY_USB_CCID
    ccid_pending = usb_ccid_pending();
#endif
    if (usb_hid_link_idle() && !ccid_pending) usb_platform_idle();
}

static void steadkey_usb_worker_detached(void)
{
    if (usb_platform_reset_shared_session()) {
#ifdef STEADKEY_USB_OTP
        usb_otp_reset_session();
#endif
#ifdef STEADKEY_USB_U2F
        steadkey_u2f_presence_reset();
#endif
    }
}

void steadkey_usb_on_mount(void) { usb_platform_set_attached(true); }

void steadkey_usb_on_umount(void)
{
    usb_platform_note_link_end(platform_time_us(), false);
    usb_platform_set_attached(false);
    usb_platform_bump_reset_epoch();
    usb_local_input_link_ended();
    steadkey_usb_worker_detached();
}

void steadkey_usb_on_suspend(void) { steadkey_usb_on_umount(); }
void steadkey_usb_on_resume(void) { usb_platform_set_attached(usb_bus_mounted()); }

uint16_t steadkey_usb_on_hid_get_report(uint8_t instance, uint8_t report_id, bool is_feature,
                                       uint8_t *buffer, uint16_t capacity)
{
#ifdef STEADKEY_USB_OTP
    if (instance == STEADKEY_USB_KEYBOARD_HID_INTERFACE && !report_id && is_feature)
        return steadkey_usb_otp_feature_get(buffer, capacity, usb_platform_attached(),
                                           link_reset_pending(), usb_platform_defer_feature_reports());
#endif
    (void)instance; (void)report_id; (void)is_feature; (void)buffer; (void)capacity;
    return 0;
}

void steadkey_usb_on_hid_set_report(uint8_t instance, uint8_t report_id, bool is_feature,
                                   bool is_output, const uint8_t *buffer, uint16_t length)
{
#ifdef STEADKEY_USB_OTP
    if (instance == STEADKEY_USB_KEYBOARD_HID_INTERFACE && !report_id && is_feature) {
        steadkey_usb_otp_feature_set(buffer, length, usb_platform_attached(),
                                    usb_platform_defer_feature_reports(), usb_platform_reset_epoch());
        return;
    }
#endif
#ifdef STEADKEY_USB_WEB
    if (usb_platform_web_mode()) {
        if (instance == USB_WEB_HID && !report_id && is_output && !is_feature &&
            length == USB_WEB_REPORT && platform_link_active()) usb_private_report(buffer);
        return;
    }
#endif
    (void)is_feature;
    if (instance || report_id || !is_output ||
        length != USB_CTAPHID_REPORT_BYTES || !usb_platform_attached()) return;
    usb_hid_link_enqueue(buffer, usb_platform_reset_epoch());
}
