#include "usecase/shortcut.h"
/* USB input arbitration and cross-link event handoff; application logic stays in its owner. */
#include "auth/usb_local_input.h"
#ifdef STEADKEY_USB_WEB
#include "protocol/private_confirmation.h"
#endif
#include "usecase/device_reset.h"
#include "input/local_buttons.h"
#ifdef STEADKEY_APP_BLE
#include "hal/ble_platform.h"
#endif
#include "state_machine/light_state.h"
#include "hal/usb_platform.h"
#include "auth/usb_fido_access.h"
#include "hal/platform_runtime.h"
#include <stdatomic.h>
#include "transport/usb.h"
#ifdef STEADKEY_USB_OTP
#include "usecase/local_input_policy.h"
#include "usecase/otp_slot.h"
#include "protocol/usb_otp.h"
#include "usecase/settings.h"
#endif
#ifdef STEADKEY_USB_U2F
#include "auth/u2f_presence.h"
#endif

typedef enum { USB_TOUCH_NONE, USB_TOUCH_OTP, USB_TOUCH_U2F } usb_touch_target;

static bool usb_link_reset_pending(void)
{
    return usb_platform_reset_epoch() != usb_platform_handled_epoch();
}

static usb_touch_target usb_touch_pending(int64_t now)
{
#ifdef STEADKEY_USB_OTP
    if (usb_otp_waiting_touch(now)) return USB_TOUCH_OTP;
#endif
#ifdef STEADKEY_USB_U2F
    if (steadkey_u2f_presence_waiting(now)) return USB_TOUCH_U2F;
#endif
    (void)now;
    return USB_TOUCH_NONE;
}

static void usb_touch_deliver(usb_touch_target target, int64_t now, int64_t press_started)
{
    bool touched = false;
#ifdef STEADKEY_USB_OTP
    if (target == USB_TOUCH_OTP) touched = usb_otp_notify_touch(now, press_started);
#endif
#ifdef STEADKEY_USB_U2F
    if (target == USB_TOUCH_U2F) touched = steadkey_u2f_presence_note_touch(now, press_started);
#endif
    (void)target; (void)now; (void)press_started;
    if (touched) board_success();
}

static int64_t usb_touch_started(usb_touch_target target, int64_t now)
{
#ifdef STEADKEY_USB_OTP
    if (target == USB_TOUCH_OTP) return usb_otp_waiting_started(now);
#endif
#ifdef STEADKEY_USB_U2F
    if (target == USB_TOUCH_U2F) return steadkey_u2f_presence_started(now);
#endif
    (void)target;
    (void)now;
    return 0;
}

static atomic_bool routed_touch_pending;
static struct {
    usb_touch_target target;
    unsigned epoch;
    int64_t press_started, request_started;
} routed_touch;
#ifdef STEADKEY_USB_OTP
static atomic_int queued_otp_slot = -1;
#endif

static void post_link_end(int64_t now)
{
    const int64_t at = usb_platform_link_end_at();
    local_buttons_post_end(LOCAL_BUTTONS_USB_PRESENCE, 0, at > 0 ? at : now);
}

void usb_local_input_link_ended(void)
{
    post_link_end(platform_time_us());
#ifdef STEADKEY_APP_BLE
    ble_platform_notify_input();
#endif
}

bool usb_local_input_waiting_touch(int64_t now)
{
    return usb_platform_attached() && !usb_link_reset_pending() &&
           usb_touch_pending(now) != USB_TOUCH_NONE;
}

int64_t usb_local_input_waiting_started(int64_t now)
{
    if (usb_link_reset_pending()) {
        post_link_end(now);
        local_buttons_expire(now);
    }
    if (!usb_local_input_waiting_touch(now)) return 0;
    const usb_touch_target target = usb_touch_pending(now);
    const int64_t started = usb_touch_started(target, now);
    if (atomic_load(&routed_touch_pending) &&
        routed_touch.epoch == usb_platform_reset_epoch() &&
        routed_touch.target == target && routed_touch.request_started == started) return 0;
    return started;
}

bool usb_local_input_route_peer_press(int64_t press_started, int64_t now)
{
    if (!usb_platform_shares_application()) return false;
    unsigned epoch = usb_platform_reset_epoch();
    if (usb_platform_attached() && epoch == usb_platform_handled_epoch()) {
        usb_touch_target target = usb_touch_pending(now);
        if (target != USB_TOUCH_NONE) {
            const int64_t started = usb_touch_started(target, now);
            if (!started || press_started <= started) return false;
            if (!atomic_load(&routed_touch_pending)) {
                if (!finish_confirmation(LOCAL_BUTTONS_USB_PRESENCE, started)) return false;
                routed_touch.target = target;
                routed_touch.epoch = epoch;
                routed_touch.press_started = press_started;
                routed_touch.request_started = started;
                atomic_store(&routed_touch_pending, true);
                usb_platform_note_event(false, false);
            }
            return true;
        }
    }
    return false;
}

bool usb_local_input_link_present(void)
{
    /* A configured but suspended USB host still owns the output destination. */
    return usb_platform_attached() || usb_bus_mounted();
}

bool usb_local_input_queue_otp(unsigned slot)
{
#ifdef STEADKEY_USB_OTP
    if (!usb_platform_shares_application()) return false;
#ifdef STEADKEY_USB_WEB
    if (usb_web_requested() || usb_web_grant()->generation) return false;
#endif
    if (!usb_platform_attached() || usb_link_reset_pending() || slot >= 2) return false;
    int expected = -1;
    if (!atomic_compare_exchange_strong(&queued_otp_slot, &expected, (int)slot)) return false;
    usb_platform_note_event(false, false);
    return true;
#else
    (void)slot;
    return false;
#endif
}

static void poll_peer_shortcuts(int64_t now)
{
#ifdef STEADKEY_USB_OTP
    const int queued = atomic_exchange(&queued_otp_slot, -1);
    if (queued >= 0) {
        const unsigned slot = (unsigned)queued;
        if (usb_platform_attached() && !usb_link_reset_pending() && usb_bus_mounted() &&
            !steadkey_usb_interaction_busy() && steadkey_otp_slot_queue_output(slot)) board_success();
    }
#endif
    if (atomic_load(&routed_touch_pending)) {
        if (usb_platform_attached() && !usb_link_reset_pending() &&
            routed_touch.epoch == usb_platform_reset_epoch() &&
            usb_touch_pending(now) == routed_touch.target &&
            usb_touch_started(routed_touch.target, now) == routed_touch.request_started)
            usb_touch_deliver(routed_touch.target, now, routed_touch.press_started);
        atomic_store(&routed_touch_pending, false);
    }
}

static void poll_local_buttons(int64_t now)
{
    const bool attached = usb_platform_attached() && !usb_link_reset_pending();
    const usb_touch_target target = attached ? usb_touch_pending(now) : USB_TOUCH_NONE;
    const int64_t started = usb_touch_started(target, now);
    local_buttons_set_usb_output(usb_local_input_link_present());
    local_buttons_expire(now);
#ifdef STEADKEY_USB_WEB
    const int64_t waiting = steadkey_private_confirmation_waiting_since();
    board_lights(now, false, usb_web_window_until() > now, steadkey_private_confirmation_pin_active());
    if (waiting && local_buttons_owns(LOCAL_BUTTONS_MANAGEMENT, waiting)) {
        local_button_event press;
        if (attached && local_buttons_take(&press) && press.gesture == BUTTON_CLICK_1 &&
            press.started_us > waiting && finish_confirmation(LOCAL_BUTTONS_MANAGEMENT, waiting))
            steadkey_private_confirmation_note_touch(platform_time_us());
        return;
    }
    const bool single_only = false;
#else
    const bool single_only = true;
    board_lights_tick(now);
#endif
    const bool bound = target == USB_TOUCH_NONE
        ? !local_buttons_waiting_confirmation() && local_buttons_select(LOCAL_BUTTONS_IDLE, 0, single_only)
        : local_buttons_owns(LOCAL_BUTTONS_USB_PRESENCE, started);
    if (!bound) return;
    local_button_event event;
    if (!local_buttons_take(&event)) return;
    now = platform_time_us();
    if (target != USB_TOUCH_NONE) {
        if (event.gesture == BUTTON_CLICK_1 && event.started_us > started &&
            usb_platform_attached() && !usb_link_reset_pending() && usb_touch_pending(now) == target &&
            usb_touch_started(target, now) == started && finish_confirmation(LOCAL_BUTTONS_USB_PRESENCE, started)) {
            usb_touch_deliver(target, now, event.started_us);
        }
        return;
    }
#ifdef STEADKEY_USB_OTP
    const steadkey_input_action action = steadkey_input_route_idle(
        &event, NULL, false, usb_local_input_link_present(), steadkey_device_reset_pending());
#ifdef STEADKEY_USB_WEB
    if (action.kind == STEADKEY_INPUT_OPEN_MANAGEMENT && attached) usb_web_open_window();
    if (usb_platform_web_mode()) return;
#endif
    if ((action.kind == STEADKEY_INPUT_USB_OTP || action.kind == STEADKEY_INPUT_USB_OTP_OR_SHORTCUT) &&
        usb_platform_attached() && !usb_link_reset_pending() && usb_bus_mounted() &&
        !steadkey_usb_interaction_busy()) {
        if (steadkey_otp_slot_queue_output(action.slot) ||
            (action.kind == STEADKEY_INPUT_USB_OTP_OR_SHORTCUT &&
             steadkey_otp_slot_queue_shortcut_output(0, steadkey_shortcut_grant(), steadkey_config.key_ms)))
            board_success();
    }
#endif
}

void usb_local_input_reset_queue(void)
{
    atomic_store(&routed_touch_pending, false);
#ifdef STEADKEY_USB_OTP
    if (usb_platform_shares_application()) atomic_store(&queued_otp_slot, -1);
#endif
}

/* Only the USB worker polls this hint. Expiring presence and inspecting
 * the keyboard queue require application ownership. */
static bool continue_polling;

bool usb_local_input_needs_service(void)
{
    bool pending = continue_polling;
#ifdef STEADKEY_USB_OTP
    pending |= usb_platform_shares_application() && (atomic_load(&queued_otp_slot) >= 0);
#endif
    pending |= usb_platform_shares_application() && atomic_load(&routed_touch_pending);
    return pending;
}

static bool input_in_progress(void)
{
    bool pending = false;
#ifdef STEADKEY_USB_OTP
    pending |= usb_otp_waiting_touch(platform_time_us()) || steadkey_otp_slot_output_busy();
#endif
#ifdef STEADKEY_USB_U2F
    pending |= steadkey_u2f_presence_waiting(platform_time_us());
#endif
    return pending;
}

void usb_local_input_service(int64_t now)
{
#ifdef STEADKEY_USB_OTP
    usb_otp_poll(now);
#endif
    if (usb_platform_shares_application()) {
#ifdef STEADKEY_APP_BLE
        static bool notified_waiting;
        const bool waiting_now = usb_local_input_waiting_touch(now) || local_buttons_waiting_confirmation();
        if (waiting_now && !notified_waiting) ble_platform_notify_input();
        notified_waiting = waiting_now;
#endif
        poll_peer_shortcuts(now);
    }
    else poll_local_buttons(now);
    continue_polling = input_in_progress();
}
