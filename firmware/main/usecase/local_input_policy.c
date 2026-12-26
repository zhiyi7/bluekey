#include "usecase/local_input_policy.h"
#include "usecase/shortcut.h"
#include <string.h>

typedef enum { IDLE_OTP, IDLE_SHORTCUT, IDLE_MANAGEMENT, IDLE_RADIO } idle_intent;
typedef struct {
    local_button_alias key;
    button_gesture gesture;
    idle_intent intent;
    unsigned slot;
    bool multi_only;
} idle_rule;

static const idle_rule idle_rules[] = {
    {LOCAL_BUTTON_USB_OTP, BUTTON_CLICK_1, IDLE_OTP, 0, false},
    {LOCAL_BUTTON_USB_OTP, BUTTON_HOLD_REACHED, IDLE_OTP, 1, false},
    {LOCAL_BUTTON_BOOT, BUTTON_CLICK_5, IDLE_MANAGEMENT, 0, true},
    {LOCAL_BUTTON_BOOT, BUTTON_HOLD_REACHED, IDLE_RADIO, 0, false},
    {LOCAL_BUTTON_MAIN, BUTTON_CLICK_1, IDLE_SHORTCUT, 0, false},
    {LOCAL_BUTTON_MAIN, BUTTON_CLICK_2, IDLE_SHORTCUT, 1, true},
    {LOCAL_BUTTON_MAIN, BUTTON_CLICK_3, IDLE_SHORTCUT, 2, true},
    {LOCAL_BUTTON_MAIN, BUTTON_HOLD_REACHED, IDLE_SHORTCUT, STEADKEY_SHORTCUT_LONG, false},
};
enum { IDLE_RULE_COUNT = sizeof(idle_rules) / sizeof(*idle_rules) };
_Static_assert(sizeof(idle_rules) / sizeof(*idle_rules) <= STEADKEY_INPUT_IDLE_BINDING_MAX, "idle binding capacity");

static bool idle_rule_for_output(const idle_rule *rule, bool usb_output)
{
    if (rule->intent == IDLE_OTP) return usb_output;
    if (rule->intent == IDLE_SHORTCUT) return !usb_output;
    return true;
}

size_t steadkey_input_idle_bindings(steadkey_input_idle_profile profile,
    steadkey_input_idle_binding out[static STEADKEY_INPUT_IDLE_BINDING_MAX])
{
    size_t count = 0;
    for (size_t i = 0; i < IDLE_RULE_COUNT; ++i) {
        const idle_rule *rule = &idle_rules[i];
        if (!idle_rule_for_output(rule, profile.usb_output) || (rule->multi_only && profile.single_only))
            continue;
        uint32_t hold_ms = 0;
        if (rule->gesture == BUTTON_HOLD_REACHED) {
            /* Two hold actions on the same physical key would compete. USB
             * owns BOOT when it is the fallback; otherwise keep BOOT's radio hold. */
            if (rule->intent == IDLE_RADIO) {
                if (profile.usb_otp_is_boot) continue;
                hold_ms = profile.boot_hold_ms;
            } else {
                if (!profile.usb_output && profile.main_is_boot && profile.boot_hold_ms) continue;
                hold_ms = profile.output_hold_ms;
            }
            if (!hold_ms) continue;
        }
        out[count++] = (steadkey_input_idle_binding){rule->key, rule->gesture, hold_ms};
    }
    return count;
}

steadkey_input_action steadkey_input_route_idle(const local_button_event *event,
    const steadkey_input_radio *radio, bool confirmation_pending, bool usb_output, bool reset_pending)
{
    if (!event || confirmation_pending) return (steadkey_input_action){0};
    for (size_t i = 0; i < IDLE_RULE_COUNT; ++i) {
        const idle_rule *rule = &idle_rules[i];
        if (!idle_rule_for_output(rule, usb_output) || rule->gesture != event->gesture ||
            !local_button_is(event, rule->key)) continue;
        switch (rule->intent) {
        case IDLE_RADIO:
            if (!radio || (usb_output && local_button_is(event, LOCAL_BUTTON_USB_OTP))) break;
            if (radio->switchable && !radio->live)
                return (steadkey_input_action){.kind = radio->bond_ready && !reset_pending
                    ? STEADKEY_INPUT_RADIO_ON : STEADKEY_INPUT_NONE};
            if (radio->switchable && radio->management_open)
                return (steadkey_input_action){.kind = reset_pending ? STEADKEY_INPUT_NONE : STEADKEY_INPUT_RADIO_OFF};
            return (steadkey_input_action){.kind = radio->bond_ready ? STEADKEY_INPUT_PAIR : STEADKEY_INPUT_NONE};
        case IDLE_MANAGEMENT:
            if (!radio) return (steadkey_input_action){.kind = usb_output && !reset_pending
                ? STEADKEY_INPUT_OPEN_MANAGEMENT : STEADKEY_INPUT_NONE};
            if (radio->pairing_open) break;
            if (radio->live) return (steadkey_input_action){.kind = STEADKEY_INPUT_OPEN_MANAGEMENT};
            return (steadkey_input_action){.kind = radio->switchable && reset_pending
                ? STEADKEY_INPUT_NONE : STEADKEY_INPUT_WAKE_MANAGEMENT};
        case IDLE_OTP:
            if (event->suppress_text || (radio && radio->pairing_open)) break;
            /* Only standalone single-key USB keeps the short-press fallback. */
            if (!radio && rule->slot == 0 && local_button_is(event, LOCAL_BUTTON_BOOT) &&
                local_button_is(event, LOCAL_BUTTON_MAIN))
                return (steadkey_input_action){STEADKEY_INPUT_USB_OTP_OR_SHORTCUT, rule->slot};
            return (steadkey_input_action){STEADKEY_INPUT_USB_OTP, rule->slot};
        case IDLE_SHORTCUT:
            if (event->suppress_text || !radio || radio->pairing_open) break;
            return (steadkey_input_action){STEADKEY_INPUT_BLE_SHORTCUT, rule->slot};
        }
        return (steadkey_input_action){0};
    }
    return (steadkey_input_action){0};
}

bool steadkey_input_keyboard_peer(bool active, bool authenticated, bool subscribed, bool bound,
    const uint8_t peer[7], const uint8_t selected[7])
{
    return active && authenticated && subscribed && bound && !memcmp(peer, selected, 7);
}

bool steadkey_input_keyboard_allowed(bool keyboard_ready, bool reset_pending, bool management_waiting)
{
    return keyboard_ready && !reset_pending && !management_waiting;
}
