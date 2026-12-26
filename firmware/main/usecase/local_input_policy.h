#pragma once
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include "input/local_buttons.h"

enum { STEADKEY_BLE_RADIO_HOLD_MS = 5000 };

typedef struct {
    bool pairing_open;
    bool switchable;
    bool live;
    bool management_open;
    bool bond_ready;
} steadkey_input_radio;

typedef enum {
    STEADKEY_INPUT_NONE,
    STEADKEY_INPUT_PAIR,
    STEADKEY_INPUT_RADIO_OFF,
    STEADKEY_INPUT_RADIO_ON,
    STEADKEY_INPUT_OPEN_MANAGEMENT,
    STEADKEY_INPUT_WAKE_MANAGEMENT,
    STEADKEY_INPUT_USB_OTP,
    STEADKEY_INPUT_USB_OTP_OR_SHORTCUT,
    STEADKEY_INPUT_BLE_SHORTCUT
} steadkey_input_action_kind;

typedef struct {
    steadkey_input_action_kind kind;
    unsigned slot; /* Used only for keyboard output. */
} steadkey_input_action;

typedef struct {
    bool single_only;
    bool usb_output;
    bool main_is_boot;
    bool usb_otp_is_boot;
    uint32_t boot_hold_ms;
    uint32_t output_hold_ms;
} steadkey_input_idle_profile;

typedef struct {
    local_button_alias key;
    button_gesture gesture;
    uint32_t hold_ms;
} steadkey_input_idle_binding;

/* Shared rule source for both binding installation and subsequent actions. */
enum { STEADKEY_INPUT_IDLE_BINDING_MAX = 8 };
size_t steadkey_input_idle_bindings(steadkey_input_idle_profile profile,
    steadkey_input_idle_binding out[static STEADKEY_INPUT_IDLE_BINDING_MAX]);

/* For idle gestures only. Pending confirmations never become keyboard actions.
 * A NULL radio denotes the standalone USB runtime. */
steadkey_input_action steadkey_input_route_idle(const local_button_event *event,
    const steadkey_input_radio *radio, bool confirmation_pending, bool usb_output, bool reset_pending);

bool steadkey_input_keyboard_peer(bool active, bool authenticated, bool subscribed, bool bound,
    const uint8_t peer[7], const uint8_t selected[7]);
bool steadkey_input_keyboard_allowed(bool keyboard_ready, bool reset_pending, bool management_waiting);
