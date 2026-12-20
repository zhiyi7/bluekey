#pragma once
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include "input/local_buttons.h"

enum { BLUEKEY_BLE_RADIO_HOLD_MS = 5000 };

typedef struct {
    bool pairing_open;
    bool switchable;
    bool live;
    bool management_open;
    bool bond_ready;
} bluekey_input_radio;

typedef enum {
    BLUEKEY_INPUT_NONE,
    BLUEKEY_INPUT_PAIR,
    BLUEKEY_INPUT_RADIO_OFF,
    BLUEKEY_INPUT_RADIO_ON,
    BLUEKEY_INPUT_OPEN_MANAGEMENT,
    BLUEKEY_INPUT_WAKE_MANAGEMENT,
    BLUEKEY_INPUT_USB_OTP,
    BLUEKEY_INPUT_USB_OTP_OR_SHORTCUT,
    BLUEKEY_INPUT_BLE_SHORTCUT
} bluekey_input_action_kind;

typedef struct {
    bluekey_input_action_kind kind;
    unsigned slot; /* Used only for keyboard output. */
} bluekey_input_action;

typedef struct {
    bool single_only;
    bool usb_output;
    bool main_is_boot;
    bool usb_otp_is_boot;
    uint32_t boot_hold_ms;
    uint32_t output_hold_ms;
} bluekey_input_idle_profile;

typedef struct {
    local_button_alias key;
    button_gesture gesture;
    uint32_t hold_ms;
} bluekey_input_idle_binding;

/* Shared rule source for both binding installation and subsequent actions. */
enum { BLUEKEY_INPUT_IDLE_BINDING_MAX = 8 };
size_t bluekey_input_idle_bindings(bluekey_input_idle_profile profile,
    bluekey_input_idle_binding out[static BLUEKEY_INPUT_IDLE_BINDING_MAX]);

/* For idle gestures only. Pending confirmations never become keyboard actions.
 * A NULL radio denotes the standalone USB runtime. */
bluekey_input_action bluekey_input_route_idle(const local_button_event *event,
    const bluekey_input_radio *radio, bool confirmation_pending, bool usb_output, bool reset_pending);

bool bluekey_input_keyboard_peer(bool active, bool authenticated, bool subscribed, bool bound,
    const uint8_t peer[7], const uint8_t selected[7]);
bool bluekey_input_keyboard_allowed(bool keyboard_ready, bool reset_pending, bool management_waiting);
