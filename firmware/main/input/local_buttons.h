#pragma once
#include "hal/button_event.h"
#include <stdbool.h>

typedef enum {
    LOCAL_BUTTONS_IDLE,
    LOCAL_BUTTONS_PAIRING,
    LOCAL_BUTTONS_MANAGEMENT,
    LOCAL_BUTTONS_USB_PRESENCE,
    LOCAL_BUTTONS_SYNC_PRESENCE,
    LOCAL_BUTTONS_SUPPRESSED
} local_button_owner;

typedef enum {
    LOCAL_BUTTON_BOOT = 1u << 0,
    LOCAL_BUTTON_MAIN = 1u << 1,
    LOCAL_BUTTON_USB_OTP = 1u << 2,
} local_button_alias;

typedef struct {
    uint8_t aliases; /* A one-key board may report both aliases. */
    button_gesture gesture;
    int64_t started_us, occurred_us;
    uint64_t held_us;
    bool suppress_text;
} local_button_event;

static inline bool local_button_is(const local_button_event *event, local_button_alias alias)
{
    return (event->aliases & alias) != 0;
}

/* Used only by the serialized application owner; IRQs only record board edges. */
/* The application supplies its idle BOOT hold threshold; zero leaves it unbound. */
bool local_buttons_start(bool idle_single_only, uint32_t boot_hold_ms, uint32_t output_hold_ms);
bool local_buttons_select(local_button_owner owner, int64_t request_started_us, bool idle_single_only);
/* Set by the input owner; applied only at an idle route boundary. */
void local_buttons_set_usb_output(bool connected);
bool local_buttons_take(local_button_event *event);
bool local_buttons_take_through(local_button_event *event, int64_t through);
bool local_buttons_waiting_confirmation(void);
/* Nonblocking: true means bound, not confirmed. Both the synchronous
 * wrapper and asynchronous callers use this entry. Complete or cancel
 * with the same owner and request timestamp; on_end restores idle input. */
bool request_confirmation(local_button_owner owner, int64_t since, int64_t deadline);
bool finish_confirmation(local_button_owner owner, int64_t since);
bool local_buttons_owns(local_button_owner owner, int64_t since);
void local_buttons_end(local_button_owner owner, int64_t since, int64_t at);
/* A USB transport path may post an end without owning the input registry. */
void local_buttons_post_end(local_button_owner owner, int64_t since, int64_t at);
void local_buttons_expire(int64_t now);
int64_t local_buttons_deadline(void);
