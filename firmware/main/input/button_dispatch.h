#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "steadkey_errors.h"
#include "hal/button_event.h"

typedef struct {
    button_key key;
    /* Required only for BUTTON_HOLD_REACHED and must exceed the short-press limit.
     * Not part of the lookup key. */
    uint32_t hold_ms;
} button_spec;

typedef struct {
    button_key key;
    uint64_t generation;
} button_binding;

typedef void (*button_callback)(const button_event *event);
typedef void (*button_end_callback)(button_binding binding);

typedef enum {
    BUTTON_END_KEEP = 0, /* Stop timing; keep handling new gestures. */
    BUTTON_END_CLEAR,
    BUTTON_END_CALL
} button_end_kind;

typedef struct {
    button_end_kind kind;
    button_end_callback callback; /* Required only for BUTTON_END_CALL. */
} button_end_action;

/*
 * One serialized owner for all calls. Not callable from an ISR. Callbacks run
 * on the owner and may register, finish or clear bindings; they must not block,
 * retain an event pointer, or recursively dispatch events or process deadlines.
 * Callbacks must remain valid for their registration's lifetime.
 */
steadkey_result button_dispatch_register(button_spec spec, button_callback callback,
                                        uint32_t timeout_ms, button_end_action end,
                                        button_binding *out);
/* Used by the route owner when an already timestamped transition is delivered late. */
steadkey_result button_dispatch_register_at(button_spec spec, button_callback callback,
    int64_t after_us, button_end_action end, button_binding *out);
steadkey_result button_dispatch_finish(button_binding binding);
steadkey_result button_dispatch_clear(button_binding binding);

/* Platform integration drives these hooks; -1 means no pending deadline. */
int64_t button_dispatch_next_deadline_us(void);
void button_dispatch_expire(void);
uint32_t button_dispatch_hold_ms(uint8_t gpio);
bool button_dispatch_event(const button_event *event);
/* Drop gestures from before or during an input gap, without touching bindings. */
void button_dispatch_discard_through(int64_t time_us);
