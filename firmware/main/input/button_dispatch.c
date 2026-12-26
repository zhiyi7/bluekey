#include "input/button_dispatch.h"

#include <stddef.h>

#include "hal/platform_runtime.h"

enum { BUTTON_BINDING_CAPACITY = 32 };

typedef struct {
    button_spec spec;
    button_callback callback;
    button_end_action end;
    uint64_t generation;
    int64_t accept_after_us;
    int64_t deadline_us;
    int64_t last_started_us;
    bool finished;
} binding_slot;

static binding_slot bindings[BUTTON_BINDING_CAPACITY];
static uint64_t last_generation;
static int64_t discard_through_us = -1;

static bool valid_key(button_key key)
{
    return key.gpio != UINT8_MAX && (unsigned)key.gesture < BUTTON_GESTURE_COUNT;
}

static binding_slot *find_key(button_key key)
{
    for (size_t i = 0; i < BUTTON_BINDING_CAPACITY; ++i) {
        binding_slot *slot = &bindings[i];
        if (slot->generation && slot->spec.key.gpio == key.gpio &&
            slot->spec.key.gesture == key.gesture) return slot;
    }
    return NULL;
}

static binding_slot *find_binding(button_binding binding)
{
    binding_slot *slot = find_key(binding.key);
    return slot && slot->generation == binding.generation ? slot : NULL;
}

static steadkey_result register_at(button_spec spec, button_callback callback,
    int64_t after_us, uint32_t timeout_ms, button_end_action end, button_binding *out)
{
    if (!valid_key(spec.key) || !callback || !out ||
        (spec.key.gesture == BUTTON_HOLD_REACHED
            ? spec.hold_ms <= STEADKEY_BUTTON_SHORT_LIMIT_MS : spec.hold_ms != 0) ||
        (unsigned)end.kind > BUTTON_END_CALL ||
        ((end.kind == BUTTON_END_CALL) != (end.callback != NULL)))
        return STEADKEY_ERR_INVALID_ARGUMENT;

    const int64_t now = platform_time_us();
    const int64_t timeout_us = (int64_t)timeout_ms * 1000;
    if (now < 0 || (timeout_us && now >= INT64_MAX - timeout_us))
        return STEADKEY_ERR_STATE_CONFLICT;
    if (last_generation == UINT64_MAX) return STEADKEY_ERR_STATE_CONFLICT;

    binding_slot *slot = find_key(spec.key);
    if (!slot) {
        for (size_t i = 0; i < BUTTON_BINDING_CAPACITY; ++i) {
            if (!bindings[i].generation) {
                slot = &bindings[i];
                break;
            }
        }
        if (!slot) return STEADKEY_ERR_BUTTON_BINDING_TABLE_FULL;
    }
    *slot = (binding_slot){
        .spec = spec,
        .callback = callback,
        .end = end,
        .generation = ++last_generation,
        .accept_after_us = after_us,
        .deadline_us = timeout_ms ? now + timeout_us : -1,
        .last_started_us = -1
    };
    *out = (button_binding){spec.key, slot->generation};
    return STEADKEY_OK;
}

steadkey_result button_dispatch_register(button_spec spec, button_callback callback,
    uint32_t timeout_ms, button_end_action end, button_binding *out)
{
    return register_at(spec, callback, platform_time_us(), timeout_ms, end, out);
}

steadkey_result button_dispatch_register_at(button_spec spec, button_callback callback,
    int64_t after_us, button_end_action end, button_binding *out)
{
    return register_at(spec, callback, after_us, 0, end, out);
}

steadkey_result button_dispatch_clear(button_binding binding)
{
    binding_slot *slot = find_binding(binding);
    if (!slot) return STEADKEY_ERR_BUTTON_BINDING_NOT_CURRENT;
    *slot = (binding_slot){0};
    return STEADKEY_OK;
}

steadkey_result button_dispatch_finish(button_binding binding)
{
    binding_slot *slot = find_binding(binding);
    if (!slot) return STEADKEY_ERR_BUTTON_BINDING_NOT_CURRENT;
    if (slot->finished) return STEADKEY_OK;
    const button_end_action end = slot->end;
    const int64_t now = platform_time_us();
    const int64_t boundary = slot->deadline_us >= 0 && now >= slot->deadline_us
        ? slot->deadline_us : now;
    slot->accept_after_us = boundary;
    slot->finished = true;
    slot->deadline_us = -1;
    if (end.kind == BUTTON_END_CLEAR) return button_dispatch_clear(binding);
    if (end.kind == BUTTON_END_CALL) end.callback(binding);
    return STEADKEY_OK;
}

int64_t button_dispatch_next_deadline_us(void)
{
    int64_t earliest = -1;
    for (size_t i = 0; i < BUTTON_BINDING_CAPACITY; ++i) {
        const binding_slot *slot = &bindings[i];
        if (slot->generation && slot->deadline_us >= 0 &&
            (earliest < 0 || slot->deadline_us < earliest))
            earliest = slot->deadline_us;
    }
    return earliest;
}

void button_dispatch_expire(void)
{
    /* Freeze the wake's cutoff: a callback can install a new future timer. */
    const int64_t now = platform_time_us();
    for (size_t i = 0; i < BUTTON_BINDING_CAPACITY; ++i) {
        const binding_slot *slot = &bindings[i];
        if (slot->generation && slot->deadline_us >= 0 && now >= slot->deadline_us)
            (void)button_dispatch_finish((button_binding){slot->spec.key, slot->generation});
    }
}

uint32_t button_dispatch_hold_ms(uint8_t gpio)
{
    const binding_slot *slot = find_key((button_key){gpio, BUTTON_HOLD_REACHED});
    return slot ? slot->spec.hold_ms : 0;
}

void button_dispatch_discard_through(int64_t time_us)
{
    if (time_us > discard_through_us) discard_through_us = time_us;
}

bool button_dispatch_event(const button_event *event)
{
    if (!event || !valid_key(event->key) || event->started_us <= discard_through_us ||
        event->occurred_us < event->started_us) return false;
    const int64_t now = platform_time_us();
    if (event->occurred_us > now) return false;

    binding_slot *slot = find_key(event->key);
    if (!slot) return false;
    if (slot->deadline_us >= 0 && now >= slot->deadline_us) {
        const button_binding binding = {event->key, slot->generation};
        (void)button_dispatch_finish(binding);
        slot = find_binding(binding);
        if (!slot) return false;
    }
    if (event->started_us <= slot->accept_after_us || event->started_us <= slot->last_started_us)
        return false;
    const uint64_t elapsed = (uint64_t)(event->occurred_us - event->started_us);
    if (event->held_us > elapsed ||
        (event->key.gesture == BUTTON_HOLD_REACHED &&
            event->held_us < (uint64_t)slot->spec.hold_ms * 1000) ||
        (event->key.gesture < BUTTON_HOLD_REACHED && event->held_us)) return false;

    /* Suppress repeated delivery for this key, including repeated hold notifications. */
    slot->last_started_us = event->started_us;
    slot->callback(event);
    return true;
}

/*
 * Board wiring (pseudocode; existing GPIO/auth/transport paths are untouched):
 *
 *   on_new_press(gpio): snapshot button_dispatch_hold_ms(gpio) on input owner
 *   while physically held: report HOLD_REACHED once at that threshold, if set
 *   Releasing after a hold resets recognition without emitting a gesture.
 *   If release and threshold coincide, do not report HOLD_REACHED.
 *   Enqueue timestamped value data, not callbacks.
 *   On overflow, report it, discard through the gap, and resync board input.
 *   Input owner waits until an event or button_dispatch_next_deadline_us(),
 *   calls button_dispatch_expire() at a deadline, and re-arms after changes.
 */
