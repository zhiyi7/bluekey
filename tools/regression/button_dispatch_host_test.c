#include <assert.h>
#include <stddef.h>

#include "input/button_dispatch.h"

static int64_t clock_us;
static unsigned clicks, holds, ended;
static button_binding restored;

int64_t platform_time_us(void) { return clock_us; }
static void click(const button_event *e) { assert(e->key.gesture == BUTTON_CLICK_1); ++clicks; }
static void hold(const button_event *e) { assert(e->key.gesture == BUTTON_HOLD_REACHED); ++holds; }

static void restore_click(button_binding binding)
{
    ++ended;
    const button_spec spec = {binding.key, 0};
    assert(button_dispatch_register(spec, click, 0, (button_end_action){0}, &restored) == STEADKEY_OK);
}

int main(void)
{
    const button_spec tap = {{10, BUTTON_CLICK_1}, 0};
    const button_spec long_hold = {{10, BUTTON_HOLD_REACHED}, 5000};
    const button_end_action keep = {0}, clear = {BUTTON_END_CLEAR, NULL};
    const button_end_action restore = {BUTTON_END_CALL, restore_click};
    button_binding first, second, held;

    assert(!button_dispatch_hold_ms(10));
    assert(button_dispatch_register(long_hold, hold, 0, keep, &held) == STEADKEY_OK);
    assert(button_dispatch_hold_ms(10) == 5000);
    clock_us = 6000000;
    button_event h = {long_hold.key, 1000, 5001000, 5000000};
    assert(button_dispatch_event(&h));
    assert(!button_dispatch_event(&h));
    assert(holds == 1);
    assert(button_dispatch_clear(held) == STEADKEY_OK);
    assert(!button_dispatch_hold_ms(10));
    h.started_us += 100; h.occurred_us += 100;
    assert(!button_dispatch_event(&h));

    assert(button_dispatch_register(tap, click, 0, keep, &first) == STEADKEY_OK);
    const button_event old = {tap.key, 6000001, 6000002, 0};
    clock_us += 10;
    assert(button_dispatch_register(tap, click, 30, restore, &second) == STEADKEY_OK);
    assert(!button_dispatch_event(&old));
    assert(button_dispatch_finish(first) == STEADKEY_ERR_BUTTON_BINDING_NOT_CURRENT);
    assert(button_dispatch_clear(first) == STEADKEY_ERR_BUTTON_BINDING_NOT_CURRENT);
    assert(button_dispatch_next_deadline_us() == 6030010);
    const button_event late = {tap.key, 6001000, 6002000, 0};
    clock_us = button_dispatch_next_deadline_us();
    assert(!button_dispatch_event(&late));
    assert(ended == 1 && clicks == 0 && button_dispatch_next_deadline_us() == -1);
    assert(button_dispatch_clear(second) == STEADKEY_ERR_BUTTON_BINDING_NOT_CURRENT);
    assert(button_dispatch_clear(restored) == STEADKEY_OK);

    assert(button_dispatch_register(tap, click, 2, keep, &first) == STEADKEY_OK);
    const button_event unfinished = {tap.key, clock_us + 1, clock_us + 2300, 0};
    clock_us += 2500;
    button_dispatch_expire();
    assert(!button_dispatch_event(&unfinished)); /* It began before expiry. */
    const button_event valid = {tap.key, clock_us - 10, clock_us, 0};
    assert(button_dispatch_event(&valid) && clicks == 1);
    assert(!button_dispatch_event(&valid));
    assert(button_dispatch_next_deadline_us() == -1);
    const button_event gap = {tap.key, clock_us + 1, clock_us + 50, 0};
    clock_us += 50;
    button_dispatch_discard_through(clock_us);
    assert(!button_dispatch_event(&gap));

    assert(button_dispatch_register(tap, click, 0, restore, &first) == STEADKEY_OK);
    assert(button_dispatch_finish(first) == STEADKEY_OK && ended == 2);
    assert(button_dispatch_clear(restored) == STEADKEY_OK);
    assert(button_dispatch_register(tap, click, 1, clear, &first) == STEADKEY_OK);
    clock_us += 1000;
    button_dispatch_expire();
    assert(button_dispatch_clear(first) == STEADKEY_ERR_BUTTON_BINDING_NOT_CURRENT);

    assert(button_dispatch_register((button_spec){{10, BUTTON_HOLD_REACHED}, 0},
        hold, 0, keep, &held) == STEADKEY_ERR_INVALID_ARGUMENT);
    assert(button_dispatch_register((button_spec){{10, BUTTON_HOLD_REACHED}, 1500},
        hold, 0, keep, &held) == STEADKEY_ERR_INVALID_ARGUMENT);
    assert(button_dispatch_register((button_spec){{10, BUTTON_HOLD_REACHED}, 1501},
        hold, 0, keep, &held) == STEADKEY_OK);
    assert(button_dispatch_clear(held) == STEADKEY_OK);
    assert(button_dispatch_register(tap, click, 1, (button_end_action){BUTTON_END_CALL, NULL},
        &first) == STEADKEY_ERR_INVALID_ARGUMENT);
    return 0;
}
