#include <assert.h>
#include <stddef.h>

#include "../../firmware/platform/common/button_gesture.h"

static button_event events[8];
static size_t count;
static void capture(const button_event *event)
{
    assert(count < sizeof(events) / sizeof(events[0]));
    events[count++] = *event;
}

static void press(board_gesture_state *s, int64_t at_us)
{
    board_gesture_observe(s, true, at_us, capture);
    board_gesture_tick(s, at_us + 20000, capture);
}
static void release(board_gesture_state *s, int64_t at_us)
{
    board_gesture_observe(s, false, at_us, capture);
    board_gesture_tick(s, at_us + 20000, capture);
}
static void reset(board_gesture_state *s, bool down)
{
    count = 0;
    board_gesture_reset(s, 10, down, 0);
}

int main(void)
{
    board_gesture_state s;
    reset(&s, false);
    board_gesture_set_click_ms(&s, 700); /* Bad or missing settings use 300 ms. */
    board_gesture_observe(&s, true, 1000, capture);
    board_gesture_observe(&s, false, 5000, capture);
    board_gesture_tick(&s, 30000, capture);
    assert(!count);
    press(&s, 40000);
    release(&s, 90000);
    assert(board_gesture_deadline(&s) == 390001);
    board_gesture_set_click_ms(&s, 450); /* Not retroactive to the first click. */
    board_gesture_tick(&s, 390000, capture);
    assert(!count);
    board_gesture_tick(&s, 390001, capture);
    assert(count == 1 && events[0].key.gesture == BUTTON_CLICK_1 && events[0].started_us == 40000);
    press(&s, 410000);
    release(&s, 470000);
    assert(board_gesture_deadline(&s) == 920001);

    reset(&s, false);
    board_gesture_set_click_ms(&s, 200);
    for (unsigned i = 0; i < 4; ++i) {
        press(&s, 1000 + i * 100000);
        release(&s, 51000 + i * 100000);
        assert(!count);
    }
    press(&s, 401000);
    release(&s, 451000);
    assert(count == 1 && events[0].key.gesture == BUTTON_CLICK_5);

    /* One-second presses stay in the same sequence when only the release-to-
     * press gap fits. Also exercise a gap of exactly the configured 300 ms. */
    for (unsigned n = 2; n <= 5; ++n) {
        reset(&s, false);
        int64_t at = 1000;
        for (unsigned i = 0; i < n; ++i, at += 1300000) {
            press(&s, at);
            release(&s, at + 1000000);
            if (i < n - 1) assert(!count);
        }
        board_gesture_tick(&s, at + 1, capture);
        assert(count == 1 && events[0].key.gesture == BUTTON_CLICK_1 + n - 1);
    }

    reset(&s, false);
    press(&s, 1000);
    release(&s, 1001000);
    press(&s, 1301001);
    assert(count == 1 && events[0].key.gesture == BUTTON_CLICK_1);
    release(&s, 2301001);
    board_gesture_tick(&s, 2601002, capture);
    assert(count == 2 && events[1].key.gesture == BUTTON_CLICK_1);

    for (unsigned delta = 0; delta <= 1; ++delta) {
        reset(&s, false);
        s.next_hold_ms = 5000;
        press(&s, 1000);
        release(&s, 1501000 + delta);
        board_gesture_tick(&s, 1801002, capture);
        assert(count == 1 - delta);
        if (count) assert(events[0].key.gesture == BUTTON_CLICK_1);
    }

    reset(&s, false);
    s.next_hold_ms = 5000;
    press(&s, 1000);
    s.next_hold_ms = 7000; /* An in-progress press keeps its original threshold. */
    board_gesture_tick(&s, 5001000, capture);
    assert(count == 1 && events[0].key.gesture == BUTTON_HOLD_REACHED);
    release(&s, 6001000);
    assert(count == 1); /* Releasing after a hold does not emit another gesture. */

    reset(&s, false);
    s.next_hold_ms = 5000;
    press(&s, 1000);
    release(&s, 5001000);
    assert(!count); /* At the exact boundary release wins without a gesture. */

    reset(&s, false);
    s.next_hold_ms = 5000;
    press(&s, 1000);
    /* Sampling the released level late is not proof the key was still down at 5 s. */
    board_gesture_sample(&s, false, 5003000, capture);
    board_gesture_tick(&s, 5023000, capture);
    assert(!count);

    reset(&s, true);
    s.next_hold_ms = 5000;
    board_gesture_tick(&s, 5000000, capture);
    release(&s, 5010000);
    assert(!count);
    press(&s, 5100000);
    board_gesture_resync(&s, true, 5200000); /* Overflow discards an in-progress press. */
    release(&s, 11000000);
    assert(!count);
    press(&s, 11100000);
    release(&s, 11200000);
    board_gesture_tick(&s, 11500001, capture);
    assert(count == 1 && events[0].key.gesture == BUTTON_CLICK_1);
    return 0;
}
