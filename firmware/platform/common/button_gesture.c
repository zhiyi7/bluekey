#include "button_gesture.h"

static int64_t us(uint32_t ms) { return (int64_t)ms * 1000; }

void board_gesture_set_click_ms(board_gesture_state *s, uint16_t ms)
{
    s->next_click_ms = (ms >= STEADKEY_BUTTON_CLICK_MIN_MS && ms <= STEADKEY_BUTTON_CLICK_MAX_MS)
        ? ms : STEADKEY_BUTTON_CLICK_DEFAULT_MS;
}

void board_gesture_reset(board_gesture_state *s, uint8_t gpio, bool down, int64_t now)
{
    *s = (board_gesture_state){
        .gpio = gpio, .raw = down, .down = down, .changed_us = now,
        .ignore_until_up = down, .max_clicks = 5, .next_click_ms = STEADKEY_BUTTON_CLICK_DEFAULT_MS
    };
}

void board_gesture_resync(board_gesture_state *s, bool down, int64_t now)
{
    const board_gesture_state old = *s;
    board_gesture_reset(s, old.gpio, down, now);
    s->next_hold_ms = old.next_hold_ms;
    s->next_click_ms = old.next_click_ms;
    s->max_clicks = old.max_clicks;
    /* Even a pin read as released must settle for a full debounce interval. */
    s->ignore_until_up = true;
}

void board_gesture_set_single_only(board_gesture_state *s, bool single_only)
{
    s->clicks = 0;
    s->active_press = false;
    /* An already held or debouncing press belongs to the previous route. */
    s->ignore_until_up = s->raw || s->down || s->ignore_until_up;
    s->max_clicks = single_only ? 1 : 5;
}

static void emit(const board_gesture_state *s, board_button_sink sink, button_gesture gesture,
                 int64_t started_us, int64_t at_us, uint64_t held_us)
{
    if (sink) {
        const button_event event = {{s->gpio, gesture}, started_us, at_us, held_us};
        sink(&event);
    }
}

static void emit_clicks(board_gesture_state *s, int64_t now, board_button_sink sink)
{
    const button_gesture gesture = (button_gesture)(BUTTON_CLICK_1 + s->clicks - 1);
    const int64_t started = s->sequence_us;
    s->clicks = 0;
    emit(s, sink, gesture, started, now, 0);
}

int64_t board_gesture_deadline(const board_gesture_state *s)
{
    if (s->ignore_until_up)
        return s->raw ? -1 : s->changed_us + us(STEADKEY_BUTTON_DEBOUNCE_MS);
    int64_t due = s->raw == s->down ? -1 : s->changed_us + us(STEADKEY_BUTTON_DEBOUNCE_MS);
    if (s->active_press && s->down && s->raw && !s->reached && s->hold_ms)
        due = board_button_earliest(due, s->down_us + us(s->hold_ms));
    if (!s->down && !s->raw && s->clicks)
        due = board_button_earliest(due, s->click_due_us);
    return due;
}

void board_gesture_tick(board_gesture_state *s, int64_t now, board_button_sink sink)
{
    const int64_t stable_us = s->changed_us + us(STEADKEY_BUTTON_DEBOUNCE_MS);
    if (s->ignore_until_up) {
        if (!s->raw && now >= stable_us) {
            s->ignore_until_up = false;
            s->down = false;
        }
        return;
    }

    if (s->raw != s->down && now >= stable_us) {
        s->down = s->raw;
        if (s->down) {
            if (s->clicks && s->changed_us >= s->click_due_us)
                emit_clicks(s, s->click_due_us, sink);
            if (!s->clicks) {
                s->sequence_us = s->changed_us;
            }
            s->down_us = s->changed_us;
            s->active_press = true;
            s->reached = false;
        } else if (s->active_press) {
            s->active_press = false;
            const int64_t held = s->changed_us - s->down_us;
            if (!s->reached && held <= us(STEADKEY_BUTTON_SHORT_LIMIT_MS)) {
                ++s->clicks;
                /* The configured release-to-next-press gap is inclusive. */
                s->click_due_us = s->changed_us + us(s->click_ms) + 1;
                if (s->clicks == s->max_clicks) emit_clicks(s, stable_us, sink);
            } else {
                s->clicks = 0;
            }
        }
    }

    if (s->active_press && s->down && s->raw && !s->reached && s->hold_ms &&
        now >= s->down_us + us(s->hold_ms)) {
        s->reached = true;
        s->clicks = 0;
        emit(s, sink, BUTTON_HOLD_REACHED, s->down_us, now, (uint64_t)(now - s->down_us));
    }
    if (!s->down && !s->raw && s->clicks && now >= s->click_due_us)
        emit_clicks(s, s->click_due_us, sink);
}

static void take_level(board_gesture_state *s, bool down, int64_t now,
                       bool timestamped_edge, board_button_sink sink)
{
    if (s->raw != down) {
        /* Replay known IRQ history, not inferred transitions on sampled pins.
         * A release exactly at the hold boundary wins. */
        if (timestamped_edge && now > 0) board_gesture_tick(s, now - 1, sink);
        if (down && !s->down) {
            s->hold_ms = s->next_hold_ms;
            if (!s->clicks || now >= s->click_due_us) s->click_ms = s->next_click_ms;
        }
        s->raw = down;
        s->changed_us = now;
    }
    board_gesture_tick(s, now, sink);
}

void board_gesture_observe(board_gesture_state *s, bool down, int64_t now, board_button_sink sink)
{
    take_level(s, down, now, true, sink);
}

void board_gesture_sample(board_gesture_state *s, bool down, int64_t now, board_button_sink sink)
{
    take_level(s, down, now, false, sink);
}
