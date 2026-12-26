#pragma once

#include "hal/board_buttons.h"

enum {
    STEADKEY_BUTTON_DEBOUNCE_MS = 20,
    STEADKEY_BUTTON_CLICK_DEFAULT_MS = 300,
    STEADKEY_BUTTON_CLICK_MIN_MS = 200,
    STEADKEY_BUTTON_CLICK_MAX_MS = 500
};

typedef struct {
    uint8_t gpio, clicks, max_clicks;
    bool raw, down, ignore_until_up, reached, active_press;
    uint32_t next_hold_ms, hold_ms;
    uint16_t next_click_ms, click_ms;
    int64_t changed_us, down_us, sequence_us, click_due_us;
} board_gesture_state;

void board_gesture_reset(board_gesture_state *state, uint8_t gpio, bool down, int64_t now);
void board_gesture_resync(board_gesture_state *state, bool down, int64_t now);
void board_gesture_set_single_only(board_gesture_state *state, bool single_only);
void board_gesture_set_click_ms(board_gesture_state *state, uint16_t ms);
void board_gesture_observe(board_gesture_state *state, bool down, int64_t now, board_button_sink sink);
/* Sampled inputs cannot prove the state stayed down between samples. */
void board_gesture_sample(board_gesture_state *state, bool down, int64_t now, board_button_sink sink);
void board_gesture_tick(board_gesture_state *state, int64_t now, board_button_sink sink);
int64_t board_gesture_deadline(const board_gesture_state *state);

static inline int64_t board_button_earliest(int64_t a, int64_t b)
{
    return a < 0 || (b >= 0 && b < a) ? b : a;
}
