#pragma once

#include <stdint.h>

/* A released press is eligible to count as one click through this duration.
 * Any registered hold must be strictly longer. */
enum { STEADKEY_BUTTON_SHORT_LIMIT_MS = 1500 };

typedef enum {
    BUTTON_CLICK_1,
    BUTTON_CLICK_2,
    BUTTON_CLICK_3,
    BUTTON_CLICK_4,
    BUTTON_CLICK_5,
    BUTTON_HOLD_REACHED,
    BUTTON_GESTURE_COUNT
} button_gesture;

typedef struct {
    uint8_t gpio;
    button_gesture gesture;
} button_key;

typedef struct {
    button_key key;
    /* All times use platform_time_us(). For a click sequence use its first down. */
    int64_t started_us;
    int64_t occurred_us;
    uint64_t held_us; /* For hold reached, zero for clicks. */
} button_event;
