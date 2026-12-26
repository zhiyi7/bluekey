#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    size_t index;
    int64_t next_at;
    bool key_down;
} steadkey_keyboard_output;

/* Only call once the transport accepts the corresponding report. The current
 * byte advances on release, never on press or a failed send. The returned
 * completion flag is for the caller to clear its own queue and authorization. */
static inline bool steadkey_keyboard_output_sent(steadkey_keyboard_output *state,
    size_t length, int64_t now, int64_t step_us)
{
    const bool released = state->key_down;
    state->key_down = !released;
    state->next_at = now + step_us;
    if (!released) return false;
    return ++state->index >= length;
}
