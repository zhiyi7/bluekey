#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "steadkey_errors.h"
#include "hal/button_event.h"

typedef void (*board_button_sink)(const button_event *event);

/* Run after board_hardware_init. Attach the single event consumer from its task. */
steadkey_result board_buttons_start(void);
bool board_buttons_uses_interrupts(void); /* Board diagnostic only. */
void board_buttons_attach_consumer(void);
/* Select the optional main key. UINT8_MAX disables it; BOOT is unaffected. */
void board_buttons_set_main_key(uint8_t gpio);

/* Zero or outside the supported settings range uses the factory click window.
 * Reapply on valid load/change; pass zero if settings cannot be read. */
/* On input ownership change, discard in-progress gestures and choose whether
 * each stable short release is delivered immediately as CLICK_1. */
void board_buttons_set_single_only(bool single_only);
void board_buttons_set_click_ms(uint16_t click_ms);
/* Zero disables that gesture. Configuration is latched for each new sequence. */
void board_buttons_set_hold_ms(uint8_t gpio, uint32_t hold_ms);

/* The owner supplies a short, non-reentrant sink. If there is an input gap,
 * no uncertain gesture is delivered; gap_through_us identifies the discarded
 * interval (-1 if no gap). The next deadline is absolute (-1 if no timer). */
void board_buttons_service(board_button_sink sink, int64_t *gap_through_us);
/* Replay recorded edges only through this transition boundary. Keep newer edges. */
void board_buttons_service_through(int64_t through_us, board_button_sink sink, int64_t *gap_through_us);
/* Consume history through the snapshot; only a board that requires a sampled
 * fallback may take a fresh level for that fallback. */
void board_buttons_consume_through(int64_t through_us, board_button_sink sink, int64_t *gap_through_us);
int64_t board_buttons_next_deadline_us(void);
/* Optional sleep for a dedicated input owner; until_us also includes app timers. */
void board_buttons_wait_until(int64_t until_us);
