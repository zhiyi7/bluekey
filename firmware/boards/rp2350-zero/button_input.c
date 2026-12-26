#include "../../platform/common/button_gesture.h"

#include "hal/board_capabilities.h"
#include "pico/stdlib.h"

enum { BOOT_QSPI_SAMPLE_US = 5000 };

bool rp2350_boot_button_pressed(void);

static board_gesture_state button;
static bool started;
static int64_t sample_due_us;

steadkey_result board_buttons_start(void)
{
    if (started) return STEADKEY_OK;
    const uint8_t pin = board_hardware_boot_pin();
    /* The BOOT switch is on QSPI CSn. The existing SRAM read is the only
     * sampler; do not install a regular GPIO IRQ or move it to the other core. */
    const bool pressed = rp2350_boot_button_pressed();
    sample_due_us = (int64_t)time_us_64();
    board_gesture_reset(&button, pin, pressed, sample_due_us);
    started = true;
    return STEADKEY_OK;
}

void board_buttons_set_main_key(uint8_t gpio) { (void)gpio; }
void board_buttons_attach_consumer(void) {}

bool board_buttons_uses_interrupts(void) { return false; }
void board_buttons_set_single_only(bool single_only)
{
    if (started) board_gesture_set_single_only(&button, single_only);
}

void board_buttons_set_click_ms(uint16_t ms) { if (started) board_gesture_set_click_ms(&button, ms); }
void board_buttons_set_hold_ms(uint8_t gpio, uint32_t ms)
{
    if (started && gpio == button.gpio) button.next_hold_ms = ms;
}

void board_buttons_service_through(int64_t through_us, board_button_sink sink, int64_t *gap_through_us)
{
    if (gap_through_us) *gap_through_us = -1;
    const int64_t now = (int64_t)time_us_64();
    if (!started) return;
    if (now > through_us) {
        /* No IRQ history exists on QSPI CSn. At handoff, baseline the real
         * level so an already held key cannot be mistaken for a new press. */
        if (!sink) {
            board_gesture_sample(&button, rp2350_boot_button_pressed(), now, NULL);
            sample_due_us = now + BOOT_QSPI_SAMPLE_US;
        }
        return;
    }
    if (now < sample_due_us) return;
    const bool down = rp2350_boot_button_pressed();
    if (now - sample_due_us >= STEADKEY_BUTTON_DEBOUNCE_MS * INT64_C(1000)) {
        board_gesture_resync(&button, down, now);
        if (gap_through_us) *gap_through_us = now;
    } else {
        board_gesture_sample(&button, down, now, sink);
    }
    sample_due_us = now + BOOT_QSPI_SAMPLE_US;
}

void board_buttons_service(board_button_sink sink, int64_t *gap)
{
    board_buttons_service_through(INT64_MAX, sink, gap);
}

void board_buttons_consume_through(int64_t through, board_button_sink sink, int64_t *gap)
{
    (void)through;
    board_buttons_service(sink, gap);
}

int64_t board_buttons_next_deadline_us(void) { return started ? sample_due_us : -1; }

void board_buttons_wait_until(int64_t until_us)
{
    if (!started) return;
    const int64_t due = board_button_earliest(until_us, sample_due_us);
    if (due > (int64_t)time_us_64()) sleep_until(from_us_since_boot((uint64_t)due));
}
