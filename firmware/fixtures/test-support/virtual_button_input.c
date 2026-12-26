/* Virtual hardware levels. Reuse the production board gesture implementation. */
#include "../../platform/common/button_gesture.h"
#include "hal/board_capabilities.h"
#include "hal/platform_runtime.h"

extern bool virtual_button_level_pressed(uint8_t pin);

static board_gesture_state pins[STEADKEY_CONFIRM_PIN_CAPACITY + 1];
static size_t pin_count;
static bool initialized;
static bool replay;
static struct { int64_t at; uint8_t pin; bool down; } edges[32];
static size_t read_edge, written_edges;

void virtual_button_queue_pin_edge(uint8_t pin, int64_t at, bool down)
{
    if (read_edge == written_edges) read_edge = written_edges = 0;
    if (written_edges < sizeof(edges) / sizeof(edges[0])) {
        edges[written_edges].at = at;
        edges[written_edges].pin = pin;
        edges[written_edges++].down = down;
    }
    replay = true;
}

void virtual_button_queue_edge(int64_t at, bool down)
{
    virtual_button_queue_pin_edge(board_hardware_boot_pin(), at, down);
}

steadkey_result board_buttons_start(void)
{
    if (!initialized) {
        uint8_t gpio[STEADKEY_CONFIRM_PIN_CAPACITY + 1] = {board_hardware_boot_pin()};
        pin_count = 1 + board_hardware_confirm_pins(gpio + 1);
        if (pin_count > sizeof(pins) / sizeof(pins[0])) return STEADKEY_ERR_INVALID_ARGUMENT;
        for (size_t i = 0; i < pin_count; ++i)
            board_gesture_reset(&pins[i], gpio[i], virtual_button_level_pressed(gpio[i]), platform_time_us());
        initialized = true;
    }
    return STEADKEY_OK;
}

static uint32_t virtual_touch_mask;
uint32_t virtual_button_touch_mask(void) { return virtual_touch_mask; }
void board_buttons_set_main_key(uint8_t gpio)
{
    virtual_touch_mask = gpio < 32 ? UINT32_C(1) << gpio : 0;
}
void board_buttons_attach_consumer(void) {}

bool board_buttons_uses_interrupts(void) { return false; }
void board_buttons_set_single_only(bool single)
{
    for (size_t i = 0; i < pin_count; ++i) board_gesture_set_single_only(&pins[i], single);
}
void board_buttons_set_click_ms(uint16_t ms)
{
    for (size_t i = 0; i < pin_count; ++i) board_gesture_set_click_ms(&pins[i], ms);
}
void board_buttons_set_hold_ms(uint8_t gpio, uint32_t ms)
{
    for (size_t i = 0; i < pin_count; ++i) if (gpio == pins[i].gpio) pins[i].next_hold_ms = ms;
}
void board_buttons_service_through(int64_t through_us, board_button_sink sink, int64_t *gap_through_us)
{
    if (gap_through_us) *gap_through_us = -1;
    if (initialized && replay) {
        const int64_t now = platform_time_us();
        const int64_t cutoff = through_us < now ? through_us : now;
        while (read_edge < written_edges && edges[read_edge].at <= cutoff) {
            for (size_t i = 0; i < pin_count; ++i)
                if (pins[i].gpio == edges[read_edge].pin)
                    board_gesture_observe(&pins[i], edges[read_edge].down, edges[read_edge].at, sink);
            ++read_edge;
        }
        for (size_t i = 0; i < pin_count; ++i) board_gesture_tick(&pins[i], cutoff, sink);
        return;
    }
    if (initialized && platform_time_us() <= through_us)
        for (size_t i = 0; i < pin_count; ++i)
            board_gesture_sample(&pins[i], virtual_button_level_pressed(pins[i].gpio), platform_time_us(), sink);
}

void board_buttons_service(board_button_sink sink, int64_t *gap)
{
    board_buttons_service_through(INT64_MAX, sink, gap);
}
void board_buttons_consume_through(int64_t through, board_button_sink sink, int64_t *gap)
{
    board_buttons_service_through(replay ? through : INT64_MAX, sink, gap);
}
int64_t board_buttons_next_deadline_us(void) { return -1; }
void board_buttons_wait_until(int64_t until) { (void)until; }
