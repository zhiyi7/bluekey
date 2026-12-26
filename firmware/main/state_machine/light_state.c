#include "state_machine/light_state.h"
#include "hal/board_hardware.h"
#include "hal/platform_runtime.h"
#include "common/settings_state.h"
#include <stddef.h>

static int64_t event_at[STEADKEY_LIGHT_EVENTS];

void board_event(uint8_t event)
{
    if (event < STEADKEY_LIGHT_EVENTS) event_at[event] = platform_time_us();
}

void board_success(void)
{
    board_event(LIGHT_SUCCESS);
}

static int64_t event_start(int64_t start, int64_t now, bool active)
{
    return !active ? 0 : start ? start : now;
}

static int test_event = -1;
static int64_t test_started;

void board_test_light(int event)
{
    if (event < 0 || event >= STEADKEY_LIGHT_EVENTS) {
        test_event = -1;
        return;
    }
    test_event = event;
    test_started = platform_time_us();
}

void board_test_stop(void)
{
    test_event = -1;
}

static uint8_t light_mask(const steadkey_light_sequence *sequence, int64_t now, int64_t start, bool *active)
{
    if (active) *active = false;
    if (!start || !sequence->count) return 0;
    uint64_t cycle = 0;
    for (uint8_t step = 0; step < sequence->count; step++) {
        cycle += sequence->steps[step].on_ms + sequence->steps[step].off_ms;
    }
    if (!cycle) return 0;
    uint64_t elapsed = (now - start) / 1000;
    if (sequence->repeats && elapsed >= cycle * sequence->repeats) return 0;
    if (active) *active = true;
    uint64_t position = elapsed % cycle;
    for (uint8_t step = 0; step < sequence->count; step++) {
        const steadkey_light_step *effect = &sequence->steps[step];
        if (position < effect->on_ms) return 1U << effect->color;
        position -= effect->on_ms;
        if (position < effect->off_ms) return 0;
        position -= effect->off_ms;
    }
    return 0;
}

static int64_t startup_light_started;
static bool startup_light_ble;

void board_startup_indicator(bool ble_enabled, int64_t now)
{
    startup_light_ble = ble_enabled;
    startup_light_started = now ? now : 1;
}

static int64_t radio_light_started;

void board_radio_indicator(bool enabled, int64_t now)
{
    if (enabled) return;
    radio_light_started = now ? now : 1;
}

static struct {
    bool pairing, management, pin_entry;
} light_state;
static bool touch_waiting;

static void render_lights(int64_t now)
{
    bool pairing = light_state.pairing;
    bool waiting = touch_waiting;
    bool management = light_state.management;
    bool pin_entry = light_state.pin_entry;
    event_at[LIGHT_PAIRING] = event_start(event_at[LIGHT_PAIRING], now, pairing);
    event_at[LIGHT_WAITING] = event_start(event_at[LIGHT_WAITING], now, waiting);
    event_at[LIGHT_MANAGEMENT] = event_start(event_at[LIGHT_MANAGEMENT], now, management && !pin_entry && !waiting);
    event_at[LIGHT_PIN_ENTRY] = event_start(event_at[LIGHT_PIN_ENTRY], now, pin_entry && !waiting);
    uint8_t mask = 0;
    if (test_event >= 0) {
        mask = light_mask(&steadkey_config.lights[test_event], now, test_started, NULL);
    } else {
        if (board_hardware_lights_exclusive()) {
            /* One pixel cannot show two effects independently. Keep the winning
             * effect through its OFF intervals so its timing remains recognizable. */
            static const uint8_t priority[] = {
                LIGHT_PIN_LOCKED, LIGHT_AUTH_FAILURE, LIGHT_PAIRING_TIMEOUT,
                LIGHT_WAITING, LIGHT_PIN_ENTRY, LIGHT_PAIRING_SUCCESS,
                LIGHT_CREDENTIAL_WRITTEN, LIGHT_SUCCESS, LIGHT_PAIRING, LIGHT_MANAGEMENT,
            };
            for (size_t i = 0; i < sizeof(priority); ++i) {
                const uint8_t event = priority[i];
                bool active;
                mask = light_mask(&steadkey_config.lights[event], now, event_at[event], &active);
                if (active) break;
            }
        } else {
            for (uint8_t event = 0; event < STEADKEY_LIGHT_EVENTS; event++) {
                mask |= light_mask(&steadkey_config.lights[event], now, event_at[event], NULL);
            }
        }
        static const steadkey_light_sequence startup_ble_on = {1, 2, {
            {LIGHT_BLUE, 150, 150}, {LIGHT_BLUE, 150, 0}
        }};
        static const steadkey_light_sequence startup_ble_off = {1, 2, {
            {LIGHT_WHITE, 150, 150}, {LIGHT_WHITE, 150, 0}
        }};
        bool startup_effect_active = false;
        uint8_t startup_mask = light_mask(startup_light_ble ? &startup_ble_on : &startup_ble_off,
                                          now, startup_light_started, &startup_effect_active);
        if (!startup_effect_active) startup_light_started = 0;
        else if (!mask) mask = startup_mask;
    }
    if (radio_light_started) {
        static const steadkey_light_sequence radio_off = {1, 4, {
            {LIGHT_BLUE, 1500, 500}, {LIGHT_BLUE, 300, 500}, {LIGHT_BLUE, 300, 500}, {LIGHT_BLUE, 300, 0}
        }};
        bool radio_effect_active;
        uint8_t radio_mask = light_mask(&radio_off, now, radio_light_started, &radio_effect_active);
        if (radio_effect_active) mask = radio_mask;
        else radio_light_started = 0;
    }
    board_hardware_lights(mask);
}

void board_lights(int64_t now, bool pairing, bool management, bool pin_entry)
{
    light_state.pairing = pairing;
    light_state.management = management;
    light_state.pin_entry = pin_entry;
    render_lights(now);
}

void board_confirmation_indicator(bool waiting, int64_t now)
{
    if (touch_waiting == waiting) return;
    touch_waiting = waiting;
    render_lights(now);
}

void board_lights_tick(int64_t now)
{
    render_lights(now);
}
