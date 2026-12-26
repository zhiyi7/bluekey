#include "hal/board_capabilities.h"
#include "hal/board_hardware.h"
#include <string.h>
enum { BOARD_BOOT_PIN = 0 };


uint8_t board_hardware_default_confirm_pin(void) { return 7; }
uint8_t board_hardware_boot_pin(void) { return BOARD_BOOT_PIN; }
size_t board_hardware_confirm_pins(uint8_t out[STEADKEY_CONFIRM_PIN_CAPACITY])
{
    /* NoLogo SuperMini: GPIO14 is a rear pad. GPIO3 is a strapping
     * pin; BOOT on GPIO0 is separate and isn't a touch channel. */
    static const uint8_t touch_pins[] = {1, 2, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14};
    _Static_assert(sizeof(touch_pins) <= STEADKEY_CONFIRM_PIN_CAPACITY, "Too many confirm pins");
    memcpy(out, touch_pins, sizeof(touch_pins));
    return sizeof(touch_pins);
}
uint8_t board_hardware_light_colors(void) { return (1U << STEADKEY_LIGHT_COLORS) - 1; }

static const steadkey_light_sequence default_lights[STEADKEY_LIGHT_EVENTS] = {
    [LIGHT_PAIRING] = {0, 1, {{LIGHT_BLUE, 150, 150}}},
    [LIGHT_PAIRING_SUCCESS] = {2, 1, {{LIGHT_GREEN, 250, 250}}},
    [LIGHT_PAIRING_TIMEOUT] = {2, 1, {{LIGHT_RED, 250, 250}}},
    [LIGHT_WAITING] = {0, 2, {{LIGHT_GREEN, 500, 100}, {LIGHT_WHITE, 500, 100}}},
    [LIGHT_AUTH_FAILURE] = {2, 1, {{LIGHT_RED, 150, 150}}},
    [LIGHT_CREDENTIAL_WRITTEN] = {2, 1, {{LIGHT_GREEN, 150, 150}}},
    [LIGHT_MANAGEMENT] = {0, 3, {{LIGHT_WHITE, 100, 250}, {LIGHT_WHITE, 100, 250}, {LIGHT_WHITE, 100, 1000}}},
    [LIGHT_SUCCESS] = {2, 1, {{LIGHT_GREEN, 150, 150}}},
    [LIGHT_PIN_LOCKED] = {2, 1, {{LIGHT_RED, 500, 500}}},
    [LIGHT_PIN_ENTRY] = {0, 1, {{LIGHT_WHITE, 1000, 1000}}},
};

const steadkey_light_sequence *board_hardware_default_lights(void) { return default_lights; }

