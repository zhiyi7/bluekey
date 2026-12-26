#include "hal/board_capabilities.h"
#include "hal/board_hardware.h"
#include <string.h>

/* This host target simulates the C3 settings layout, without a device SDK. */
uint8_t board_hardware_default_confirm_pin(void) { return UINT8_MAX; }
uint8_t board_hardware_boot_pin(void) { return 9; }
size_t board_hardware_confirm_pins(uint8_t out[STEADKEY_CONFIRM_PIN_CAPACITY])
{
    static const uint8_t pins[] = {0, 6, 7, 10};
    memcpy(out, pins, sizeof(pins));
    return sizeof(pins);
}
uint8_t board_hardware_light_colors(void) { return (1U << STEADKEY_LIGHT_COLORS) - 1; }
const steadkey_light_sequence *board_hardware_default_lights(void)
{
    static const steadkey_light_sequence lights[STEADKEY_LIGHT_EVENTS];
    return lights;
}

#include "host_gpio.h"
#include <stdlib.h>

static bool boot_down;
static bool exclusive_lights;
static uint8_t light_mask;

void board_hardware_init(void)
{
    boot_down = false;
    exclusive_lights = false;
    light_mask = 0;
}

bool virtual_button_level_pressed(uint8_t pin)
{
    if (pin == board_hardware_boot_pin()) return boot_down;
    if (pin == 0 || pin == 6 || pin == 7 || pin == 10) return false;
    abort();
}

bool board_hardware_lights_exclusive(void) { return exclusive_lights; }

void board_hardware_lights(uint8_t mask)
{
    if ((mask & ~board_hardware_light_colors()) ||
        (exclusive_lights && (mask & (mask - 1)))) abort();
    light_mask = mask;
}

void host_gpio_set_boot(bool pressed) { boot_down = pressed; }
bool host_gpio_boot_pressed(void) { return boot_down; }
void host_gpio_set_exclusive_lights(bool exclusive) { exclusive_lights = exclusive; }
uint8_t host_gpio_light_mask(void) { return light_mask; }
