#pragma once
#include <stdbool.h>
#include <stdint.h>

/* Test-only controls for the native board implementation. */
void host_gpio_set_boot(bool pressed);
bool host_gpio_boot_pressed(void);
void host_gpio_set_exclusive_lights(bool exclusive);
uint8_t host_gpio_light_mask(void);
