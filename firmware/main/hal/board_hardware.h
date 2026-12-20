#pragma once

#include <stdbool.h>
#include <stdint.h>

void board_hardware_init(void);
void board_hardware_lights(uint8_t mask);

/* A single emitter must keep the winning sequence, including its off intervals. */
bool board_hardware_lights_exclusive(void);
