#pragma once

#include <stdint.h>

#define BLUEKEY_CONFIRM_PIN_CAPACITY 14
#define BLUEKEY_LIGHT_EVENTS 10
#define BLUEKEY_LIGHT_COLORS 5
#define BLUEKEY_LIGHT_STEPS 8

typedef struct {
    uint8_t color;
    uint16_t on_ms, off_ms;
} bluekey_light_step;

typedef struct {
    uint8_t repeats, count;
    bluekey_light_step steps[BLUEKEY_LIGHT_STEPS];
} bluekey_light_sequence;

enum { LIGHT_ORANGE, LIGHT_WHITE, LIGHT_RED, LIGHT_GREEN, LIGHT_BLUE };
enum { LIGHT_PAIRING, LIGHT_PAIRING_SUCCESS, LIGHT_PAIRING_TIMEOUT, LIGHT_WAITING,
       LIGHT_AUTH_FAILURE, LIGHT_CREDENTIAL_WRITTEN, LIGHT_MANAGEMENT, LIGHT_SUCCESS,
       LIGHT_PIN_LOCKED, LIGHT_PIN_ENTRY };
