#pragma once

#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint16_t connection;
    uint32_t generation;
    uint8_t peer[7];
    uint8_t carrier;
    size_t record_limit;
} steadkey_private_link;

enum { STEADKEY_PRIVATE_CARRIER_BLE = 1, STEADKEY_PRIVATE_CARRIER_USB = 2 };
