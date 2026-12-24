#pragma once

#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint16_t connection;
    uint32_t generation;
    uint8_t peer[7];
    uint8_t carrier;
    size_t record_limit;
} bluekey_private_link;

enum { BLUEKEY_PRIVATE_CARRIER_BLE = 1, BLUEKEY_PRIVATE_CARRIER_USB = 2 };
