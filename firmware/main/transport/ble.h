#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum {
    BLUEKEY_BLE_TX_OK = 0,
    BLUEKEY_BLE_TX_BUSY = 1,
    BLUEKEY_BLE_TX_ERROR = -1,
};

/* Raw ATT values. No GATT service, command or session interpretation. */
int bluekey_ble_notify(uint16_t connection, uint16_t attribute, const void *data, size_t length);
uint16_t bluekey_ble_mtu(uint16_t connection);
bool bluekey_ble_send_frame(uint16_t connection, uint32_t generation, bool fido,
                            const uint8_t *frame, size_t frame_size, bool retry, uint32_t *backpressure);
