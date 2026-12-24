#pragma once
#include "bluekey_errors.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "common/fido_limits.h"

typedef bluekey_result bluekey_ble_frame_result;

typedef struct {
    size_t received, total;
    uint32_t request_id;
    uint8_t fido_command, fido_sequence;
    int64_t fragment_deadline;
    bool cancelled;
    uint8_t incoming[CTAP_LIMIT];
} bluekey_ble_rx;

void bluekey_ble_clear_request(bluekey_ble_rx *l);
void bluekey_ble_invalidate_rx(bluekey_ble_rx *rx, bool executing);
uint8_t bluekey_ble_receive_fido(bluekey_ble_rx *l, const uint8_t *frame, size_t length, bool executing, int64_t now);
bluekey_ble_frame_result bluekey_ble_receive_private(bluekey_ble_rx *l, const uint8_t *frame,
    size_t length, bool busy, int64_t now);

enum { BLUEKEY_BLE_FIDO_VALUE_LIMIT = 244, BLUEKEY_BLE_PRIVATE_VALUE_LIMIT = 495 };

typedef struct {
    size_t offset;
    uint8_t sequence;
} bluekey_ble_tx;

size_t bluekey_private_next_frame(bluekey_ble_tx *tx, uint8_t type, uint32_t request_id,
    const uint8_t *data, size_t length, uint8_t *frame, size_t frame_limit);

/* Build the next ATT value; the link adapter sends it and applies backpressure. */
size_t bluekey_ble_next_frame(bluekey_ble_tx *tx, uint16_t mtu, uint8_t fido_command,
    uint8_t type, uint32_t request_id, const uint8_t *data, size_t length,
    uint8_t frame[BLUEKEY_BLE_PRIVATE_VALUE_LIMIT]);

typedef enum { BLUEKEY_BLE_FRAGMENT_LIVE, BLUEKEY_BLE_FRAGMENT_EXPIRED_PRIVATE,
               BLUEKEY_BLE_FRAGMENT_EXPIRED_FIDO } bluekey_ble_fragment_state;
typedef struct { size_t length; uint32_t request_id; uint8_t fido_command; } bluekey_ble_message;
bluekey_ble_fragment_state bluekey_ble_expire_fragment(bluekey_ble_rx *rx, int64_t now);
bool bluekey_ble_message_ready(const bluekey_ble_rx *rx);
bool bluekey_ble_message_is_ping(const bluekey_ble_rx *rx);
bluekey_ble_message bluekey_ble_copy_message(const bluekey_ble_rx *rx, uint8_t out[CTAP_LIMIT]);
size_t bluekey_ble_reply_value_limit(uint16_t mtu, bool fido);
