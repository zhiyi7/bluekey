#pragma once
#include "steadkey_errors.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "common/fido_limits.h"

typedef steadkey_result steadkey_ble_frame_result;

typedef struct {
    size_t received, total;
    uint32_t request_id;
    uint8_t fido_command, fido_sequence;
    int64_t fragment_deadline;
    bool cancelled;
    uint8_t incoming[CTAP_LIMIT];
} steadkey_ble_rx;

void steadkey_ble_clear_request(steadkey_ble_rx *l);
void steadkey_ble_invalidate_rx(steadkey_ble_rx *rx, bool executing);
uint8_t steadkey_ble_receive_fido(steadkey_ble_rx *l, const uint8_t *frame, size_t length, bool executing, int64_t now);
steadkey_ble_frame_result steadkey_ble_receive_private(steadkey_ble_rx *l, const uint8_t *frame,
    size_t length, bool busy, int64_t now);

enum { STEADKEY_BLE_FIDO_VALUE_LIMIT = 244, STEADKEY_BLE_PRIVATE_VALUE_LIMIT = 495 };

typedef struct {
    size_t offset;
    uint8_t sequence;
} steadkey_ble_tx;

size_t steadkey_private_next_frame(steadkey_ble_tx *tx, uint8_t type, uint32_t request_id,
    const uint8_t *data, size_t length, uint8_t *frame, size_t frame_limit);

/* Build the next ATT value; the link adapter sends it and applies backpressure. */
size_t steadkey_ble_next_frame(steadkey_ble_tx *tx, uint16_t mtu, uint8_t fido_command,
    uint8_t type, uint32_t request_id, const uint8_t *data, size_t length,
    uint8_t frame[STEADKEY_BLE_PRIVATE_VALUE_LIMIT]);

typedef enum { STEADKEY_BLE_FRAGMENT_LIVE, STEADKEY_BLE_FRAGMENT_EXPIRED_PRIVATE,
               STEADKEY_BLE_FRAGMENT_EXPIRED_FIDO } steadkey_ble_fragment_state;
typedef struct { size_t length; uint32_t request_id; uint8_t fido_command; } steadkey_ble_message;
steadkey_ble_fragment_state steadkey_ble_expire_fragment(steadkey_ble_rx *rx, int64_t now);
bool steadkey_ble_message_ready(const steadkey_ble_rx *rx);
bool steadkey_ble_message_is_ping(const steadkey_ble_rx *rx);
steadkey_ble_message steadkey_ble_copy_message(const steadkey_ble_rx *rx, uint8_t out[CTAP_LIMIT]);
size_t steadkey_ble_reply_value_limit(uint16_t mtu, bool fido);
