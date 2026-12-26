#include "ble_frames.h"
#include "protocol/steadkey_status.h"
#include "private_carrier.generated.h"
#include "mbedtls/platform_util.h"
#include <string.h>

enum { REQUEST = 1, CANCEL = 2, KEEPALIVE = 4, FIDO_KEEPALIVE = 0x82, FIDO_PING = 0x81, FIDO_MSG = 0x83, FIDO_CANCEL = 0xbe,
       HEADER = STEADKEY_PRIVATE_FRAME_HEADER_BYTES };

_Static_assert(STEADKEY_PRIVATE_MAX_RECORD_BYTES <= CTAP_LIMIT, "BLE receive buffer too small");

void steadkey_ble_clear_request(steadkey_ble_rx *l)
{
    mbedtls_platform_zeroize(l->incoming, l->received);
    l->received = l->total = 0;
    l->request_id = 0;
    l->fido_command = l->fido_sequence = 0;
    l->fragment_deadline = 0;
    l->cancelled = false;
}

void steadkey_ble_invalidate_rx(steadkey_ble_rx *rx, bool executing)
{
    if (executing) rx->cancelled = true;
    else steadkey_ble_clear_request(rx);
}

static uint16_t read16(const uint8_t *p)
{
    return ((uint16_t)p[0] << 8) | p[1];
}

static uint32_t read32(const uint8_t *p)
{
    return ((uint32_t)read16(p) << 16) | read16(p + 2);
}

uint8_t steadkey_ble_receive_fido(steadkey_ble_rx *l, const uint8_t *frame, size_t length, bool executing, int64_t now)
{
    if (!length || length > STEADKEY_BLE_FIDO_VALUE_LIMIT) return STEADKEY_FIDO_TRANSPORT_ERR_INVALID_LENGTH;
    bool initial = (frame[0] & 0x80) != 0;
    /* The worker may still be servicing another link when the next write arrives. */
    if (steadkey_ble_expire_fragment(l, now) == STEADKEY_BLE_FRAGMENT_EXPIRED_FIDO && !initial)
        return STEADKEY_FIDO_TRANSPORT_ERR_MESSAGE_TIMEOUT;
    if (initial && frame[0] == FIDO_CANCEL) {
        if (length != 3 || read16(frame + 1)) return STEADKEY_FIDO_TRANSPORT_ERR_INVALID_LENGTH;
        if (l->fido_command == FIDO_MSG && l->received == l->total) l->cancelled = true;
        else if (l->fido_command == FIDO_MSG) steadkey_ble_clear_request(l);
        return 0;
    }
    if (executing || l->request_id ||
        (l->fido_command && (l->received == l->total || initial))) return STEADKEY_FIDO_TRANSPORT_ERR_CHANNEL_BUSY;
    size_t header = initial ? 3 : 1;
    if (length < header) return STEADKEY_FIDO_TRANSPORT_ERR_INVALID_LENGTH;
    size_t part = length - header;
    if (initial) {
        if (frame[0] != FIDO_PING && frame[0] != FIDO_MSG) return STEADKEY_FIDO_TRANSPORT_ERR_INVALID_COMMAND;
        size_t size = read16(frame + 1);
        if (size > CTAP_LIMIT || part > size || (!size && frame[0] == FIDO_MSG)) return STEADKEY_FIDO_TRANSPORT_ERR_INVALID_LENGTH;
        steadkey_ble_clear_request(l);
        l->fido_command = frame[0];
        l->total = size;
    } else if (!l->fido_command || frame[0] != l->fido_sequence || !part ||
               l->received > l->total || part > l->total - l->received) {
        steadkey_ble_clear_request(l);
        return STEADKEY_FIDO_TRANSPORT_ERR_INVALID_SEQUENCE;
    } else {
        l->fido_sequence++;
    }
    memcpy(l->incoming + l->received, frame + header, part);
    l->received += part;
    l->fragment_deadline = l->received == l->total ? 0 : now + 3000000;
    return 0;
}

steadkey_ble_frame_result steadkey_ble_receive_private(steadkey_ble_rx *l, const uint8_t *frame,
    size_t length, bool busy, int64_t now)
{
    if (length < HEADER || length > STEADKEY_BLE_PRIVATE_VALUE_LIMIT) return STEADKEY_ERR_BLE_PRIVATE_FRAME_INVALID;
    if (!l->fido_command) steadkey_ble_expire_fragment(l, now);
    steadkey_ble_frame_result result = STEADKEY_ERR_BLE_PRIVATE_FRAME_INVALID;
    uint32_t id = read32(frame + 1);
    size_t size = read16(frame + 5), offset = read16(frame + 7), part = length - HEADER;
    if (frame[0] == CANCEL && !size && !offset && !part && id) {
        if (id == l->request_id) {
            steadkey_ble_invalidate_rx(l, busy);
        }
        result = STEADKEY_OK;
    } else if (frame[0] == REQUEST && (busy || l->fido_command ||
               (l->request_id && (l->request_id != id || l->received == l->total)))) {
        result = STEADKEY_ERR_BLE_PRIVATE_FRAME_BUSY;
    } else if (frame[0] == REQUEST && id && size <= STEADKEY_PRIVATE_MAX_RECORD_BYTES && offset <= size &&
               part && part <= size - offset && !busy) {
        if (!offset) {
            steadkey_ble_clear_request(l);
            l->request_id = id;
            l->total = size;
        }
        if (id == l->request_id && size == l->total && offset == l->received) {
            memcpy(l->incoming + l->received, frame + HEADER, part);
            l->received += part;
            l->fragment_deadline = l->received == l->total ? 0 : now + 3000000;
            result = STEADKEY_OK;
        }
    }
    return result;
}

size_t steadkey_private_next_frame(steadkey_ble_tx *tx, uint8_t type, uint32_t request_id,
    const uint8_t *data, size_t length, uint8_t *frame, size_t frame_limit)
{
    if (length > CTAP_LIMIT || tx->offset >= length || frame_limit <= HEADER) return 0;
    const size_t offset = tx->offset;
    frame[0] = type;
    frame[1] = request_id >> 24;
    frame[2] = request_id >> 16;
    frame[3] = request_id >> 8;
    frame[4] = request_id;
    frame[5] = length >> 8;
    frame[6] = length;
    frame[7] = offset >> 8;
    frame[8] = offset;
    const size_t capacity = frame_limit - HEADER;
    const size_t part = length - offset < capacity ? length - offset : capacity;
    memcpy(frame + HEADER, data + offset, part);
    tx->offset += part;
    return HEADER + part;
}

size_t steadkey_ble_next_frame(steadkey_ble_tx *tx, uint16_t mtu, uint8_t fido_command,
    uint8_t type, uint32_t request_id, const uint8_t *data, size_t length,
    uint8_t frame[STEADKEY_BLE_PRIVATE_VALUE_LIMIT])
{
    if (length > CTAP_LIMIT || tx->offset > length || mtu <= HEADER + 3) return 0;
    const size_t offset = tx->offset;
    const size_t value_limit = fido_command ? STEADKEY_BLE_FIDO_VALUE_LIMIT : STEADKEY_BLE_PRIVATE_VALUE_LIMIT;
    const size_t att_capacity = mtu - 3;
    const size_t frame_limit = att_capacity < value_limit ? att_capacity : value_limit;
    if (!fido_command)
        return steadkey_private_next_frame(tx, type, request_id, data, length, frame, frame_limit);
    size_t header;
    if (!offset) {
        header = 3;
        frame[0] = type == KEEPALIVE ? FIDO_KEEPALIVE : fido_command;
        frame[1] = length >> 8;
        frame[2] = length;
    } else {
        header = 1;
        frame[0] = tx->sequence++;
    }
    const size_t capacity = frame_limit - header;
    const size_t part = length - offset < capacity ? length - offset : capacity;
    if (part) memcpy(frame + header, data + offset, part);
    tx->offset += part;
    return header + part;
}

steadkey_ble_fragment_state steadkey_ble_expire_fragment(steadkey_ble_rx *rx, int64_t now)
{
    if (!rx->fragment_deadline || now < rx->fragment_deadline) return STEADKEY_BLE_FRAGMENT_LIVE;
    const steadkey_ble_fragment_state expired = rx->fido_command ? STEADKEY_BLE_FRAGMENT_EXPIRED_FIDO :
                                                      STEADKEY_BLE_FRAGMENT_EXPIRED_PRIVATE;
    steadkey_ble_clear_request(rx);
    return expired;
}

bool steadkey_ble_message_ready(const steadkey_ble_rx *rx)
{
    return (rx->request_id || rx->fido_command) && rx->received == rx->total;
}

bool steadkey_ble_message_is_ping(const steadkey_ble_rx *rx) { return rx->fido_command == FIDO_PING; }

steadkey_ble_message steadkey_ble_copy_message(const steadkey_ble_rx *rx, uint8_t out[CTAP_LIMIT])
{
    memcpy(out, rx->incoming, rx->total);
    return (steadkey_ble_message){.length = rx->total, .request_id = rx->request_id,
                                .fido_command = rx->fido_command};
}

size_t steadkey_ble_reply_value_limit(uint16_t mtu, bool fido)
{
    const size_t cap = fido ? STEADKEY_BLE_FIDO_VALUE_LIMIT : STEADKEY_BLE_PRIVATE_VALUE_LIMIT;
    const size_t payload = mtu < 23 ? 20 : (size_t)mtu - 3;
    return payload < cap ? payload : cap;
}
