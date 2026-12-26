#include "protocol/ccid_wire.h"
#include "protocol/ccid_dispatch.h"
#include "protocol/steadkey_status.h"
#include "mbedtls/platform_util.h"

#include <string.h>

enum {
    GET_PARAMETERS = 0x6c, POWER_ON = 0x62, POWER_OFF = 0x63, SLOT_STATUS = 0x65,
    XFR_BLOCK = CCID_CMD_XFR_BLOCK, RESET_PARAMETERS = 0x6d, SET_PARAMETERS = 0x61,
    DATA_BLOCK = 0x80, SLOT_RESPONSE = 0x81, PARAMETERS = 0x82,
    ACTIVE = 0, INACTIVE = 1, MISSING = 2
};

#if defined(STEADKEY_USB_OATH) || defined(STEADKEY_USB_PIV) || defined(STEADKEY_USB_OPENPGP) || \
    defined(STEADKEY_OATH_FIXTURE) || defined(STEADKEY_PIV_FIXTURE) || defined(STEADKEY_OPENPGP_FIXTURE)
static const uint8_t atr[] = {0x3b, 0xf0, 0x11, 0, 0, 0x01, 0xe0};
#else
static const uint8_t atr[] = {0x3b, 0x80, 0x01, 0x81};
#endif
static const uint8_t t1_parameters[] = {0x11, 0x10, 0, 0x4d, 0, 0x20, 0};
static uint8_t response_type(uint8_t command)
{
    switch (command) {
        case POWER_ON: case XFR_BLOCK: return DATA_BLOCK;
        case GET_PARAMETERS: case RESET_PARAMETERS: case SET_PARAMETERS: return PARAMETERS;
        default: return SLOT_RESPONSE;
    }
}

static uint32_t ccid_payload_length(const uint8_t *frame)
{
    return (uint32_t)frame[1] | (uint32_t)frame[2] << 8 | (uint32_t)frame[3] << 16 | (uint32_t)frame[4] << 24;
}

steadkey_ccid_frame_result steadkey_ccid_accept_packet(steadkey_ccid_ingress *rx,
    uint8_t *frame, size_t capacity, const uint8_t *packet, size_t bytes,
    size_t packet_limit, bool transferred)
{
    if (rx->discard)
        return !transferred || bytes < packet_limit ? STEADKEY_CCID_MALFORMED : STEADKEY_CCID_MORE;
    if (!transferred || bytes > packet_limit || bytes > capacity - rx->used) {
        if (rx->used >= CCID_HEADER_BYTES) {
            if (transferred && bytes == packet_limit) {
                rx->discard = true;
                return STEADKEY_CCID_MORE;
            }
            return STEADKEY_CCID_MALFORMED;
        }
        mbedtls_platform_zeroize(frame, rx->used);
        rx->used = 0;
        return STEADKEY_CCID_MORE;
    }
    memcpy(frame + rx->used, packet, bytes);
    rx->used += bytes;
    if (rx->used < CCID_HEADER_BYTES) {
        mbedtls_platform_zeroize(frame, rx->used);
        rx->used = 0;
        return STEADKEY_CCID_MORE;
    }
    const uint32_t length = ccid_payload_length(frame);
    if (length > capacity - CCID_HEADER_BYTES || rx->used > CCID_HEADER_BYTES + length) {
        if (bytes < packet_limit) return STEADKEY_CCID_MALFORMED;
        rx->discard = true;
        return STEADKEY_CCID_MORE;
    }
    if (rx->used == CCID_HEADER_BYTES + length) return STEADKEY_CCID_FRAME;
    return bytes < packet_limit ? STEADKEY_CCID_MALFORMED : STEADKEY_CCID_MORE;
}

/* The abort pair has its own sequence, independent of the interrupted command. */
size_t steadkey_ccid_abort_reply(const uint8_t *input, bool malformed, bool powered,
    int *sequence, uint8_t *output, size_t capacity)
{
    if (capacity < CCID_HEADER_BYTES) return 0;
    const bool match = !malformed && input[0] == 0x72 && !ccid_payload_length(input) &&
        !input[5] && input[6] == *sequence && !input[7] && !input[8] && !input[9];
    if (match) *sequence = -1;
    mbedtls_platform_zeroize(output, capacity);
    output[0] = response_type(input[0]);
    output[5] = input[5];
    output[6] = input[6];
    output[7] = (input[5] ? MISSING : powered ? ACTIVE : INACTIVE) |
                (match ? 0 : STEADKEY_CCID_STATUS_COMMAND_FAILED_FLAG);
    output[8] = input[5] ? STEADKEY_CCID_ERR_INVALID_SLOT : match ? 0 : 0xff; /* CMD_ABORTED */
    if (output[0] == SLOT_RESPONSE && !powered) output[9] = 1;
    return CCID_HEADER_BYTES;
}

size_t steadkey_ccid_time_extension(uint8_t slot, uint8_t sequence, uint8_t *output, size_t capacity)
{
    if (capacity < CCID_HEADER_BYTES) return 0;
    mbedtls_platform_zeroize(output, CCID_HEADER_BYTES);
    output[0] = DATA_BLOCK;
    output[5] = slot;
    output[6] = sequence;
    output[7] = 0x80; /* bmICCStatus=0 (active), bmCommandStatus=2 (time extension) */
    output[8] = 0x01; /* bError=1 (1x BWT) */
    return CCID_HEADER_BYTES;
}

size_t steadkey_ccid_wire_reply(const uint8_t *input, bool malformed, bool *powered,
    uint8_t *output, size_t capacity)
{
    if (capacity < CCID_HEADER_BYTES) return 0;
    const uint8_t command = input[0], slot = input[5], sequence = input[6];
    const uint32_t length = ccid_payload_length(input);
    const uint8_t *payload = NULL;
    uint16_t size = 0;
    uint8_t error = 0; /* No bError while the command succeeds. */
    bool failed = true;
    memset(output, 0, CCID_HEADER_BYTES);

    if (slot != 0) error = STEADKEY_CCID_ERR_INVALID_SLOT;
    else if (malformed) error = STEADKEY_CCID_ERR_INVALID_LENGTH;
    else switch (command) {
        case POWER_ON:
            if (length) { error = STEADKEY_CCID_ERR_INVALID_LENGTH; break; }
            if (input[7] > 3 || input[8] || input[9]) { error = STEADKEY_CCID_ERR_INVALID_POWER_SELECTION; break; }
            *powered = false;
            steadkey_ccid_link_lost();
            *powered = true;
            payload = atr;
            size = sizeof(atr);
            failed = false;
            break;
        case POWER_OFF: case SLOT_STATUS:
            if (length) { error = STEADKEY_CCID_ERR_INVALID_LENGTH; break; }
            if (command == POWER_OFF) {
                *powered = false;
                steadkey_ccid_link_lost();
            }
            failed = false;
            break;
        case GET_PARAMETERS: case RESET_PARAMETERS:
            if (length) { error = STEADKEY_CCID_ERR_INVALID_LENGTH; break; }
            payload = t1_parameters;
            size = sizeof(t1_parameters);
            failed = false;
            break;
        case SET_PARAMETERS:
            if (length != sizeof(t1_parameters)) { error = STEADKEY_CCID_ERR_INVALID_LENGTH; break; }
            if (input[7] != 1 || input[8] || input[9]) { error = 7; break; }
            for (size_t i = 0; i < sizeof(t1_parameters); ++i) {
                if (input[CCID_HEADER_BYTES + i] != t1_parameters[i]) { error = (uint8_t)(10 + i); break; }
            }
            if (error) break;
            payload = t1_parameters;
            size = sizeof(t1_parameters);
            failed = false;
            break;
        case XFR_BLOCK:
            if (!*powered) { error = STEADKEY_CCID_ERR_ICC_MUTE; break; }
            if (length < 4) { error = STEADKEY_CCID_ERR_INVALID_LENGTH; break; }
            if (input[8] || input[9]) { error = STEADKEY_CCID_ERR_INVALID_TRANSFER_LEVEL; break; }
            size = steadkey_ccid_dispatch_apdu(input + CCID_HEADER_BYTES, length, output + CCID_HEADER_BYTES, capacity - CCID_HEADER_BYTES);
            if (!size) {
                if (*powered) error = STEADKEY_CCID_ERR_ICC_MUTE;
                break;
            }
            failed = false;
            break;
        default: error = STEADKEY_CCID_ERR_COMMAND_NOT_SUPPORTED; break;
    }
    /* A USB reset/suspend may have cancelled a deferred OATH confirmation. */
    if (command == XFR_BLOCK && !*powered && !failed) return 0;
    output[0] = response_type(command);
    output[1] = (uint8_t)size;
    output[2] = (uint8_t)(size >> 8);
    output[5] = slot;
    output[6] = sequence;
    output[7] = (slot ? MISSING : *powered ? ACTIVE : INACTIVE) | (failed ? STEADKEY_CCID_STATUS_COMMAND_FAILED_FLAG : 0);
    output[8] = error;
    if (output[0] == PARAMETERS && !failed) output[9] = 1;
    if (output[0] == SLOT_RESPONSE && !*powered) output[9] = 1;
    if (size > capacity - CCID_HEADER_BYTES) return 0;
    if (payload) memcpy(output + CCID_HEADER_BYTES, payload, size);
    return size + CCID_HEADER_BYTES;
}
