#include "usb_otp_wire.h"
#include <string.h>

uint16_t steadkey_usb_otp_request_checksum(const uint8_t *data, size_t length)
{
    uint16_t crc = 0xffff;
    for (size_t i = 0; i < length; i++) {
        crc ^= data[i];
        for (int b = 0; b < 8; b++) {
            uint16_t lsb = crc & 1;
            crc >>= 1;
            if (lsb) crc ^= 0x8408;
        }
    }
    return crc;
}

bool steadkey_usb_otp_decode_config(const uint8_t payload[64], bool allow_erase,
                                  steadkey_usb_otp_config *out)
{
    if (allow_erase) {
        bool zero = true;
        for (size_t i = 0; i < 52 && zero; ++i) zero = payload[i] == 0;
        if (zero) {
            /* The current code follows the CRC-covered configuration even on delete. */
            *out = (steadkey_usb_otp_config){.erase = true, .current_access_code = payload + 52};
            return true;
        }
    }
    if (steadkey_usb_otp_request_checksum(payload, 52) != 0xf0b8) return false;
    /* Layout: fixed[16], uid[6], key[16], access code[6], length,
     * ext/ticket/config flags, reserved[2], and CRC[2]. */
    *out = (steadkey_usb_otp_config){
        .ext_flags = payload[45], .ticket_flags = payload[46], .config_flags = payload[47],
        .scan_codes = payload, .uid = payload + 16, .key = payload + 22,
        .new_access_code = payload + 38, .current_access_code = payload + 52
    };
    return true;
}

size_t steadkey_usb_otp_challenge_length(const uint8_t payload[64], bool short_padded)
{
    size_t length = 64;
    if (short_padded) {
        const uint8_t pad = payload[63];
        while (length && payload[length - 1] == pad) length--;
    }
    return length;
}

uint16_t steadkey_usb_otp_response_checksum(const uint8_t *data, size_t length)
{
    return (uint16_t)~steadkey_usb_otp_request_checksum(data, length);
}

size_t steadkey_usb_otp_encode_response(const uint8_t *data, size_t length, uint8_t out[STEADKEY_USB_OTP_PAYLOAD_BYTES])
{
    if (length > STEADKEY_USB_OTP_PAYLOAD_BYTES - 2) return 0;
    memcpy(out, data, length);
    const uint16_t crc = steadkey_usb_otp_response_checksum(data, length);
    out[length] = (uint8_t)crc;
    out[length + 1] = (uint8_t)(crc >> 8);
    return length + 2;
}

uint16_t steadkey_usb_otp_encode_status(uint8_t out[8], uint8_t programming_sequence, uint16_t flags)
{
    memset(out, 0, 8);
    out[1] = 5;
    out[2] = 8;
    out[4] = programming_sequence;
    out[5] = (uint8_t)flags;
    out[6] = (uint8_t)(flags >> 8);
    return 8;
}
