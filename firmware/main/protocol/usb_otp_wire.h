#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum {
    BLUEKEY_USB_OTP_CMD_CONFIG1 = 0x01,
    BLUEKEY_USB_OTP_CMD_CONFIG2 = 0x03,
    BLUEKEY_USB_OTP_CMD_UPDATE1 = 0x04,
    BLUEKEY_USB_OTP_CMD_UPDATE2 = 0x05,
    BLUEKEY_USB_OTP_CMD_SWAP = 0x06,
    BLUEKEY_USB_OTP_CMD_DEVICE_SERIAL = 0x10,
    BLUEKEY_USB_OTP_CMD_DEVICE_INFO = 0x13,
    BLUEKEY_USB_OTP_CMD_DEVICE_CONFIG = 0x14,
    BLUEKEY_USB_OTP_CMD_CHAL_HMAC1 = 0x30,
    BLUEKEY_USB_OTP_CMD_CHAL_HMAC2 = 0x38
};

enum { BLUEKEY_USB_OTP_CONFIG_SCAN_BYTES = 38 };
typedef struct {
    bool erase;
    uint8_t ext_flags, ticket_flags, config_flags;
    const uint8_t *scan_codes, *uid, *key;
    const uint8_t *new_access_code, *current_access_code;
} bluekey_usb_otp_config;

/* Borrowed fields are valid while the complete command payload is retained. */
bool bluekey_usb_otp_decode_config(const uint8_t payload[64], bool allow_erase,
                                  bluekey_usb_otp_config *out);
size_t bluekey_usb_otp_challenge_length(const uint8_t payload[64], bool short_padded);
uint16_t bluekey_usb_otp_request_checksum(const uint8_t *data, size_t length);
uint16_t bluekey_usb_otp_response_checksum(const uint8_t *data, size_t length);

enum { BLUEKEY_USB_OTP_PAYLOAD_BYTES = 64 };
size_t bluekey_usb_otp_encode_response(const uint8_t *data, size_t length, uint8_t out[BLUEKEY_USB_OTP_PAYLOAD_BYTES]);
uint16_t bluekey_usb_otp_encode_status(uint8_t out[8], uint8_t programming_sequence, uint16_t flags);
