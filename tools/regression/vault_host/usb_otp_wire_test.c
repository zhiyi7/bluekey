#include "auth/usb_otp_presence.h"
#include "protocol/usb_otp_wire.h"
#include "protocol/usb_otp_reports.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

void mbedtls_platform_zeroize(void *data, size_t length)
{
    volatile uint8_t *bytes = data;
    while (length--) *bytes++ = 0;
}

int main(void)
{
    uint8_t report[8] = {0};
    const uint8_t *assembled = NULL;
    steadkey_usb_otp_reports_reset();
    report[0] = 17;
    report[7] = 0x80;
    assert(steadkey_usb_otp_reports_receive(report, sizeof(report), &assembled) == STEADKEY_USB_OTP_IGNORED);
    memset(report, 0, sizeof(report));
    report[1] = STEADKEY_USB_OTP_CMD_CHAL_HMAC1;
    report[7] = 0x89;
    assert(steadkey_usb_otp_reports_receive(report, sizeof(report), &assembled) == STEADKEY_USB_OTP_FRAME);
    assert(assembled[64] == STEADKEY_USB_OTP_CMD_CHAL_HMAC1 && assembled[0] == 17);
    for (size_t i = 1; i < 64; ++i) assert(!assembled[i]);
    steadkey_usb_otp_reports_release_command();

    assert(steadkey_usb_otp_reports_receive(report, sizeof(report), &assembled) == STEADKEY_USB_OTP_IGNORED);
    static const uint8_t input[] = "123456789";
    assert(steadkey_usb_otp_response_checksum(input, 9) == 0x906e);
    uint8_t encoded[STEADKEY_USB_OTP_PAYLOAD_BYTES];
    assert(steadkey_usb_otp_encode_response(input, 9, encoded) == 11);
    steadkey_usb_otp_reports_reply(encoded, 11);
    assert(steadkey_usb_otp_reports_read_reply(report) && report[7] == 0x40 && !memcmp(report, input, 7));
    assert(steadkey_usb_otp_reports_read_reply(report) && report[7] == 0x41 &&
           report[0] == '8' && report[1] == '9' && report[2] == 0x6e && report[3] == 0x90);
    assert(steadkey_usb_otp_reports_read_reply(report) && report[7] == 0x40 && !report[0]);
    assert(!steadkey_usb_otp_reports_read_reply(report));
    steadkey_usb_otp_reports_reply(input, 9);
    report[7] = 0x8f;
    assert(steadkey_usb_otp_reports_receive(report, sizeof(report), &assembled) == STEADKEY_USB_OTP_ABORT);
    assert(!steadkey_usb_otp_reports_read_reply(report));
    assert(steadkey_usb_otp_reports_wait(report) == 8 && report[7] == 0x20);
    assert(steadkey_usb_otp_encode_status(report, 4, 0x0506) == 8 &&
           report[1] == 5 && report[2] == 8 && report[4] == 4 && report[5] == 6 && report[6] == 5);

    steadkey_usb_otp_config config;
    uint8_t payload[64] = {0};
    assert(steadkey_usb_otp_decode_config(payload, true, &config) && config.erase);
    assert(config.current_access_code == payload + 52 && !config.new_access_code);
    assert(!steadkey_usb_otp_decode_config(payload, false, &config));
    static const uint8_t new_code[6] = {11, 12, 13, 14, 15, 16};
    static const uint8_t cur_code[6] = {21, 22, 23, 24, 25, 26};
    memcpy(payload + 52, cur_code, sizeof(cur_code));
    assert(steadkey_usb_otp_decode_config(payload, true, &config) && config.erase);
    assert(config.current_access_code == payload + 52 && !memcmp(config.current_access_code, cur_code, sizeof(cur_code)));
    assert(!config.new_access_code);
    assert(!steadkey_usb_otp_decode_config(payload, false, &config));
    payload[0] = 5; payload[16] = 6; payload[22] = 7;
    memcpy(payload + 38, new_code, sizeof(new_code));
    payload[45] = 8; payload[46] = 9; payload[47] = 10;
    const uint16_t crc = steadkey_usb_otp_response_checksum(payload, 50);
    payload[50] = (uint8_t)crc; payload[51] = (uint8_t)(crc >> 8);
    assert(steadkey_usb_otp_decode_config(payload, false, &config) && !config.erase);
    assert(config.scan_codes[0] == 5 && config.uid[0] == 6 && config.key[0] == 7 &&
           config.ext_flags == 8 && config.ticket_flags == 9 && config.config_flags == 10);
    assert(config.new_access_code == payload + 38 && !memcmp(config.new_access_code, new_code, sizeof(new_code)));
    assert(config.current_access_code == payload + 52 && !memcmp(config.current_access_code, cur_code, sizeof(cur_code)));
    memset(payload + 52, 0, sizeof(cur_code));
    assert(steadkey_usb_otp_challenge_length(payload, true) == 52);
    payload[0] ^= 1;
    assert(!steadkey_usb_otp_decode_config(payload, true, &config));

    const uint8_t pending[] = {1, 2, 3};
    steadkey_usb_otp_challenge challenge;
    assert(steadkey_usb_otp_presence_begin(100, 1, pending, sizeof(pending)));
    assert(!steadkey_usb_otp_presence_take(110, 100, &challenge));
    assert(steadkey_usb_otp_presence_take(110, 101, &challenge));
    assert(challenge.slot == 1 && challenge.length == sizeof(pending) && !memcmp(challenge.bytes, pending, sizeof(pending)));
    assert(!steadkey_usb_otp_presence_take(111, 111, &challenge));
    assert(steadkey_usb_otp_presence_begin(200, 0, pending, sizeof(pending)));
    assert(!steadkey_usb_otp_presence_take(15000200, 201, &challenge));
    assert(steadkey_usb_otp_presence_begin(300, 0, pending, sizeof(pending)));
    steadkey_usb_otp_presence_cancel();
    assert(!steadkey_usb_otp_presence_waiting(301));

    puts("PASS OTP feature framing, compatibility vectors and physical presence");
    return 0;
}

int64_t platform_time_us(void) { return 0; }
