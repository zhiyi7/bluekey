#include "usecase/settings.h"
#include "protocol/bluekey_status.h"
#include "usecase/device_reset.h"
#include "protocol/usb_otp.h"
#include "hal/board_capabilities.h"
#include "auth/usb_otp_presence.h"
#include "protocol/usb_otp_wire.h"
#include "usecase/otp_slot.h"
#include "protocol/usb_otp_reports.h"
#include "protocol/usb_keyboard.h"
#include "transport/usb.h"
#include "hal/platform_runtime.h"
#include "protocol/usb_device.h"
#include "mbedtls/platform_util.h"
#include <string.h>

static bool status_pending; /* Only the USB task accesses this flag. */

static void program(unsigned index, const uint8_t payload[64], bool update)
{
    bluekey_usb_otp_config wire;
    if (!bluekey_usb_otp_decode_config(payload, !update, &wire)) return;
    bluekey_otp_slot_programming in = {
        .erase = wire.erase, .ticket_flags = wire.ticket_flags,
        .config_flags = wire.config_flags, .extended_flags = wire.ext_flags
    };
    memcpy(in.current_access_code, wire.current_access_code, sizeof(in.current_access_code));
    if (!wire.erase) memcpy(in.new_access_code, wire.new_access_code, sizeof(in.new_access_code));
    if (!wire.erase && !update) {
        memcpy(in.scan_codes, wire.scan_codes, sizeof(in.scan_codes));
        memcpy(in.hmac_key, wire.key, 16);
        memcpy(in.hmac_key + 16, wire.uid, 4);
    }
    (void)bluekey_otp_slot_program(index, &in, update);
    mbedtls_platform_zeroize(&in, sizeof(in));
}

static void send_payload(const uint8_t *data, size_t length)
{
    uint8_t encoded[BLUEKEY_USB_OTP_PAYLOAD_BYTES];
    const size_t size = bluekey_usb_otp_encode_response(data, length, encoded);
    if (size) bluekey_usb_otp_reports_reply(encoded, size);
    mbedtls_platform_zeroize(encoded, sizeof(encoded));
}

static void dispatch(uint8_t cmd, const uint8_t payload[64])
{
    switch (cmd) {
        case BLUEKEY_USB_OTP_CMD_CONFIG1:
        case BLUEKEY_USB_OTP_CMD_CONFIG2:
            program(cmd == BLUEKEY_USB_OTP_CMD_CONFIG2, payload, false);
            return;
        case BLUEKEY_USB_OTP_CMD_UPDATE1:
        case BLUEKEY_USB_OTP_CMD_UPDATE2:
            program(cmd == BLUEKEY_USB_OTP_CMD_UPDATE2, payload, true);
            return;
        case BLUEKEY_USB_OTP_CMD_SWAP:
            (void)bluekey_otp_slot_swap();
            return;
        case BLUEKEY_USB_OTP_CMD_DEVICE_SERIAL: {
            const uint32_t serial = usb_device_serial();
            const uint8_t bytes[] = {serial >> 24, serial >> 16, serial >> 8, serial};
            send_payload(bytes, sizeof(bytes));
            return;
        }
        case BLUEKEY_USB_OTP_CMD_DEVICE_INFO: {
            uint8_t info[USB_DEVICE_INFO_BYTES];
            const size_t n = usb_device_get_info(info);
            send_payload(info, n);
            return;
        }
        case BLUEKEY_USB_OTP_CMD_DEVICE_CONFIG: {
            if (payload[0] <= 63 && bluekey_otp_slot_prepare() &&
                usb_device_write_config(payload, (size_t)payload[0] + 1) == BLUEKEY_APDU_SW_OK)
                (void)bluekey_otp_slot_note_device_config();
            return;
        }
        case BLUEKEY_USB_OTP_CMD_CHAL_HMAC1:
        case BLUEKEY_USB_OTP_CMD_CHAL_HMAC2: {
            const unsigned slot = cmd == BLUEKEY_USB_OTP_CMD_CHAL_HMAC2;
            size_t length;
            bool touch;
            if (!bluekey_otp_slot_challenge_policy(slot, bluekey_usb_otp_challenge_length(payload, true), &length, &touch))
                return;
            if (touch) {
                (void)bluekey_usb_otp_presence_begin(platform_time_us(), slot, payload, length);
                return;
            }
            uint8_t digest[20];
            if (bluekey_otp_slot_compute_hmac(slot, payload, length, digest))
                send_payload(digest, sizeof(digest));
            mbedtls_platform_zeroize(digest, sizeof(digest));
            return;
        }
        default:
            return;
    }
}

void usb_otp_reset_session(void)
{
    status_pending = false;
    bluekey_usb_otp_presence_cancel();
    bluekey_usb_otp_reports_reset();
    bluekey_otp_slot_reset_output();
}

void usb_otp_set_feature(const uint8_t *buffer, uint16_t bufsize)
{
    if (bluekey_device_data_erase_pending() || !usb_bus_mounted()) return;
    const uint8_t *assembled = NULL;
    const bluekey_usb_otp_report_result result = bluekey_usb_otp_reports_receive(buffer, bufsize, &assembled);
    if (result == BLUEKEY_USB_OTP_FRAME || result == BLUEKEY_USB_OTP_ABORT)
        bluekey_usb_otp_presence_cancel();
    if (result == BLUEKEY_USB_OTP_FRAME) {
        const uint16_t expected_crc = bluekey_usb_otp_request_checksum(assembled, BLUEKEY_USB_OTP_PAYLOAD_BYTES);
        const uint16_t actual_crc = (uint16_t)(assembled[65] | ((uint16_t)assembled[66] << 8));
        if (actual_crc == expected_crc)
            dispatch(assembled[BLUEKEY_USB_OTP_PAYLOAD_BYTES], assembled);
        bluekey_usb_otp_reports_release_command();
    }
}

static uint16_t read_feature(uint8_t *buffer, uint16_t reqlen, bool can_load)
{
    if (!buffer || bluekey_device_data_erase_pending() || reqlen < BLUEKEY_USB_OTP_REPORT_BYTES) return 0;
    if (usb_otp_waiting_touch(platform_time_us())) return bluekey_usb_otp_reports_wait(buffer);
    if (bluekey_usb_otp_reports_read_reply(buffer)) return BLUEKEY_USB_OTP_REPORT_BYTES;
    uint8_t sequence;
    uint16_t flags;
    if (!bluekey_otp_slot_status(can_load, &sequence, &flags)) return 0;
    return bluekey_usb_otp_encode_status(buffer, sequence, flags);
}

bool usb_otp_waiting_touch(int64_t now)
{
    return !bluekey_device_data_erase_pending() && bluekey_usb_otp_presence_waiting(now);
}

int64_t usb_otp_waiting_started(int64_t now)
{
    return bluekey_device_data_erase_pending() ? 0 : bluekey_usb_otp_presence_started(now);
}

bool usb_otp_notify_touch(int64_t now, int64_t press_started)
{
    bluekey_usb_otp_challenge challenge;
    if (bluekey_device_data_erase_pending() || !bluekey_usb_otp_presence_take(now, press_started, &challenge))
        return false;
    uint8_t digest[20];
    if (bluekey_otp_slot_compute_hmac(challenge.slot, challenge.bytes, challenge.length, digest))
        send_payload(digest, sizeof(digest));
    mbedtls_platform_zeroize(&challenge, sizeof(challenge));
    mbedtls_platform_zeroize(digest, sizeof(digest));
    return true;
}

void usb_otp_poll(int64_t now)
{
    uint8_t scancode;
    const bluekey_otp_output_event event = bluekey_otp_slot_next_output(now, usb_bus_mounted(), &scancode);
    if (event == BLUEKEY_OTP_OUTPUT_RESET || (event == BLUEKEY_OTP_OUTPUT_KEY &&
        bluekey_usb_keyboard_send(scancode & 0x7f, (scancode & 0x80) != 0) && bluekey_otp_slot_output_sent(now))) {
        bluekey_usb_otp_presence_cancel();
        bluekey_usb_otp_reports_reset();
    }
}

#if defined(BLUEKEY_USB_DEVICE) && BLUEKEY_USB_DEVICE
static bool feature_control_allowed;
void bluekey_usb_otp_feature_allow_control(bool allowed) { feature_control_allowed = allowed; }

void bluekey_usb_otp_feature_drain(bool attached, bool reset_pending)
{
    while (attached && !reset_pending) {
        const uint8_t *report = bluekey_usb_otp_feature_peek();
        if (!report) return;
        if (bluekey_settings_usb_enabled_apps() & 0x0001) usb_otp_set_feature(report, BLUEKEY_USB_OTP_REPORT_BYTES);
        bluekey_usb_otp_feature_release();
    }
}

bool bluekey_usb_otp_status_pending(void) { return status_pending; }

void bluekey_usb_otp_service_status(bool attached, bool reset_pending, bool deferred)
{
    if (!status_pending) return;
    status_pending = false;
    if (bluekey_usb_otp_status_access(attached, reset_pending, deferred, true) == BLUEKEY_OTP_STATUS_ALLOWED) {
        uint8_t sequence;
        uint16_t flags;
        (void)bluekey_otp_slot_status(true, &sequence, &flags);
    }
}

uint16_t bluekey_usb_otp_feature_get(uint8_t *buffer, uint16_t capacity,
                                     bool attached, bool reset_pending, bool deferred)
{
    if (!buffer || capacity < BLUEKEY_USB_OTP_REPORT_BYTES) return 0;
    const bool can_load = !deferred || feature_control_allowed;
    if (deferred && can_load && !reset_pending) bluekey_usb_otp_feature_drain(attached, reset_pending);
    const bluekey_otp_status_access access = bluekey_usb_otp_status_access(attached, reset_pending, deferred, can_load);
    if (access == BLUEKEY_OTP_STATUS_DENIED) return 0;
    if (access == BLUEKEY_OTP_STATUS_WAIT ||
        (!can_load && (bluekey_usb_otp_feature_peek() || !usb_otp_is_loaded()))) {
        if (!reset_pending) status_pending = true;
        /* YubiKit samples progSeq before checking WRITE, even when the previous
         * reply's reset is still queued. Never consume a reply or load storage
         * here, and reserve the touch indication for actual presence requests. */
        uint8_t sequence;
        uint16_t flags;
        if (access == BLUEKEY_OTP_STATUS_ALLOWED && bluekey_otp_slot_status(false, &sequence, &flags))
            bluekey_usb_otp_encode_status(buffer, sequence, flags);
        else
            memset(buffer, 0, BLUEKEY_USB_OTP_REPORT_BYTES);
        return bluekey_usb_otp_reports_busy(buffer);
    }
    return read_feature(buffer, capacity, can_load);
}

void bluekey_usb_otp_feature_set(const uint8_t *buffer, uint16_t length,
                                 bool attached, bool deferred, unsigned reset_epoch)
{
    if (deferred) {
        if (!attached || length != BLUEKEY_USB_OTP_REPORT_BYTES) return;
        bluekey_usb_otp_feature_enqueue(buffer, reset_epoch);
    } else if (bluekey_settings_usb_enabled_apps() & 0x0001) {
        usb_otp_set_feature(buffer, length);
    }
}
#endif
