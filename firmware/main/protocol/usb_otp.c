#include "usecase/settings.h"
#include "protocol/steadkey_status.h"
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
    steadkey_usb_otp_config wire;
    if (!steadkey_usb_otp_decode_config(payload, !update, &wire)) return;
    steadkey_otp_slot_programming in = {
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
    (void)steadkey_otp_slot_program(index, &in, update);
    mbedtls_platform_zeroize(&in, sizeof(in));
}

static void send_payload(const uint8_t *data, size_t length)
{
    uint8_t encoded[STEADKEY_USB_OTP_PAYLOAD_BYTES];
    const size_t size = steadkey_usb_otp_encode_response(data, length, encoded);
    if (size) steadkey_usb_otp_reports_reply(encoded, size);
    mbedtls_platform_zeroize(encoded, sizeof(encoded));
}

static void dispatch(uint8_t cmd, const uint8_t payload[64])
{
    switch (cmd) {
        case STEADKEY_USB_OTP_CMD_CONFIG1:
        case STEADKEY_USB_OTP_CMD_CONFIG2:
            program(cmd == STEADKEY_USB_OTP_CMD_CONFIG2, payload, false);
            return;
        case STEADKEY_USB_OTP_CMD_UPDATE1:
        case STEADKEY_USB_OTP_CMD_UPDATE2:
            program(cmd == STEADKEY_USB_OTP_CMD_UPDATE2, payload, true);
            return;
        case STEADKEY_USB_OTP_CMD_SWAP:
            (void)steadkey_otp_slot_swap();
            return;
        case STEADKEY_USB_OTP_CMD_DEVICE_SERIAL: {
            const uint32_t serial = usb_device_serial();
            const uint8_t bytes[] = {serial >> 24, serial >> 16, serial >> 8, serial};
            send_payload(bytes, sizeof(bytes));
            return;
        }
        case STEADKEY_USB_OTP_CMD_DEVICE_INFO: {
            uint8_t info[USB_DEVICE_INFO_BYTES];
            const size_t n = usb_device_get_info(info);
            send_payload(info, n);
            return;
        }
        case STEADKEY_USB_OTP_CMD_DEVICE_CONFIG: {
            if (payload[0] <= 63 && steadkey_otp_slot_prepare() &&
                usb_device_write_config(payload, (size_t)payload[0] + 1) == STEADKEY_APDU_SW_OK)
                (void)steadkey_otp_slot_note_device_config();
            return;
        }
        case STEADKEY_USB_OTP_CMD_CHAL_HMAC1:
        case STEADKEY_USB_OTP_CMD_CHAL_HMAC2: {
            const unsigned slot = cmd == STEADKEY_USB_OTP_CMD_CHAL_HMAC2;
            size_t length;
            bool touch;
            if (!steadkey_otp_slot_challenge_policy(slot, steadkey_usb_otp_challenge_length(payload, true), &length, &touch))
                return;
            if (touch) {
                (void)steadkey_usb_otp_presence_begin(platform_time_us(), slot, payload, length);
                return;
            }
            uint8_t digest[20];
            if (steadkey_otp_slot_compute_hmac(slot, payload, length, digest))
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
    steadkey_usb_otp_presence_cancel();
    steadkey_usb_otp_reports_reset();
    steadkey_otp_slot_reset_output();
}

void usb_otp_set_feature(const uint8_t *buffer, uint16_t bufsize)
{
    if (steadkey_device_data_erase_pending() || !usb_bus_mounted()) return;
    const uint8_t *assembled = NULL;
    const steadkey_usb_otp_report_result result = steadkey_usb_otp_reports_receive(buffer, bufsize, &assembled);
    if (result == STEADKEY_USB_OTP_FRAME || result == STEADKEY_USB_OTP_ABORT)
        steadkey_usb_otp_presence_cancel();
    if (result == STEADKEY_USB_OTP_FRAME) {
        const uint16_t expected_crc = steadkey_usb_otp_request_checksum(assembled, STEADKEY_USB_OTP_PAYLOAD_BYTES);
        const uint16_t actual_crc = (uint16_t)(assembled[65] | ((uint16_t)assembled[66] << 8));
        if (actual_crc == expected_crc)
            dispatch(assembled[STEADKEY_USB_OTP_PAYLOAD_BYTES], assembled);
        steadkey_usb_otp_reports_release_command();
    }
}

static uint16_t read_feature(uint8_t *buffer, uint16_t reqlen, bool can_load)
{
    if (!buffer || steadkey_device_data_erase_pending() || reqlen < STEADKEY_USB_OTP_REPORT_BYTES) return 0;
    if (usb_otp_waiting_touch(platform_time_us())) return steadkey_usb_otp_reports_wait(buffer);
    if (steadkey_usb_otp_reports_read_reply(buffer)) return STEADKEY_USB_OTP_REPORT_BYTES;
    uint8_t sequence;
    uint16_t flags;
    if (!steadkey_otp_slot_status(can_load, &sequence, &flags)) return 0;
    return steadkey_usb_otp_encode_status(buffer, sequence, flags);
}

bool usb_otp_waiting_touch(int64_t now)
{
    return !steadkey_device_data_erase_pending() && steadkey_usb_otp_presence_waiting(now);
}

int64_t usb_otp_waiting_started(int64_t now)
{
    return steadkey_device_data_erase_pending() ? 0 : steadkey_usb_otp_presence_started(now);
}

bool usb_otp_notify_touch(int64_t now, int64_t press_started)
{
    steadkey_usb_otp_challenge challenge;
    if (steadkey_device_data_erase_pending() || !steadkey_usb_otp_presence_take(now, press_started, &challenge))
        return false;
    uint8_t digest[20];
    if (steadkey_otp_slot_compute_hmac(challenge.slot, challenge.bytes, challenge.length, digest))
        send_payload(digest, sizeof(digest));
    mbedtls_platform_zeroize(&challenge, sizeof(challenge));
    mbedtls_platform_zeroize(digest, sizeof(digest));
    return true;
}

void usb_otp_poll(int64_t now)
{
    uint8_t scancode;
    const steadkey_otp_output_event event = steadkey_otp_slot_next_output(now, usb_bus_mounted(), &scancode);
    if (event == STEADKEY_OTP_OUTPUT_RESET || (event == STEADKEY_OTP_OUTPUT_KEY &&
        steadkey_usb_keyboard_send(scancode & 0x7f, (scancode & 0x80) != 0) && steadkey_otp_slot_output_sent(now))) {
        steadkey_usb_otp_presence_cancel();
        steadkey_usb_otp_reports_reset();
    }
}

#if defined(STEADKEY_USB_DEVICE) && STEADKEY_USB_DEVICE
static bool feature_control_allowed;
void steadkey_usb_otp_feature_allow_control(bool allowed) { feature_control_allowed = allowed; }

void steadkey_usb_otp_feature_drain(bool attached, bool reset_pending)
{
    while (attached && !reset_pending) {
        const uint8_t *report = steadkey_usb_otp_feature_peek();
        if (!report) return;
        if (steadkey_settings_usb_enabled_apps() & 0x0001) usb_otp_set_feature(report, STEADKEY_USB_OTP_REPORT_BYTES);
        steadkey_usb_otp_feature_release();
    }
}

bool steadkey_usb_otp_status_pending(void) { return status_pending; }

void steadkey_usb_otp_service_status(bool attached, bool reset_pending, bool deferred)
{
    if (!status_pending) return;
    status_pending = false;
    if (steadkey_usb_otp_status_access(attached, reset_pending, deferred, true) == STEADKEY_OTP_STATUS_ALLOWED) {
        uint8_t sequence;
        uint16_t flags;
        (void)steadkey_otp_slot_status(true, &sequence, &flags);
    }
}

uint16_t steadkey_usb_otp_feature_get(uint8_t *buffer, uint16_t capacity,
                                     bool attached, bool reset_pending, bool deferred)
{
    if (!buffer || capacity < STEADKEY_USB_OTP_REPORT_BYTES) return 0;
    const bool can_load = !deferred || feature_control_allowed;
    if (deferred && can_load && !reset_pending) steadkey_usb_otp_feature_drain(attached, reset_pending);
    const steadkey_otp_status_access access = steadkey_usb_otp_status_access(attached, reset_pending, deferred, can_load);
    if (access == STEADKEY_OTP_STATUS_DENIED) return 0;
    if (access == STEADKEY_OTP_STATUS_WAIT ||
        (!can_load && (steadkey_usb_otp_feature_peek() || !usb_otp_is_loaded()))) {
        if (!reset_pending) status_pending = true;
        /* YubiKit samples progSeq before checking WRITE, even when the previous
         * reply's reset is still queued. Never consume a reply or load storage
         * here, and reserve the touch indication for actual presence requests. */
        uint8_t sequence;
        uint16_t flags;
        if (access == STEADKEY_OTP_STATUS_ALLOWED && steadkey_otp_slot_status(false, &sequence, &flags))
            steadkey_usb_otp_encode_status(buffer, sequence, flags);
        else
            memset(buffer, 0, STEADKEY_USB_OTP_REPORT_BYTES);
        return steadkey_usb_otp_reports_busy(buffer);
    }
    return read_feature(buffer, capacity, can_load);
}

void steadkey_usb_otp_feature_set(const uint8_t *buffer, uint16_t length,
                                 bool attached, bool deferred, unsigned reset_epoch)
{
    if (deferred) {
        if (!attached || length != STEADKEY_USB_OTP_REPORT_BYTES) return;
        steadkey_usb_otp_feature_enqueue(buffer, reset_epoch);
    } else if (steadkey_settings_usb_enabled_apps() & 0x0001) {
        usb_otp_set_feature(buffer, length);
    }
}
#endif
