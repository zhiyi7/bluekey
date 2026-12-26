#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum { STEADKEY_USB_OTP_REPORT_BYTES = 8 };
typedef enum { STEADKEY_USB_OTP_IGNORED, STEADKEY_USB_OTP_FRAME, STEADKEY_USB_OTP_ABORT } steadkey_usb_otp_report_result;
void steadkey_usb_otp_reports_reset(void);
steadkey_usb_otp_report_result steadkey_usb_otp_reports_receive(const uint8_t *data, size_t length,
    const uint8_t **assembled);
void steadkey_usb_otp_reports_release_command(void);
void steadkey_usb_otp_reports_reply(const uint8_t *data, size_t length);
bool steadkey_usb_otp_reports_read_reply(uint8_t buffer[STEADKEY_USB_OTP_REPORT_BYTES]);
uint16_t steadkey_usb_otp_reports_wait(uint8_t buffer[STEADKEY_USB_OTP_REPORT_BYTES]);
uint16_t steadkey_usb_otp_reports_busy(uint8_t buffer[STEADKEY_USB_OTP_REPORT_BYTES]);


/* Deferred Feature reports live on the bus epoch, separately from OTP command framing. */
void steadkey_usb_otp_feature_enqueue(const uint8_t report[STEADKEY_USB_OTP_REPORT_BYTES], unsigned epoch);
const uint8_t *steadkey_usb_otp_feature_peek(void);
void steadkey_usb_otp_feature_release(void);
void steadkey_usb_otp_feature_discard_before(unsigned epoch);
