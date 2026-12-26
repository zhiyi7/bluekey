#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    unsigned slot;
    size_t length;
    uint8_t bytes[64];
} steadkey_usb_otp_challenge;

bool steadkey_usb_otp_presence_begin(int64_t now, unsigned slot, const uint8_t *bytes, size_t length);
void steadkey_usb_otp_presence_cancel(void);
int64_t steadkey_usb_otp_presence_started(int64_t now);
bool steadkey_usb_otp_presence_waiting(int64_t now);
bool steadkey_usb_otp_presence_take(int64_t now, int64_t press_started, steadkey_usb_otp_challenge *out);

typedef enum {
    STEADKEY_OTP_STATUS_DENIED, STEADKEY_OTP_STATUS_WAIT, STEADKEY_OTP_STATUS_ALLOWED
} steadkey_otp_status_access;
steadkey_otp_status_access steadkey_usb_otp_status_access(bool attached, bool reset_pending,
    bool deferred, bool can_load);
