#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    unsigned slot;
    size_t length;
    uint8_t bytes[64];
} bluekey_usb_otp_challenge;

bool bluekey_usb_otp_presence_begin(int64_t now, unsigned slot, const uint8_t *bytes, size_t length);
void bluekey_usb_otp_presence_cancel(void);
int64_t bluekey_usb_otp_presence_started(int64_t now);
bool bluekey_usb_otp_presence_waiting(int64_t now);
bool bluekey_usb_otp_presence_take(int64_t now, int64_t press_started, bluekey_usb_otp_challenge *out);

typedef enum {
    BLUEKEY_OTP_STATUS_DENIED, BLUEKEY_OTP_STATUS_WAIT, BLUEKEY_OTP_STATUS_ALLOWED
} bluekey_otp_status_access;
bluekey_otp_status_access bluekey_usb_otp_status_access(bool attached, bool reset_pending,
    bool deferred, bool can_load);
