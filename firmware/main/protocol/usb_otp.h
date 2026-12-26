#pragma once

#include <stdbool.h>
#include <stdint.h>

void usb_otp_reset_session(void);
void usb_otp_set_feature(const uint8_t *buffer, uint16_t bufsize);
int64_t usb_otp_waiting_started(int64_t now);
bool usb_otp_waiting_touch(int64_t now);
bool usb_otp_notify_touch(int64_t now, int64_t press_started);
void usb_otp_poll(int64_t now);

/* The USB worker enables direct Feature handling only while it owns the application. */
bool steadkey_usb_otp_status_pending(void);
void steadkey_usb_otp_service_status(bool attached, bool reset_pending, bool deferred);
void steadkey_usb_otp_feature_allow_control(bool allowed);
void steadkey_usb_otp_feature_drain(bool attached, bool reset_pending);
uint16_t steadkey_usb_otp_feature_get(uint8_t *buffer, uint16_t capacity,
                                     bool attached, bool reset_pending, bool deferred);
void steadkey_usb_otp_feature_set(const uint8_t *buffer, uint16_t length,
                                 bool attached, bool deferred, unsigned reset_epoch);
