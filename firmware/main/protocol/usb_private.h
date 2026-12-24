#pragma once
#include <stdbool.h>
#include <stdint.h>

enum { USB_WEB_HID = 0, USB_WEB_REPORT = 64 };

void usb_private_report(const uint8_t report[USB_WEB_REPORT]);
bool usb_private_pending(void);
bool usb_private_wanted(int64_t now);
void usb_private_reset(void);
void usb_private_poll(void);
