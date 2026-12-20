#pragma once
#include "protocol/smartcard_apdu.h"

void usb_ccid_oath_reset(void);
void usb_ccid_oath_expire(void);
size_t usb_ccid_oath_run(const smartcard_apdu *request, uint8_t *output, size_t capacity);
