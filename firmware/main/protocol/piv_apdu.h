#pragma once
#include "protocol/smartcard_apdu.h"

bool usb_ccid_piv_matches(const uint8_t *data, size_t length);
size_t usb_ccid_piv_apdu(const smartcard_apdu *request, uint8_t *output, size_t capacity);
void usb_ccid_piv_reset(void);
