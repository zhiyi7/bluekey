#pragma once

#include "protocol/smartcard_apdu.h"
#include <stdbool.h>

bool usb_ccid_openpgp_matches(const uint8_t *data, size_t length);
void usb_ccid_openpgp_reset(void);
size_t usb_ccid_openpgp_apdu(const smartcard_apdu *request, uint8_t *output, size_t capacity);
