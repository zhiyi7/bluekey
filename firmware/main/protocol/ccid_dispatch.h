#pragma once
#include <stddef.h>
#include <stdint.h>

/* Serialized composition entry for a complete CCID APDU. */
size_t steadkey_ccid_dispatch_apdu(const uint8_t *input, size_t length, uint8_t *data, size_t capacity);

/* Card lifetime hooks are called by the USB composition/endpoint adapters. */
void steadkey_ccid_link_lost(void);
void steadkey_ccid_maintain_session(void);
void usb_ccid_apps_changed(uint16_t enabled);
