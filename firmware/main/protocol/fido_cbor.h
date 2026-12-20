#pragma once
#include "protocol/ctap_wire.h"
#include "auth/ctap_context.h"

/* Shared by native USB, native BLE and the authenticated Mac relay. */
size_t bluekey_fido_cbor_request(const uint8_t *request, size_t length, uint8_t response[CTAP_LIMIT], const ctap_ui *ui);
void bluekey_fido_clear_assertions(void);
void bluekey_fido_interrupt_continuations(uint8_t command, const ctap_ui *ui);
