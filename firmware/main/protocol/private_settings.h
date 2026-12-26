#pragma once
#include "auth/ctap_context.h"
#include "protocol/cbor.h"

uint8_t steadkey_private_settings_request(cbor_item args, cbor_writer *reply, const ctap_ui *ui);
uint8_t steadkey_private_device_hello(cbor_writer *reply, const ctap_ui *ui);
