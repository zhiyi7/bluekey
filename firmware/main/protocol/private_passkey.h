#pragma once
#include "auth/ctap_context.h"
#include "protocol/cbor.h"

uint8_t steadkey_private_passkey_request(uint64_t operation, cbor_item args, cbor_writer *reply, const ctap_ui *ui);
