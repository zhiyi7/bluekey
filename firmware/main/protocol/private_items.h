#pragma once
#include "auth/ctap_context.h"
#include "protocol/item_wire.h"
#include "protocol/ctap_wire.h"

bool steadkey_private_management_admitted(cbor_item args, const ctap_ui *ui);
uint8_t steadkey_item_capabilities(cbor_writer *writer);
uint8_t steadkey_item_status(steadkey_result rc);
uint8_t steadkey_private_item_request(uint64_t op, cbor_item args, cbor_writer *writer, const ctap_ui *ui);
uint8_t steadkey_private_item_view(cbor_item args, const uint8_t *binding, size_t length,
    cbor_writer *writer, const ctap_ui *ui, bool confirmed);
size_t steadkey_private_item_view_resume(const uint8_t *id, const uint8_t *identity, const uint8_t *token,
    const uint8_t *binding, size_t length, cbor_item args, uint8_t out[CTAP_LIMIT], const ctap_ui *ui);
