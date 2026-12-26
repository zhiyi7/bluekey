#pragma once
#include "auth/ctap_context.h"
#include "protocol/ctap_wire.h"

void steadkey_private_backup_new_grant(void);
bool steadkey_private_backup_operation(uint64_t op);
uint8_t steadkey_private_backup_request(cbor_item args, const uint8_t *binding, size_t length,
    cbor_writer *writer, const ctap_ui *ui, bool confirmed);
size_t steadkey_private_backup_resume(const uint8_t *id, const uint8_t *identity, const uint8_t *token,
    const uint8_t *binding, size_t length, cbor_item args, uint8_t out[CTAP_LIMIT], const ctap_ui *ui);
