#pragma once
#include "auth/private_management.h"
#include "protocol/ctap_wire.h"

/* Shared management confirmation entry for private operations. */
bool steadkey_private_confirmation_take_login(void);
size_t steadkey_private_confirmation_control(steadkey_confirmation_action action,
    const uint8_t *id, const uint8_t *identity, const uint8_t *token,
    uint8_t response[CTAP_LIMIT], const ctap_ui *ui);

int64_t steadkey_private_confirmation_waiting_since(void);
bool steadkey_private_confirmation_pin_active(void);
void steadkey_private_confirmation_note_touch(int64_t now);
void steadkey_private_confirmation_cancel_login(void);
size_t steadkey_private_confirmation_reject_continue(const uint8_t *id, const uint8_t *identity,
    const uint8_t *token, const uint8_t *binding, size_t length, uint8_t response[CTAP_LIMIT], const ctap_ui *ui);
