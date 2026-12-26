#pragma once

#include "auth/ctap_context.h"
#include "protocol/ctap_wire.h"

/* Continuations may only enter the PIN adapter for a normalized PIN change. */
static inline bool steadkey_private_pin_change_binding(const uint8_t *binding, size_t length)
{
    cbor_item args;
    return binding && length >= 2 && length <= CTAP_LIMIT &&
        binding[0] == CTAP_MANAGEMENT_PIN && ctap_parse_map(binding, length, &args) &&
        cbor_int_is(cbor_key(args, 2), 4);
}

/* Normalized private PIN or Vault lock operation; never a forwarded FIDO request. */
size_t steadkey_private_pin_request(const uint8_t *binding, size_t length, uint8_t response[CTAP_LIMIT],
    const ctap_ui *ui);

/* Confirmed PIN change, bound to the exact normalized request bytes. */
size_t steadkey_private_pin_resume(const uint8_t *id, const uint8_t *identity, const uint8_t *token,
    const uint8_t *binding, size_t length, uint8_t response[CTAP_LIMIT], const ctap_ui *ui);
