#pragma once
#include "auth/ctap_context.h"
#include "protocol/ctap_wire.h"

uint8_t steadkey_fido_presence(const ctap_ui *ui);
uint8_t steadkey_fido_authorize(cbor_item auth, cbor_item protocol, cbor_item hash,
    const uint8_t rp_hash[32], uint8_t permission, const ctap_ui *ui);
bool steadkey_fido_standard_grant(const ctap_ui *ui, uint8_t permission, int64_t now);
bool steadkey_fido_cm_ppuat_continuation(const ctap_ui *ui);
uint8_t steadkey_fido_cm_verify(const ctap_wire_privileged_request *request, const ctap_ui *ui,
    bool *used_ppuat);
bool steadkey_fido_verify_pin_proof(uint8_t protocol, const uint8_t key[32],
    const uint8_t *data, size_t length, cbor_item auth);
int steadkey_fido_agreement_secret(cbor_item peer, uint8_t protocol, uint8_t *key);
typedef enum { ASSERTION_PROTOCOL_PROOF, ASSERTION_SAME_LINK_CACHE } steadkey_fido_pin_source;
bool steadkey_fido_button_only(const ctap_ui *ui);
steadkey_fido_pin_source steadkey_fido_assertion_pin_source(cbor_item auth, cbor_item allow, bool touch,
    bool uv, const ctap_ui *ui);
uint8_t steadkey_fido_authorize_assertion(steadkey_fido_pin_source source, cbor_item auth, cbor_item protocol,
    cbor_item hash, const uint8_t rp_hash[32], const ctap_ui *ui);
