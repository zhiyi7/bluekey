#pragma once
#include "auth/ctap_context.h"
#include "protocol/ctap_wire.h"

uint8_t bluekey_fido_presence(const ctap_ui *ui);
uint8_t bluekey_fido_authorize(cbor_item auth, cbor_item protocol, cbor_item hash,
    const uint8_t rp_hash[32], uint8_t permission, const ctap_ui *ui);
bool bluekey_fido_standard_grant(const ctap_ui *ui, uint8_t permission, int64_t now);
bool bluekey_fido_cm_ppuat_continuation(const ctap_ui *ui);
uint8_t bluekey_fido_cm_verify(const ctap_wire_privileged_request *request, const ctap_ui *ui,
    bool *used_ppuat);
bool bluekey_fido_verify_pin_proof(uint8_t protocol, const uint8_t key[32],
    const uint8_t *data, size_t length, cbor_item auth);
int bluekey_fido_agreement_secret(cbor_item peer, uint8_t protocol, uint8_t *key);
typedef enum { ASSERTION_PROTOCOL_PROOF, ASSERTION_SAME_LINK_CACHE } bluekey_fido_pin_source;
bool bluekey_fido_button_only(const ctap_ui *ui);
bluekey_fido_pin_source bluekey_fido_assertion_pin_source(cbor_item auth, cbor_item allow, bool touch,
    bool uv, const ctap_ui *ui);
uint8_t bluekey_fido_authorize_assertion(bluekey_fido_pin_source source, cbor_item auth, cbor_item protocol,
    cbor_item hash, const uint8_t rp_hash[32], const ctap_ui *ui);
