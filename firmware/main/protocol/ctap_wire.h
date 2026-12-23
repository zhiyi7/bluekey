#pragma once

#include "protocol/cbor.h"

#include "common/fido_limits.h"
#define CTAP_MAC_CATALOG 0x40
#define CTAP_MAC_RESUME 0x41
#define CTAP_SETTINGS 0x42
#define CTAP_MANAGEMENT_PIN 0x43

enum {
    CTAP_GET_NEXT_ASSERTION = 0x08, CTAP_CREDENTIAL_MANAGEMENT = 0x0A, CTAP_AUTHENTICATOR_SELECTION = 0x0B,
    CTAP_LARGE_BLOBS = 0x0C, CTAP_AUTHENTICATOR_CONFIG = 0x0D
};

typedef enum {
    CTAP_BODY_UNSUPPORTED,
    CTAP_BODY_EMPTY,
    CTAP_BODY_MAP
} ctap_body_kind;

/* usb_fido describes the protocol variant, not the requester's permissions. */
ctap_body_kind ctap_command_body(uint8_t command, bool usb_fido);
bool ctap_parse_map(const uint8_t *message, size_t length, cbor_item *args);


void ctap_wire_cose_key(cbor_writer *writer, int algorithm, const uint8_t public_key[65]);
bool ctap_wire_decode_agreement(cbor_item peer, uint8_t encoded[65]);
void ctap_wire_write_auth_header(uint8_t *auth_data, const uint8_t rp_hash[32], uint8_t flags);

enum { CTAP_CM_AUTH_MESSAGE_MAX = 1 + 512, CTAP_CONFIG_AUTH_MESSAGE_MAX = 34 + 256,
       CTAP_LARGE_BLOB_AUTH_MESSAGE_BYTES = 38 + 32, CTAP_MAC_CATALOG_AUTH_MESSAGE_BYTES = 40 };
/* MACs cover the original encoded parameters, not regenerated CBOR. */
size_t ctap_wire_cm_auth_message(uint8_t out[CTAP_CM_AUTH_MESSAGE_MAX], uint8_t subcommand, cbor_item params);
size_t ctap_wire_config_auth_message(uint8_t out[CTAP_CONFIG_AUTH_MESSAGE_MAX], uint8_t subcommand, cbor_item params);
void ctap_wire_large_blob_auth_message(uint8_t out[CTAP_LARGE_BLOB_AUTH_MESSAGE_BYTES],
    uint32_t offset, const uint8_t digest[32]);
void ctap_wire_mac_catalog_auth_message(uint8_t out[CTAP_MAC_CATALOG_AUTH_MESSAGE_BYTES],
    uint16_t start, uint32_t revision, const uint8_t *rp_digest);

typedef struct {
    const uint8_t *rp, *proof;
    size_t rp_length, proof_length;
    uint16_t start;
    uint32_t revision;
} ctap_wire_mac_catalog_request;
uint8_t ctap_wire_decode_mac_catalog(cbor_item args, size_t rp_max, uint16_t capacity,
                                    ctap_wire_mac_catalog_request *out);

typedef struct {
    bool standard_fido, usb, button_only, pin_set, force_pin_change, force_always_uv, u2f_enabled;
    uint8_t min_pin_length;
    size_t large_blob_max, credential_blob_max, credentials_remaining;
    const uint8_t *enc_identifier, *enc_cred_store_state; /* paired optional 32-byte fields */
} ctap_wire_info;
void ctap_wire_write_info(cbor_writer *writer, const ctap_wire_info *info);

typedef struct {
    cbor_item hash, rp, user, name, exclude, auth, protocol, protection, cred_blob, hmac_mc;
    int algorithm;
    bool resident, hmac_secret, large_blob_key, cred_blob_ok, min_pin_requested;
} ctap_wire_make_request;
uint8_t ctap_wire_decode_make_credential(cbor_item args, size_t rp_max, size_t blob_max, ctap_wire_make_request *out);
void ctap_wire_write_make_response(cbor_writer *writer, const ctap_wire_make_request *request,
    const uint8_t rp_hash[32], uint8_t backup_flags, const uint8_t *id, size_t id_length,
    const uint8_t public_key[65], uint8_t min_pin, const uint8_t *large_blob_key,
    const uint8_t *hmac_mc, size_t hmac_mc_length);

typedef struct {
    cbor_item rp, hash, allow, hmac_input, auth, protocol;
    bool touch, uv, get_cred_blob, want_large_blob_key;
} ctap_wire_assertion_request;
uint8_t ctap_wire_decode_get_assertion(cbor_item args, size_t rp_max, ctap_wire_assertion_request *out);
bool ctap_wire_assertion_extension_valid(const ctap_wire_assertion_request *request, size_t max);

typedef struct {
    const uint8_t *id, *auth_data, *signature, *user, *name, *large_blob_key;
    size_t id_length, auth_data_length, signature_length, user_length, name_length;
    uint16_t count;
} ctap_wire_assertion_response;
void ctap_wire_write_assertion_response(cbor_writer *writer, const ctap_wire_assertion_response *response);

typedef struct { uint8_t protocol, command; cbor_item peer, old_pin, new_pin, proof, permissions, rp; }
    ctap_wire_pin_request;
uint8_t ctap_wire_decode_pin(cbor_item args, bool mac_resume, bool management, bool standard_pin, ctap_wire_pin_request *out);
void ctap_wire_write_pin_retries(cbor_writer *writer, uint32_t retries);
void ctap_wire_write_pin_agreement(cbor_writer *writer, const uint8_t public_key[65]);
void ctap_wire_write_pin_token(cbor_writer *writer, const uint8_t *encrypted, size_t length);

typedef struct { uint8_t command; cbor_item params, protocol, proof; } ctap_wire_privileged_request;
uint8_t ctap_wire_decode_management(cbor_item args, ctap_wire_privileged_request *out);
uint8_t ctap_wire_decode_config(cbor_item args, ctap_wire_privileged_request *out);
bool ctap_wire_decode_descriptor(cbor_item descriptor, cbor_item *id);
uint8_t ctap_wire_decode_user_update(cbor_item params, size_t max, cbor_item *id, cbor_item *name);
void ctap_wire_write_cm_count(cbor_writer *writer, size_t resident, size_t remaining);
void ctap_wire_write_cm_rp(cbor_writer *writer, const char *rp, size_t length, const uint8_t digest[32],
    bool first, size_t total);
void ctap_wire_write_cm_credential(cbor_writer *writer, const uint8_t *user, size_t user_length,
    const uint8_t *name, size_t name_length, const uint8_t *id, size_t id_length, int algorithm,
    const uint8_t point[65], bool first, size_t total, uint8_t protection, const uint8_t *blob_key);

typedef struct { uint32_t offset; cbor_item get, set, total, proof, protocol; } ctap_wire_blob_request;
uint8_t ctap_wire_decode_large_blob(cbor_item args, size_t maximum, ctap_wire_blob_request *out);
bool ctap_wire_blob_start_length(cbor_item item, size_t maximum);
void ctap_wire_write_blob_chunk(cbor_writer *writer, const uint8_t *bytes, size_t length);


typedef struct { cbor_item peer, encrypted, proof; uint8_t protocol; size_t salt_length; } ctap_wire_hmac_secret_request;
uint8_t ctap_wire_decode_hmac_secret(cbor_item input, ctap_wire_hmac_secret_request *out);
void ctap_wire_write_hmac_secret(cbor_writer *writer, const uint8_t *encrypted, size_t length);
