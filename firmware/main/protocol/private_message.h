#pragma once
#include "steadkey_errors.h"
#include "protocol/steadkey_private_protocol.generated.h"

#include "hal/mlkem768.h"
#include "protocol/cbor.h"
#include "protocol/private_fields.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

bool steadkey_private_forward_response_fits(size_t response_bytes, size_t maximum_response_bytes);
bool steadkey_private_write_response(cbor_writer *writer, uint8_t version, uint64_t request_id,
                                   bool include_request_id, const char *status,
                                   const uint8_t *result, size_t result_length);
bool steadkey_private_write_response_with_context(cbor_writer *writer, uint8_t version, uint64_t request_id,
                                                 bool include_request_id, const char *status,
                                                 const uint8_t *result, size_t result_length,
                                                 const uint8_t *error_context, size_t error_context_length);
bool steadkey_private_write_forward_response(cbor_writer *writer, uint8_t version, uint64_t request_id,
                                            const uint8_t *ctap_response, size_t ctap_response_length,
                                            size_t maximum_response_bytes, size_t maximum_plaintext_bytes,
                                            bool *response_rejected);

bool steadkey_private_decode_request(const uint8_t *message, size_t length,
    uint64_t *request_id, cbor_item *args);
size_t steadkey_private_write_result_in_place(uint8_t *response, size_t capacity, uint64_t request_id,
    uint8_t status, size_t result_offset, size_t result_length);

bool steadkey_private_decode_public_request(const uint8_t *message, size_t length,
    const char *operation, cbor_item *args);
bool steadkey_private_decode_handshake_begin(cbor_item args, const uint8_t **random,
    const uint8_t **public_key, const uint8_t **kem_public_key);
bool steadkey_private_decode_handshake_finish(cbor_item args, const uint8_t **id, const uint8_t **proof);
void steadkey_private_write_handshake_begin(cbor_writer *writer, const uint8_t random[32],
    const uint8_t public_key[65], const uint8_t kem_ciphertext[STEADKEY_MLKEM768_CT_BYTES], const uint8_t id[16]);
void steadkey_private_write_handshake_finish(cbor_writer *writer, const uint8_t id[16], const uint8_t proof[32]);

/* Private protocol limits, used by the carrier before allocating a message. */
size_t steadkey_private_message_request_limit(const char *operation, bool encrypted);
size_t steadkey_private_message_response_limit(const char *operation, bool encrypted);
size_t steadkey_private_message_response_capacity(const char *operation, bool encrypted,
    const uint8_t *request, size_t length);

void steadkey_private_write_confirmation_status(cbor_writer *writer, const uint8_t id[16],
    int64_t remaining_ms, bool touched, const uint8_t *identity);

void steadkey_private_write_management_login(cbor_writer *writer, const uint8_t *encrypted_token,
                                           size_t length);

void steadkey_private_write_reset_challenge(cbor_writer *writer, uint8_t operation,
    const uint8_t *token, size_t token_length, const char *digits, uint32_t remaining_ms);
void steadkey_private_write_reset_wait(cbor_writer *writer, uint32_t remaining_ms);

typedef enum {
    STEADKEY_PRIVATE_RESET_CHALLENGE, STEADKEY_PRIVATE_RESET_SUBMIT,
    STEADKEY_PRIVATE_RESET_CANCEL, STEADKEY_PRIVATE_RESET_STATUS
} steadkey_private_reset_action;

typedef struct steadkey_private_reset_request {
    steadkey_private_reset_action action;
    uint64_t operation; /* UINT64_MAX when absent or not an unsigned integer */
    const uint8_t *identity, *management_token, *challenge_token, *resume_id, *code;
} steadkey_private_reset_request;


typedef struct {
    const uint8_t *id; /* 16 bytes, borrowed for encoding a non-idle snapshot */
    uint8_t phase, operation, progress, stage, worker_state;
    bool restarting, preserve_bonds_fixture;
} steadkey_private_reset_status;
void steadkey_private_write_reset_status(cbor_writer *writer, const steadkey_private_reset_status *value);

typedef enum {
    STEADKEY_FILL_WIRE_SOURCE_INVALID, STEADKEY_FILL_WIRE_WEB_EXACT, STEADKEY_FILL_WIRE_WEB_DOMAIN,
    STEADKEY_FILL_WIRE_ANDROID, STEADKEY_FILL_WIRE_IOS
} steadkey_private_fill_source_kind;
typedef struct {
    const uint8_t *query;
    const char *service;
    size_t service_length;
    steadkey_private_fill_source_kind source_kind;
    bool has_source_fields;
} steadkey_private_fill_query_request;
const uint8_t *steadkey_private_decode_fill_grant(cbor_item args, size_t grant_size);
bool steadkey_private_decode_fill_query(cbor_item args, size_t query_size,
                                      steadkey_private_fill_query_request *out);

typedef struct {
    const uint8_t *query, *handle, *encoded_operation;
    size_t encoded_operation_length;
    uint16_t slot;
} steadkey_private_fill_release_request;
bool steadkey_private_decode_fill_release(cbor_item args, size_t query_size, size_t handle_size,
    uint16_t slot_count, steadkey_private_fill_release_request *out);

typedef struct {
    const uint8_t *proof, *challenge;
    bool has_exchange;
} steadkey_private_oath_view_request;
steadkey_private_oath_view_request steadkey_private_decode_oath_view(cbor_item args);
void steadkey_private_write_item_view(cbor_writer *writer, const uint8_t *token, size_t length);

void steadkey_private_write_oath_view(cbor_writer *writer, const uint8_t id[8], bool has_password,
    const uint8_t *token, const uint8_t *challenge, const uint8_t *proof);


/* Normalize the current internal CTAP-shaped arguments and approval binding.
 * Only the composition entry decides where the resulting bytes are passed. */
bool steadkey_private_write_ctap_arguments(const steadkey_private_operation_definition *definition,
    cbor_item args, uint8_t *request, size_t capacity, size_t *length);
bool steadkey_private_internal_argument_fits(cbor_item args, int number, int expected,
    bool accept_zero, bool *duplicate);

typedef enum {
    STEADKEY_PRIVATE_ROUTE_UNKNOWN, STEADKEY_PRIVATE_ROUTE_RESERVED, STEADKEY_PRIVATE_ROUTE_FORWARD,
    STEADKEY_PRIVATE_ROUTE_FILL, STEADKEY_PRIVATE_ROUTE_ITEM, STEADKEY_PRIVATE_ROUTE_RESET,
    STEADKEY_PRIVATE_ROUTE_CONFIRM, STEADKEY_PRIVATE_ROUTE_RESUME, STEADKEY_PRIVATE_ROUTE_PIN,
    STEADKEY_PRIVATE_ROUTE_BRIDGE
} steadkey_private_route;
steadkey_private_route steadkey_private_classify(const steadkey_private_operation_definition *definition);
uint8_t steadkey_private_decode_forward(cbor_item args, const uint8_t **payload, size_t *length);
uint8_t steadkey_private_check_item_budget(const char *operation, cbor_item args, size_t request_length,
    const steadkey_private_item_message_budget **budget);

typedef struct { const uint8_t *id, *identity, *token; } steadkey_private_confirmation_fields;
bool steadkey_private_decode_confirmation(cbor_item args, uint8_t subcommand,
    steadkey_private_confirmation_fields *fields, bool *duplicate);
bool steadkey_private_decode_continuation(cbor_item args, steadkey_private_confirmation_fields *fields,
    uint8_t *binding, size_t capacity, size_t *length);
bool steadkey_private_decode_reset_envelope(uint64_t operation, cbor_item args, steadkey_private_reset_request *out);


/* Keep the old wire mapping even when internal admission errors are more specific. */
uint8_t steadkey_private_confirmation_status_code(steadkey_result result);
uint8_t steadkey_private_resume_status_code(steadkey_result result);
void steadkey_private_decode_management_proof(cbor_item args, const uint8_t **identity, const uint8_t **token);
bool steadkey_private_management_binding_valid(const uint8_t *binding, size_t length);
bool steadkey_private_operation_name_valid(const uint8_t *name, size_t length);

/* Inspect only a previously normalized private management binding. */
bool steadkey_private_binding_matches(const uint8_t *binding, size_t length, uint64_t operation, cbor_item *args);
