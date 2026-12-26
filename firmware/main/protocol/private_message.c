#include "protocol/private_message.h"
#include "protocol/steadkey_status.h"
#include "protocol/ctap_wire.h"
#include "auth/oath_session.h"

#include "protocol/steadkey_private_protocol.generated.h"

#include <string.h>

bool steadkey_private_forward_response_fits(size_t response_bytes, size_t maximum_response_bytes)
{
    return response_bytes > 0 && response_bytes <= maximum_response_bytes;
}

static void write_response_prefix(cbor_writer *writer, uint8_t version, uint64_t request_id,
                                  bool include_request_id, const char *status, bool context)
{
    cbor_head(writer, 5, (include_request_id ? 4 : 3) + context);
    cbor_text(writer, "version"); cbor_int(writer, version);
    if (include_request_id) { cbor_text(writer, "requestId"); cbor_head(writer, 0, request_id); }
    cbor_text(writer, "status"); cbor_text(writer, status);
    cbor_text(writer, "result");
}

bool steadkey_private_write_response(cbor_writer *writer, uint8_t version, uint64_t request_id,
                                   bool include_request_id, const char *status,
                                   const uint8_t *result, size_t result_length)
{
    return steadkey_private_write_response_with_context(writer, version, request_id, include_request_id,
                                                       status, result, result_length, NULL, 0);
}

bool steadkey_private_write_response_with_context(cbor_writer *writer, uint8_t version, uint64_t request_id,
                                                 bool include_request_id, const char *status,
                                                 const uint8_t *result, size_t result_length,
                                                 const uint8_t *error_context, size_t error_context_length)
{
    if (!writer || !status || (!result && result_length) || (!error_context && error_context_length) ||
        (strcmp(status, "ok") && result_length) || (!strcmp(status, "ok") && error_context_length) ||
        error_context_length > STEADKEY_PRIVATE_ERROR_CONTEXT_MAX_BYTES) return false;
    if (error_context_length) {
        cbor_item context = {0};
        if (!cbor_parse(error_context, error_context_length, &context) || context.type != 5 ||
            context.value > STEADKEY_PRIVATE_ERROR_CONTEXT_MAX_ENTRIES ||
            !steadkey_private_error_context_mask_for(status)) return false;
        uint16_t allowed = steadkey_private_error_context_mask_for(status);
        cbor_reader reader = cbor_children(context);
        for (size_t index = 0; index < context.value; index++) {
            cbor_item key, value;
            if (!cbor_read(&reader, &key) || !cbor_read(&reader, &value) || key.type != 3) return false;
            uint16_t bit = steadkey_private_error_context_field_bit(key.data, key.value);
            if (!(allowed & bit)) return false;
            if (STEADKEY_PRIVATE_ERROR_CONTEXT_TEXT_MASK & bit) {
                if (value.type != 3 || value.value > steadkey_private_error_context_field_max(bit)) return false;
            } else if (value.type != 0 || value.value > steadkey_private_error_context_field_max_value(bit)) {
                return false;
            }
        }
        if (reader.bad || reader.next != reader.end) return false;
    }
    write_response_prefix(writer, version, request_id, include_request_id, status, error_context_length != 0);
    if (result && result_length) cbor_raw(writer, result, result_length);
    else cbor_head(writer, 7, 22);
    if (error_context_length) { cbor_text(writer, "errorContext"); cbor_raw(writer, error_context, error_context_length); }
    return !writer->bad;
}

static bool write_forward_envelope(cbor_writer *writer, uint8_t version, uint64_t request_id,
                                   const uint8_t *ctap_response, size_t ctap_response_length,
                                   bool response_rejected)
{
    write_response_prefix(writer, version, request_id, true, response_rejected ? "invalidLength" : "ok", false);
    if (response_rejected) cbor_head(writer, 7, 22);
    else cbor_bytes(writer, ctap_response, ctap_response_length);
    return !writer->bad;
}

bool steadkey_private_write_forward_response(cbor_writer *writer, uint8_t version, uint64_t request_id,
                                            const uint8_t *ctap_response, size_t ctap_response_length,
                                            size_t maximum_response_bytes, size_t maximum_plaintext_bytes,
                                            bool *response_rejected)
{
    if (!writer || !writer->data || !response_rejected ||
        (!ctap_response && ctap_response_length) || maximum_plaintext_bytes > writer->capacity) return false;
    bool rejected = !steadkey_private_forward_response_fits(ctap_response_length, maximum_response_bytes);
    cbor_writer candidate = {.data = writer->data, .capacity = writer->capacity};
    if (!rejected && (!write_forward_envelope(&candidate, version, request_id, ctap_response,
                                              ctap_response_length, false) ||
                      candidate.length > maximum_plaintext_bytes)) {
        rejected = true;
    }
    if (rejected) {
        candidate = (cbor_writer){.data = writer->data, .capacity = writer->capacity};
        if (!write_forward_envelope(&candidate, version, request_id, NULL, 0, true) ||
            candidate.length > maximum_plaintext_bytes) return false;
    }
    *writer = candidate;
    *response_rejected = rejected;
    return true;
}

size_t steadkey_private_message_request_limit(const char *operation, bool encrypted)
{
    if (!encrypted) return STEADKEY_PRIVATE_FRAGMENT_MAX_PUBLIC_BYTES;
    const steadkey_private_operation_definition *definition =
        steadkey_private_operation_find((const uint8_t *)operation, strlen(operation));
    return definition ? definition->request_max_bytes : STEADKEY_PRIVATE_FRAGMENT_DEFAULT_REQUEST_BYTES;
}

size_t steadkey_private_message_response_limit(const char *operation, bool encrypted)
{
    if (!encrypted) return STEADKEY_PRIVATE_FRAGMENT_MAX_PUBLIC_BYTES;
    const steadkey_private_operation_definition *definition =
        steadkey_private_operation_find((const uint8_t *)operation, strlen(operation));
    return definition ? definition->response_max_bytes : STEADKEY_PRIVATE_FRAGMENT_DEFAULT_RESPONSE_BYTES;
}

bool steadkey_private_decode_request(const uint8_t *message, size_t length,
    uint64_t *request_id, cbor_item *args)
{
    cbor_item envelope = {0};
    if (!cbor_parse(message, length, &envelope) || envelope.type != 5 || envelope.value != 3) return false;
    const cbor_item id = cbor_field(envelope, "requestId"), body = cbor_field(envelope, "args");
    if (!cbor_int_is(cbor_field(envelope, "version"), STEADKEY_PRIVATE_VERSION) ||
        id.type != 0 || !id.data || body.type != 5) return false;
    *request_id = id.value;
    *args = body;
    return true;
}

bool steadkey_private_decode_public_request(const uint8_t *message, size_t length,
    const char *operation, cbor_item *args)
{
    cbor_item envelope = {0};
    if (!cbor_parse(message, length, &envelope) || envelope.type != 5 || envelope.value != 3 ||
        !cbor_int_is(cbor_field(envelope, "version"), STEADKEY_PRIVATE_VERSION) ||
        !cbor_text_is(cbor_field(envelope, "operation"), operation)) return false;
    const cbor_item body = cbor_field(envelope, "args");
    if (body.type != 5) return false;
    *args = body;
    return true;
}

static const uint8_t *fixed_bytes(cbor_item args, const char *field, size_t length)
{
    const cbor_item item = cbor_field(args, field);
    return item.type == 2 && item.length == length ? item.data : NULL;
}

bool steadkey_private_decode_handshake_begin(cbor_item args, const uint8_t **random,
    const uint8_t **public_key, const uint8_t **kem_public_key)
{
    *random = fixed_bytes(args, "clientRandom", 32);
    *public_key = fixed_bytes(args, "clientPublicKey", 65);
    *kem_public_key = fixed_bytes(args, "clientKemPublicKey", STEADKEY_MLKEM768_PK_BYTES);
    return *random && *public_key && *kem_public_key;
}

bool steadkey_private_decode_handshake_finish(cbor_item args, const uint8_t **id, const uint8_t **proof)
{
    *id = fixed_bytes(args, "sessionId", 16);
    *proof = fixed_bytes(args, "proof", 32);
    return *id && *proof;
}

void steadkey_private_write_handshake_begin(cbor_writer *writer, const uint8_t random[32],
    const uint8_t public_key[65], const uint8_t kem_ciphertext[STEADKEY_MLKEM768_CT_BYTES], const uint8_t id[16])
{
    cbor_head(writer, 5, 4);
    cbor_text(writer, "deviceRandom"); cbor_bytes(writer, random, 32);
    cbor_text(writer, "devicePublicKey"); cbor_bytes(writer, public_key, 65);
    cbor_text(writer, "kemCiphertext"); cbor_bytes(writer, kem_ciphertext, STEADKEY_MLKEM768_CT_BYTES);
    cbor_text(writer, "sessionId"); cbor_bytes(writer, id, 16);
}

void steadkey_private_write_handshake_finish(cbor_writer *writer, const uint8_t id[16], const uint8_t proof[32])
{
    cbor_head(writer, 5, 2);
    cbor_text(writer, "sessionId"); cbor_bytes(writer, id, 16);
    cbor_text(writer, "proof"); cbor_bytes(writer, proof, 32);
}

size_t steadkey_private_write_result_in_place(uint8_t *response, size_t capacity, uint64_t request_id,
                                            uint8_t status, size_t result_offset, size_t result_length)
{
    uint8_t prefix[64];
    cbor_writer writer = {.data = prefix, .capacity = sizeof(prefix)};
    write_response_prefix(&writer, STEADKEY_PRIVATE_VERSION, request_id, true,
                          steadkey_private_status_name_for(status), false);
    if (!result_length) cbor_head(&writer, 7, 22);
    if (writer.bad || writer.length > capacity || result_length > capacity - writer.length ||
        result_offset > capacity || result_length > capacity - result_offset) return 0;
    if (result_length) memmove(response + writer.length, response + result_offset, result_length);
    memcpy(response, prefix, writer.length);
    return writer.length + result_length;
}

static const steadkey_private_item_message_budget *item_message_budget(
    const char *operation, const uint8_t *message, size_t length)
{
    if (strcmp(operation, STEADKEY_PRIVATE_OP_ITEM_SAVE) &&
        strcmp(operation, STEADKEY_PRIVATE_OP_ITEM_READ)) return NULL;
    cbor_item envelope = {0};
    if (!cbor_parse(message, length, &envelope) || envelope.type != 5) return NULL;
    cbor_item args = cbor_field(envelope, "args"), kind = cbor_key(args, 2);
    if (args.type != 5 || kind.type != 0 || !kind.data || kind.value > UINT8_MAX) return NULL;
    return steadkey_private_item_message_budget_for((uint8_t)kind.value);
}

size_t steadkey_private_message_response_capacity(const char *operation, bool encrypted,
    const uint8_t *request, size_t length)
{
    if (encrypted && !strcmp(operation, STEADKEY_PRIVATE_OP_ITEM_READ)) {
        const steadkey_private_item_message_budget *budget = item_message_budget(operation, request, length);
        return budget ? budget->read_response_max_bytes : STEADKEY_PRIVATE_FRAGMENT_DEFAULT_RESPONSE_BYTES;
    }
    return steadkey_private_message_response_limit(operation, encrypted);
}

void steadkey_private_write_confirmation_status(cbor_writer *writer, const uint8_t id[16],
    int64_t remaining_ms, bool touched, const uint8_t *identity)
{
    cbor_head(writer, 5, identity ? 4 : 3);
    cbor_int(writer, 90); cbor_bytes(writer, id, 16);
    cbor_int(writer, 91); cbor_int(writer, remaining_ms);
    cbor_int(writer, 92); cbor_bool(writer, touched);
    if (identity) {
        cbor_int(writer, 93); cbor_bytes(writer, identity, 16);
    }
}

void steadkey_private_write_management_login(cbor_writer *writer, const uint8_t *encrypted_token,
                                           size_t length)
{
    cbor_head(writer, 5, 1);
    cbor_int(writer, 2);
    cbor_bytes(writer, encrypted_token, length);
}

void steadkey_private_write_reset_challenge(cbor_writer *writer, uint8_t operation,
    const uint8_t *token, size_t token_length, const char *digits, uint32_t remaining_ms)
{
    cbor_head(writer, 5, 4);
    cbor_int(writer, 1); cbor_int(writer, operation);
    cbor_int(writer, 2); cbor_bytes(writer, token, token_length);
    cbor_int(writer, 3); cbor_text(writer, digits);
    cbor_int(writer, 4); cbor_int(writer, remaining_ms);
}

void steadkey_private_write_reset_wait(cbor_writer *writer, uint32_t remaining_ms)
{
    cbor_head(writer, 5, 1);
    cbor_int(writer, 1); cbor_int(writer, remaining_ms);
}

static const uint8_t *private_reset_bytes(cbor_item args, int key, size_t length)
{
    cbor_item value = cbor_key(args, key);
    return value.type == 2 && value.length == length ? value.data : NULL;
}

static bool steadkey_private_decode_reset(uint64_t business_operation, cbor_item args,
                                 steadkey_private_reset_request *out)
{
    steadkey_private_reset_action action;
    switch (business_operation) {
    case STEADKEY_PRIVATE_BUSINESS_DEVICE_RESET_CHALLENGE: action = STEADKEY_PRIVATE_RESET_CHALLENGE; break;
    case STEADKEY_PRIVATE_BUSINESS_DEVICE_RESET_SUBMIT: action = STEADKEY_PRIVATE_RESET_SUBMIT; break;
    case STEADKEY_PRIVATE_BUSINESS_DEVICE_RESET_CANCEL: action = STEADKEY_PRIVATE_RESET_CANCEL; break;
    case STEADKEY_PRIVATE_BUSINESS_DEVICE_RESET_STATUS: action = STEADKEY_PRIVATE_RESET_STATUS; break;
    default: return false;
    }
    const cbor_item operation = cbor_key(args, 2), code = cbor_key(args, 4);
    *out = (steadkey_private_reset_request){
        .action = action,
        .operation = operation.type == 0 && operation.data ? operation.value : UINT64_MAX,
        .identity = private_reset_bytes(args, 97, 16),
        .management_token = private_reset_bytes(args, 99, 32),
        .challenge_token = private_reset_bytes(args, 3, 16),
        .resume_id = private_reset_bytes(args, 5, 16),
        .code = code.type == 3 && code.length == 4 ? code.data : NULL
    };
    return true;
}

void steadkey_private_write_reset_status(cbor_writer *writer, const steadkey_private_reset_status *value)
{
    cbor_head(writer, 5, value->phase ? 8 : 2);
    cbor_int(writer, 1); cbor_int(writer, value->phase);
    if (value->phase) {
        cbor_int(writer, 2); cbor_bytes(writer, value->id, 16);
        cbor_int(writer, 3); cbor_int(writer, value->operation);
        cbor_int(writer, 4); cbor_int(writer, value->progress);
        cbor_int(writer, 5); cbor_bool(writer, value->restarting);
        cbor_int(writer, 7); cbor_int(writer, value->stage);
        cbor_int(writer, 8); cbor_int(writer, value->worker_state);
    }
    cbor_int(writer, 6); cbor_bool(writer, value->preserve_bonds_fixture);
}

const uint8_t *steadkey_private_decode_fill_grant(cbor_item args, size_t grant_size)
{
    return cbor_fixed_bytes(cbor_key(args, 2), grant_size);
}

bool steadkey_private_decode_fill_query(cbor_item args, size_t query_size,
                                      steadkey_private_fill_query_request *out)
{
    const uint8_t *query = cbor_fixed_bytes(cbor_key(args, 3), query_size);
    if (!query) return false;
    const cbor_item kind = cbor_key(args, 4), service = cbor_key(args, 5);
    steadkey_private_fill_source_kind source = STEADKEY_FILL_WIRE_SOURCE_INVALID;
    if (cbor_int_is(kind, 0)) source = STEADKEY_FILL_WIRE_WEB_EXACT;
    else if (cbor_int_is(kind, 1)) source = STEADKEY_FILL_WIRE_WEB_DOMAIN;
    else if (cbor_int_is(kind, 2)) source = STEADKEY_FILL_WIRE_ANDROID;
    else if (cbor_int_is(kind, 3)) source = STEADKEY_FILL_WIRE_IOS;
    *out = (steadkey_private_fill_query_request){
        .query = query, .source_kind = source, .has_source_fields = kind.data || service.data,
        .service = service.type == 3 ? (const char *)service.data : NULL, .service_length = service.length,
    };
    return true;
}

bool steadkey_private_decode_fill_release(cbor_item args, size_t query_size, size_t handle_size,
    uint16_t slot_count, steadkey_private_fill_release_request *out)
{
    const uint8_t *query = cbor_fixed_bytes(cbor_key(args, 3), query_size);
    const cbor_item slot = cbor_key(args, 4), operation = cbor_key(args, 6);
    const uint8_t *handle = cbor_fixed_bytes(cbor_key(args, 5), handle_size);
    if (!query || slot.type != 0 || !slot.data || slot.value >= slot_count ||
        !handle || !cbor_fixed_bytes(operation, 16)) return false;
    *out = (steadkey_private_fill_release_request){
        .query = query, .handle = handle, .slot = (uint16_t)slot.value,
        .encoded_operation = operation.encoded, .encoded_operation_length = operation.encoded_length,
    };
    return true;
}

steadkey_private_oath_view_request steadkey_private_decode_oath_view(cbor_item args)
{
    const cbor_item proof = cbor_key(args, 2), challenge = cbor_key(args, 3);
    return (steadkey_private_oath_view_request){
        .has_exchange = proof.data || challenge.data,
        .proof = cbor_fixed_bytes(proof, OATH_PROOF_BYTES),
        .challenge = cbor_fixed_bytes(challenge, OATH_CHALLENGE_BYTES),
    };
}

void steadkey_private_write_item_view(cbor_writer *writer, const uint8_t *token, size_t length)
{
    cbor_head(writer, 5, 1);
    cbor_int(writer, 1);
    cbor_bytes(writer, token, length);
}

void steadkey_private_write_oath_view(cbor_writer *writer, const uint8_t id[8], bool has_password,
    const uint8_t *token, const uint8_t *challenge, const uint8_t *proof)
{
    cbor_head(writer, 5, 2 + (token != NULL) + (challenge != NULL) + (proof != NULL));
    if (token) {
        cbor_int(writer, 1); cbor_bytes(writer, token, STEADKEY_OATH_VIEW_BYTES);
    }
    cbor_int(writer, 2); cbor_bytes(writer, id, 8);
    cbor_int(writer, 3); cbor_bool(writer, has_password);
    if (challenge) {
        cbor_int(writer, 4); cbor_bytes(writer, challenge, OATH_CHALLENGE_BYTES);
    }
    if (proof) {
        cbor_int(writer, 5); cbor_bytes(writer, proof, OATH_PROOF_BYTES);
    }
}

static bool append_private_arguments(cbor_writer *writer, cbor_item args, int route,
                                     const steadkey_private_operation_definition *definition)
{
    if (args.data && args.type != 5) return false;
    int operation_key = route == CTAP_SETTINGS ? 1 : -1;
    int subcommand_key = definition->subcommand >= 0 ? 2 : -1;
    bool pin_protocol = !strcmp(definition->handler, "clientPinAgreement") ||
                        !strcmp(definition->handler, "pinLogin") ||
                        !strcmp(definition->handler, "pinSet") ||
                        !strcmp(definition->handler, "pinChange") ||
                        !strcmp(definition->handler, "pinResumeToken");
    size_t count = args.data ? args.value : 0;
    bool has_operation = operation_key >= 0 && args.data && cbor_key(args, operation_key).data;
    bool has_subcommand = subcommand_key >= 0 && args.data && cbor_key(args, subcommand_key).data;
    bool has_protocol = pin_protocol && args.data && cbor_key(args, 1).data;
    int replacements = operation_key >= 0 && !has_operation ? 1 : 0;
    replacements += subcommand_key >= 0 && !has_subcommand ? 1 : 0;
    replacements += pin_protocol && !has_protocol ? 1 : 0;
    cbor_head(writer, 5, count + replacements);
    bool wrote_operation = false, wrote_subcommand = false, wrote_protocol = false;
    if (args.data) {
        cbor_reader reader = cbor_children(args);
        for (size_t i = 0; i < count; i++) {
            cbor_item key, value;
            if (!cbor_read(&reader, &key) || !cbor_read(&reader, &value)) return false;
            if (key.type == 0 && operation_key >= 0 && key.value == (uint64_t)operation_key) {
                if (definition->business_operation < 0 || value.type != 0 ||
                    (value.value != (uint64_t)definition->business_operation &&
                     value.value != 0)) return false;
                cbor_int(writer, operation_key); cbor_int(writer, definition->business_operation);
                wrote_operation = true;
            } else if (key.type == 0 && subcommand_key >= 0 && key.value == (uint64_t)subcommand_key) {
                if (value.type != 0 || value.value != (uint64_t)definition->subcommand) return false;
                cbor_int(writer, subcommand_key); cbor_int(writer, definition->subcommand);
                wrote_subcommand = true;
            } else if (key.type == 0 && pin_protocol && key.value == 1) {
                if (value.type != 0 || value.value != 1) return false;
                cbor_int(writer, 1); cbor_int(writer, 1);
                wrote_protocol = true;
            } else {
                cbor_raw(writer, key.encoded, key.encoded_length);
                cbor_raw(writer, value.encoded, value.encoded_length);
            }
        }
    }
    if (operation_key >= 0 && !wrote_operation) {
        cbor_int(writer, operation_key); cbor_int(writer, definition->business_operation);
    }
    if (pin_protocol && !wrote_protocol) { cbor_int(writer, 1); cbor_int(writer, 1); }
    if (subcommand_key >= 0 && !wrote_subcommand) {
        cbor_int(writer, subcommand_key); cbor_int(writer, definition->subcommand);
    }
    return !writer->bad;
}

bool steadkey_private_write_ctap_arguments(const steadkey_private_operation_definition *definition,
                                      cbor_item args, uint8_t *request, size_t capacity, size_t *length)
{
    if (!capacity || !definition || !strcmp(definition->handler, "reserved")) return false;
    int route = definition->internal_route;
    if (route < 0) return false;
    if (route > UINT8_MAX) return false;
    request[0] = (uint8_t)route;
    cbor_writer writer = {.data = request + 1, .capacity = capacity - 1};
    if (route == CTAP_SETTINGS || definition->subcommand >= 0) {
        if (!append_private_arguments(&writer, args, route, definition)) return false;
    } else if (args.data) {
        cbor_raw(&writer, args.encoded, args.encoded_length);
    } else {
        cbor_head(&writer, 5, 0);
    }
    if (writer.bad) return false;
    *length = 1 + writer.length;
    return true;
}

static size_t cbor_argument_header(uint64_t value)
{
    return value < 24 ? 1 : value <= UINT8_MAX ? 2 : value <= UINT16_MAX ? 3 : value <= UINT32_MAX ? 5 : 9;
}

/* Validate the existing numeric argument keys exactly as on the old bridge.
 * Measure its former CTAP size ceiling without allocating an internal request. */
bool steadkey_private_internal_argument_fits(cbor_item args, int number, int expected,
                                   bool accept_zero, bool *duplicate)
{
    const bool had_argument = cbor_key(args, number).data != NULL;
    const size_t argument_bytes = cbor_argument_header((uint64_t)number) + cbor_argument_header((uint64_t)expected);
    size_t length = 1 + cbor_argument_header(args.value + !had_argument) + (had_argument ? 0 : argument_bytes);
    unsigned count = 0;
    cbor_reader children = cbor_children(args);
    for (uint64_t i = 0; i < args.value; ++i) {
        cbor_item key, value;
        if (!cbor_read(&children, &key) || !cbor_read(&children, &value)) return false;
        if (cbor_int_is(key, number)) {
            if (!cbor_int_is(value, expected) && !(accept_zero && cbor_int_is(value, 0))) return false;
            ++count;
            length += argument_bytes;
        } else {
            length += key.encoded_length + value.encoded_length;
        }
        if (length > CTAP_LIMIT) return false;
    }
    *duplicate = count > 1;
    return true;
}

steadkey_private_route steadkey_private_classify(const steadkey_private_operation_definition *definition)
{
    if (!definition) return STEADKEY_PRIVATE_ROUTE_UNKNOWN;
    if (!strcmp(definition->handler, "reserved")) return STEADKEY_PRIVATE_ROUTE_RESERVED;
    if (!strcmp(definition->handler, "ctapForward")) return STEADKEY_PRIVATE_ROUTE_FORWARD;
    if (!strcmp(definition->handler, "fill")) return STEADKEY_PRIVATE_ROUTE_FILL;
    if (!strcmp(definition->handler, "privateItem")) return STEADKEY_PRIVATE_ROUTE_ITEM;
    if (definition->business_operation >= STEADKEY_PRIVATE_BUSINESS_DEVICE_RESET_CHALLENGE &&
        definition->business_operation <= STEADKEY_PRIVATE_BUSINESS_DEVICE_RESET_STATUS) return STEADKEY_PRIVATE_ROUTE_RESET;
    if (definition->internal_route == CTAP_MANAGEMENT_PIN) {
        switch (definition->subcommand) {
        case 10: case 11: case 12: case 14: return STEADKEY_PRIVATE_ROUTE_CONFIRM;
        case 3: case 4: case 5: return STEADKEY_PRIVATE_ROUTE_PIN;
        default: break;
        }
    }
    if (definition->business_operation == STEADKEY_PRIVATE_BUSINESS_VAULT_LOCK) return STEADKEY_PRIVATE_ROUTE_PIN;
    if (!strcmp(definition->handler, "pinConfirmContinue")) return STEADKEY_PRIVATE_ROUTE_RESUME;
    return STEADKEY_PRIVATE_ROUTE_BRIDGE;
}

uint8_t steadkey_private_decode_forward(cbor_item args, const uint8_t **payload, size_t *length)
{
    const cbor_item request = cbor_field(args, "request");
    if (request.type != 2 || !request.length) return STEADKEY_PRIVATE_STATUS_INVALIDARGUMENT;
    if (request.length > STEADKEY_PRIVATE_CTAP_FORWARD_MAX_REQUEST_BYTES) return STEADKEY_PRIVATE_STATUS_INVALIDLENGTH;
    switch (request.data[0]) {
        case 1: case 2: case 4: case 6: case CTAP_GET_NEXT_ASSERTION: case CTAP_CREDENTIAL_MANAGEMENT:
            *payload = request.data;
            *length = request.length;
            return STEADKEY_PRIVATE_STATUS_OK;
        default:
            return STEADKEY_PRIVATE_STATUS_INVALIDCOMMAND;
    }
}

uint8_t steadkey_private_check_item_budget(const char *operation, cbor_item args, size_t request_length,
    const steadkey_private_item_message_budget **budget)
{
    const cbor_item kind = cbor_key(args, 2);
    *budget = kind.type == 0 && kind.data ? steadkey_private_item_message_budget_for((uint8_t)kind.value) : NULL;
    const bool save = !strcmp(operation, STEADKEY_PRIVATE_OP_ITEM_SAVE);
    if ((save || !strcmp(operation, STEADKEY_PRIVATE_OP_ITEM_READ)) && !*budget)
        return STEADKEY_PRIVATE_STATUS_INVALIDARGUMENT;
    if (save && request_length > (*budget)->save_request_max_bytes)
        return STEADKEY_PRIVATE_STATUS_INVALIDLENGTH;
    return STEADKEY_PRIVATE_STATUS_OK;
}

static const uint8_t *confirmation_bytes(cbor_item item, size_t length)
{
    return item.type == 2 && item.length == length ? item.data : NULL;
}

bool steadkey_private_decode_confirmation(cbor_item args, uint8_t subcommand,
    steadkey_private_confirmation_fields *fields, bool *duplicate)
{
    if (!steadkey_private_internal_argument_fits(args, 2, subcommand, false, duplicate)) return false;
    *fields = (steadkey_private_confirmation_fields){
        .id = confirmation_bytes(cbor_key(args, 3), STEADKEY_MANAGEMENT_ID_BYTES),
        .identity = confirmation_bytes(cbor_key(args, 97), STEADKEY_MANAGEMENT_ID_BYTES),
        .token = confirmation_bytes(cbor_key(args, 99), STEADKEY_MANAGEMENT_TOKEN_BYTES),
    };
    return true;
}

bool steadkey_private_decode_continuation(cbor_item args, steadkey_private_confirmation_fields *fields,
    uint8_t *binding, size_t capacity, size_t *length)
{
    *fields = (steadkey_private_confirmation_fields){
        .id = confirmation_bytes(cbor_field(args, "confirmationId"), STEADKEY_MANAGEMENT_ID_BYTES),
        .identity = confirmation_bytes(cbor_field(args, "identityToken"), STEADKEY_MANAGEMENT_ID_BYTES),
        .token = confirmation_bytes(cbor_field(args, "managementToken"), STEADKEY_MANAGEMENT_TOKEN_BYTES),
    };
    const cbor_item operation = cbor_field(args, "approvedOperation"), approved_args = cbor_field(args, "approvedArgs");
    if (!fields->id || !fields->identity || !fields->token || operation.type != 3 || approved_args.type != 5) return false;
    const steadkey_private_operation_definition *approved =
        steadkey_private_operation_find(operation.data, operation.length);
    /* Preserve the original binding and size limit without materializing the five-field CTAP wrapper. */
    if (!approved || !strcmp(approved->handler, "pinConfirmContinue") ||
        !steadkey_private_write_ctap_arguments(approved, approved_args, binding, capacity, length)) return false;
    const size_t byte_string_header = *length < 24 ? 1 : *length <= UINT8_MAX ? 2 : 3;
    enum { LEGACY_CONTINUE_OVERHEAD = 78 };
    return *length <= CTAP_LIMIT - LEGACY_CONTINUE_OVERHEAD - byte_string_header;
}

bool steadkey_private_decode_reset_envelope(uint64_t operation, cbor_item args, steadkey_private_reset_request *out)
{
    bool duplicate;
    return steadkey_private_internal_argument_fits(args, 1, (int)operation, true, &duplicate) &&
           !duplicate && steadkey_private_decode_reset(operation, args, out);
}


bool steadkey_private_operation_name_valid(const uint8_t *name, size_t length)
{
    if (!length || length > STEADKEY_PRIVATE_MAX_OPERATION_NAME_BYTES || name[0] < 'a' || name[0] > 'z') return false;
    bool previous_dot = false;
    for (size_t i = 1; i < length; i++) {
        uint8_t value = name[i];
        if (value == '.') {
            if (previous_dot || i + 1 == length) return false;
            previous_dot = true;
        } else {
            if (!((value >= 'a' && value <= 'z') || (value >= 'A' && value <= 'Z') ||
                  (value >= '0' && value <= '9'))) return false;
            previous_dot = false;
        }
    }
    return true;
}

uint8_t steadkey_private_confirmation_status_code(steadkey_result result)
{
    switch (result) {
    case STEADKEY_OK: return STEADKEY_CTAP_STATUS_OK;
    case STEADKEY_ERR_CONFIRMATION_BUSY: return STEADKEY_PRIVATE_STATUS_MANAGEMENTBUSY;
    case STEADKEY_ERR_CONFIRMATION_SESSION_MISMATCH:
    case STEADKEY_ERR_CONFIRMATION_REQUEST_NOT_CURRENT:
    case STEADKEY_ERR_CONFIRMATION_EXPIRED:
    case STEADKEY_ERR_RESET_CHALLENGE_NOT_CURRENT: return STEADKEY_PRIVATE_STATUS_MANAGEMENTEXPIRED;
    case STEADKEY_ERR_CONFIRMATION_CANCELLED: return STEADKEY_CTAP_STATUS_CANCELLED;
    case STEADKEY_ERR_CONFIRMATION_PIN_REQUIRED: return STEADKEY_CTAP_STATUS_PIN_REQUIRED;
    case STEADKEY_ERR_CONFIRMATION_NOT_ALLOWED: return STEADKEY_CTAP_STATUS_NOT_ALLOWED;
    case STEADKEY_ERR_CONFIRMATION_PARAMETER_INVALID: return STEADKEY_CTAP_STATUS_INVALID_PARAMETER;
    default: return STEADKEY_CTAP_STATUS_OTHER;
    }
}

uint8_t steadkey_private_resume_status_code(steadkey_result result)
{
    switch (result) {
    case STEADKEY_ERR_CONFIRMATION_OPERATION_MISMATCH: return STEADKEY_CTAP_STATUS_PIN_AUTH_INVALID;
    case STEADKEY_ERR_CONFIRMATION_SESSION_MISMATCH:
    case STEADKEY_ERR_CONFIRMATION_REQUEST_NOT_CURRENT:
    case STEADKEY_ERR_CONFIRMATION_EXPIRED:
    case STEADKEY_ERR_CONFIRMATION_PIN_REQUIRED:
    case STEADKEY_ERR_CONFIRMATION_NOT_ALLOWED: return steadkey_private_confirmation_status_code(result);
    default: return STEADKEY_CTAP_STATUS_OTHER;
    }
}

void steadkey_private_decode_management_proof(cbor_item args, const uint8_t **identity, const uint8_t **token)
{
    *identity = confirmation_bytes(cbor_key(args, 97), STEADKEY_MANAGEMENT_ID_BYTES);
    *token = confirmation_bytes(cbor_key(args, 99), STEADKEY_MANAGEMENT_TOKEN_BYTES);
}

bool steadkey_private_management_binding_valid(const uint8_t *binding, size_t length)
{
    return binding && length >= 2 && length <= CTAP_LIMIT &&
        (binding[0] == CTAP_SETTINGS || binding[0] == CTAP_MANAGEMENT_PIN);
}

bool steadkey_private_binding_matches(const uint8_t *binding, size_t length, uint64_t operation, cbor_item *args)
{
    return length && binding[0] == CTAP_SETTINGS && ctap_parse_map(binding, length, args) &&
        cbor_int_is(cbor_key(*args, 1), operation);
}
