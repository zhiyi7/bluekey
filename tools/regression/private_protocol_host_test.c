#include "protocol/private_record.h"
#include "protocol/steadkey_status.h"
#include "protocol/private_pin.h"
#include "auth/ctap_pin_protocol.h"
#include "auth/ble_access.h"
#include "protocol/steadkey_private_protocol.generated.h"
#include "protocol/cbor.h"
#include "hal/crypto.h"
#include "protocol/private_message.h"
#include "auth/private_session.h"
#include "auth/private_management.h"
#include "protocol/private_dispatch.h"
#include "protocol/private_confirmation.h"
#include "auth/private_protocol_owner.h"
#include "private_protocol_host_stubs.h"

#include <assert.h>
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

static void test_disconnect_owner_generation(void)
{
    steadkey_private_owner_state state = {0};
    steadkey_private_owner_publish(&state, 7, 100);

    steadkey_private_owner_disconnect(&state, 7, 99);
    assert(!steadkey_private_owner_take_disconnect(&state, 7, 100));

    steadkey_private_owner_disconnect(&state, 7, 100);
    steadkey_private_owner_disconnect(&state, 8, 55);
    assert(steadkey_private_owner_take_disconnect(&state, 7, 100));
    assert(!steadkey_private_owner_take_disconnect(&state, 7, 100));

    steadkey_private_owner_publish(&state, 7, 101);
    steadkey_private_owner_disconnect(&state, 7, 100);
    assert(!steadkey_private_owner_take_disconnect(&state, 7, 101));
    steadkey_private_owner_disconnect(&state, 7, 101);
    assert(steadkey_private_owner_take_disconnect(&state, 7, 101));

    steadkey_private_owner_publish(&state, 8, 1);
    steadkey_private_owner_release(&state, 7, 101);
    assert(steadkey_private_owner_is(&state, 8, 1));
}

static void test_ctap_forward_response_boundary(void)
{
    const size_t maximum = STEADKEY_PRIVATE_CTAP_FORWARD_MAX_RESPONSE_BYTES;
    assert(maximum == 2048);
    assert(STEADKEY_PRIVATE_CTAP_FORWARD_MAX_REQUEST_BYTES == 2048);
    assert(steadkey_private_forward_response_fits(1, maximum));
    assert(steadkey_private_forward_response_fits(maximum, maximum));
    assert(!steadkey_private_forward_response_fits(maximum + 1, maximum));

    uint8_t inner[2049], plaintext[2097];
    for (size_t i = 0; i < sizeof(inner); i++) inner[i] = (uint8_t)(i * 17u + 3u);
    cbor_writer response = {.data = plaintext, .capacity = sizeof(plaintext)};
    bool rejected = true;
    assert(steadkey_private_write_forward_response(&response, STEADKEY_PRIVATE_VERSION, UINT64_MAX,
                                                 inner, maximum, maximum,
                                                 sizeof(plaintext), &rejected));
    assert(!rejected);
    assert(response.length == sizeof(plaintext));

    cbor_item envelope;
    assert(cbor_parse(plaintext, response.length, &envelope) && envelope.type == 5 && envelope.value == 4);
    assert(cbor_int_is(cbor_field(envelope, "version"), STEADKEY_PRIVATE_VERSION));
    cbor_item request_id = cbor_field(envelope, "requestId");
    assert(request_id.type == 0 && request_id.value == UINT64_MAX);
    assert(cbor_text_is(cbor_field(envelope, "status"), "ok"));
    cbor_item result = cbor_field(envelope, "result");
    assert(result.type == 2 && result.length == maximum && !memcmp(result.data, inner, maximum));

    response = (cbor_writer){.data = plaintext, .capacity = sizeof(plaintext)};
    rejected = false;
    assert(steadkey_private_write_forward_response(&response, STEADKEY_PRIVATE_VERSION, UINT64_MAX,
                                                 inner, maximum + 1, maximum,
                                                 sizeof(plaintext), &rejected));
    assert(rejected);
    assert(cbor_parse(plaintext, response.length, &envelope));
    assert(cbor_text_is(cbor_field(envelope, "status"), "invalidLength"));
    assert(cbor_field(envelope, "result").type == 7 && cbor_field(envelope, "result").value == 22);
}

static void test_common_error_response_envelope(void)
{
    uint8_t context[96], encoded[256];
    cbor_writer context_writer = {.data = context, .capacity = sizeof(context)};
    cbor_head(&context_writer, 5, 2);
    cbor_text(&context_writer, "requiredBytes"); cbor_int(&context_writer, 4096);
    cbor_text(&context_writer, "availableBytes"); cbor_int(&context_writer, 1024);
    assert(!context_writer.bad);

    cbor_writer writer = {.data = encoded, .capacity = sizeof(encoded)};
    assert(steadkey_private_write_response_with_context(&writer, STEADKEY_PRIVATE_VERSION, 9, true,
        "spaceInsufficient", NULL, 0, context, context_writer.length));
    cbor_item envelope = {0};
    assert(cbor_parse(encoded, writer.length, &envelope) && envelope.type == 5 && envelope.value == 5);
    assert(cbor_int_is(cbor_field(envelope, "version"), STEADKEY_PRIVATE_VERSION));
    assert(cbor_key(envelope, 0).data == NULL);
    assert(cbor_field(envelope, "requestId").value == 9);
    assert(cbor_text_is(cbor_field(envelope, "status"), "spaceInsufficient"));
    assert(cbor_field(envelope, "result").type == 7 && cbor_field(envelope, "result").value == 22);
    cbor_item error_context = cbor_field(envelope, "errorContext");
    assert(error_context.type == 5 && error_context.value == 2);
    assert(cbor_key(error_context, 0).data == NULL);

    context_writer = (cbor_writer){.data = context, .capacity = sizeof(context)};
    cbor_head(&context_writer, 5, 1);
    cbor_text(&context_writer, "field"); cbor_text(&context_writer, "not-a-capacity-field");
    assert(!steadkey_private_write_response_with_context(&writer, STEADKEY_PRIVATE_VERSION, 9, true,
        "spaceInsufficient", NULL, 0, context, context_writer.length));
    context_writer = (cbor_writer){.data = context, .capacity = sizeof(context)};
    cbor_head(&context_writer, 5, 1);
    cbor_text(&context_writer, "requiredBytes"); cbor_text(&context_writer, "not-an-unsigned-integer");
    assert(!steadkey_private_write_response_with_context(&writer, STEADKEY_PRIVATE_VERSION, 9, true,
        "spaceInsufficient", NULL, 0, context, context_writer.length));

    writer = (cbor_writer){.data = encoded, .capacity = sizeof(encoded)};
    assert(!steadkey_private_write_response_with_context(&writer, STEADKEY_PRIVATE_VERSION, 9, true,
        "ok", NULL, 0, context, context_writer.length));
    writer = (cbor_writer){.data = encoded, .capacity = sizeof(encoded)};
    uint8_t result = 1;
    assert(!steadkey_private_write_response_with_context(&writer, STEADKEY_PRIVATE_VERSION, 9, true,
        "other", &result, sizeof(result), NULL, 0));
}

static steadkey_private_link test_link(uint16_t connection, uint32_t generation, uint8_t marker)
{
    steadkey_private_link link = {
        .connection = connection, .generation = generation, .carrier = STEADKEY_PRIVATE_CARRIER_BLE,
        .record_limit = STEADKEY_PRIVATE_MAX_RECORD_BYTES,
    };
    memset(link.peer, marker, sizeof(link.peer));
    return link;
}

static bool start_host_handshake(uint16_t connection, uint32_t generation, uint8_t peer_marker,
                                 uint8_t client_marker, uint8_t session_id[16])
{
    uint8_t client_random[32], client_public[65], device_random[32], device_public[65];
    uint8_t client_kem_public[STEADKEY_MLKEM768_PK_BYTES], client_kem_secret[STEADKEY_MLKEM768_SK_BYTES];
    uint8_t kem_ciphertext[STEADKEY_MLKEM768_CT_BYTES], kem_d[32], kem_z[32], kem_ss[32];
    steadkey_private_link link = test_link(connection, generation, peer_marker);
    memset(client_random, client_marker, sizeof(client_random));
    memset(client_public, 0x04, sizeof(client_public));
    client_public[0] = 4;
    memset(kem_d, client_marker, sizeof(kem_d));
    memset(kem_z, (uint8_t)(client_marker ^ 0x33), sizeof(kem_z));
    assert(steadkey_mlkem768_keypair_derand(client_kem_public, client_kem_secret, kem_d, kem_z) == STEADKEY_OK);
    bool ok = steadkey_private_handshake_begin(&link, client_random, client_public, client_kem_public,
                                              device_random, device_public, kem_ciphertext, session_id);
    if (ok) assert(steadkey_mlkem768_decaps(kem_ss, kem_ciphertext, client_kem_secret) == STEADKEY_OK);
    return ok;
}

static void test_private_handshake_timeout_and_disconnect_recovery(void)
{
    uint8_t session_a[16], session_b[16], session_c[16], session_d[16];
    const int64_t started = 1000000;
    private_protocol_host_time_us = started;
    assert(start_host_handshake(21, 101, 0x21, 0x31, session_a));

    private_protocol_host_time_us = started + 30000000 - 1;
    assert(!start_host_handshake(22, 202, 0x22, 0x32, session_b));
    private_protocol_host_time_us = started + 30000000;
    assert(start_host_handshake(22, 202, 0x22, 0x32, session_b));

    // A disconnect releases the incomplete session before its timeout. A new
    // connection can immediately begin a fresh handshake.
    steadkey_private_disconnect(STEADKEY_PRIVATE_CARRIER_BLE, 22, 202);
    assert(start_host_handshake(23, 303, 0x23, 0x33, session_c));

    // A late disconnect from the previous generation cannot release the new owner.
    steadkey_private_disconnect(STEADKEY_PRIVATE_CARRIER_BLE, 22, 202);
    assert(!start_host_handshake(24, 404, 0x24, 0x34, session_d));

    uint8_t proof[32], device_proof[32];
    steadkey_private_link link = test_link(23, 303, 0x23);
    memset(proof, 0x55, sizeof(proof));
    assert(steadkey_private_handshake_finish(&link, session_c, proof, device_proof));

    private_protocol_host_time_us = started + 30000000 + 30000000;
    assert(!start_host_handshake(24, 404, 0x24, 0x34, session_d));
    private_protocol_host_time_us = started + 30000000 + 1800000000;
    assert(start_host_handshake(24, 404, 0x24, 0x34, session_d));
    steadkey_private_disconnect(STEADKEY_PRIVATE_CARRIER_BLE, 24, 404);
}

static void test_pending_session_survives_relay_tick(void)
{
    uint8_t session_id[16], current[16], proof[32], device_proof[32];
    const steadkey_private_link link = test_link(25, 505, 0x25);
    private_protocol_host_time_us = 2000000;
    memset(proof, 0x55, sizeof(proof));
    assert(start_host_handshake(link.connection, link.generation, 0x25, 0x35, session_id));
    /* The relay task polls this state between handshake.begin and finish. */
    assert(!steadkey_private_session_current(current));
    assert(!steadkey_private_session_is_current(session_id));
    assert(steadkey_private_handshake_finish(&link, session_id, proof, device_proof));
    assert(steadkey_private_session_current(current));
    assert(!memcmp(current, session_id, sizeof(current)));
    assert(steadkey_private_session_is_current(session_id));
    current[0] ^= 1;
    assert(!steadkey_private_session_is_current(current));
    const int64_t admitted = private_protocol_host_time_us;
    private_protocol_host_time_us += (int64_t)STEADKEY_PRIVATE_SESSION_MAX_SECONDS * 1000000 - 1;
    assert(steadkey_private_session_is_current(session_id));
    private_protocol_host_time_us++;
    assert(!steadkey_private_session_is_current(session_id));
    /* Expiration is checked without mutating the transport during dispatch. */
    private_protocol_host_time_us = admitted;
    assert(steadkey_private_session_is_current(session_id));
    steadkey_private_disconnect(link.carrier, link.connection, link.generation);
    assert(!steadkey_private_session_is_current(session_id));
    assert(!steadkey_private_session_current(current));
}

static const uint8_t test_key[32] = {
    0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55,
    0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55,
    0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55,
    0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55,
};

enum { WIRE_BUDGET = 2016, OUTER = 44, HEADER = 64, PIECE = WIRE_BUDGET - HEADER - 16 };

static void put_be(uint8_t *target, size_t width, uint64_t value)
{
    while (width) {
        target[--width] = (uint8_t)value;
        value >>= 8;
    }
}

static size_t make_record_operation(uint8_t record[2048], bool encrypted, uint64_t sequence,
                                    const char *operation, uint32_t id, uint32_t index,
                                    uint32_t count, uint32_t total, uint32_t offset,
                                    const uint8_t *body, size_t length)
{
    memset(record, 0, 2048);
    memcpy(record, "SKPR", 4);
    record[4] = 2;
    record[5] = encrypted ? 0 : 2;
    record[30] = (uint8_t)strlen(operation);
    memcpy(record + 31, operation, record[30]);
    size_t outer = 33 + record[30];
    size_t header = outer + 20;
    put_be(record + outer - 2, 2, length + (encrypted ? 16 : 0));
    put_be(record + outer, 4, id);
    put_be(record + outer + 4, 4, index);
    put_be(record + outer + 8, 4, count);
    put_be(record + outer + 12, 4, total);
    put_be(record + outer + 16, 4, offset);
    if (!encrypted) {
        memcpy(record + header, body, length);
        return header + length;
    }
    memset(record + 6, 0x55, 16);
    put_be(record + 22, 8, sequence);
    uint8_t nonce[12];
    memset(nonce, 0x55, sizeof(nonce));
    uint8_t encoded_sequence[8];
    put_be(encoded_sequence, sizeof(encoded_sequence), sequence);
    for (size_t i = 0; i < 8; i++) nonce[i + 4] ^= encoded_sequence[i];
    assert(steadkey_gcm_key(true, test_key, sizeof(test_key), nonce, record, header,
                         body, length, record + header, 2048 - header) == STEADKEY_OK);
    return header + length + 16;
}

static size_t make_record(uint8_t record[2048], bool encrypted, uint64_t sequence, uint32_t id, uint32_t index,
                          uint32_t count, uint32_t total, uint32_t offset, const uint8_t *body, size_t length)
{
    return make_record_operation(record, encrypted, sequence,
        encrypted ? "device.info" : "device.hello", id, index, count, total, offset, body, length);
}

static struct {
    unsigned calls, sends;
    bool encrypted;
    size_t length, last_length;
    uint8_t body[4096], reply[2048];
} exchange;

static size_t dispatch_echo(void *context, const steadkey_private_link *link, bool encrypted, const char *operation,
                            const uint8_t *message, size_t length, uint8_t *response, size_t capacity)
{
    (void)context; (void)link;
    assert(!strcmp(operation, encrypted ? "device.info" : "device.hello"));
    assert(length <= capacity && length <= sizeof(exchange.body));
    exchange.calls++;
    exchange.length = length;
    exchange.encrypted = encrypted;
    memcpy(exchange.body, message, length);
    memcpy(response, message, length);
    return length;
}

static bool save_response(void *context, const uint8_t *record, size_t length)
{
    (void)context;
    assert(length <= WIRE_BUDGET);
    exchange.sends++;
    exchange.last_length = length;
    memcpy(exchange.reply, record, length);
    return true;
}

static void accept(const steadkey_private_link *link, const uint8_t *record, size_t length)
{
    steadkey_private_receive(link, record, length, dispatch_echo, save_response, NULL);
}

static void test_fragment_exchange(void)
{
    const steadkey_private_link link = test_link(30, 505, 0x31);
    uint8_t record[2048], body[4096 + 1], id[16], proof[32], device_proof[32];
    for (size_t i = 0; i < sizeof(body); i++) body[i] = (uint8_t)(i * 17 + 11);
    size_t size = make_record(record, false, 0, 7, 0, 1, 2, 0, body, 2);
    accept(&link, record, size);
    assert(exchange.calls == 1 && exchange.sends == 1 && !exchange.encrypted);
    assert(exchange.last_length == size);
    record[5] = 3;
    assert(!memcmp(record, exchange.reply, size));
    record[5] = 2;
    record[4] = 1;
    accept(&link, record, size);
    size = make_record(record, false, 0, 7, 0, 2, 3, 0, body, 2);
    accept(&link, record, size);
    assert(exchange.calls == 1);

    memset(proof, 0x55, sizeof(proof));
    assert(start_host_handshake(link.connection, link.generation, 0x31, 0x41, id));
    assert(steadkey_private_handshake_finish(&link, id, proof, device_proof));
    size = make_record(record, true, 0, 1, 0, 3, 4096, 0, body, PIECE);
    assert(size == WIRE_BUDGET);
    accept(&link, record, size);
    accept(&link, record, size); // Exact duplicate is never appended.
    assert(exchange.calls == 1 && exchange.sends == 1);
    size = make_record(record, true, 1, 1, 1, 3, 4096, PIECE, body + PIECE, PIECE);
    steadkey_private_link other = link;
    other.carrier++;
    accept(&other, record, size);
    assert(exchange.calls == 1);
    accept(&link, record, size);
    size = make_record(record, true, 2, 1, 2, 3, 4096, 2 * PIECE, body + 2 * PIECE, 4096 - 2 * PIECE);
    accept(&link, record, size);
    assert(exchange.calls == 2 && exchange.sends == 4 && exchange.encrypted && exchange.length == 4096);
    assert(!memcmp(exchange.body, body, 4096));
    const uint8_t last_fragment[] = {0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3,
                                     0, 0, 0x10, 0, 0, 0, 0x0f, 0x20};
    assert(!memcmp(exchange.reply + OUTER, last_fragment, sizeof(last_fragment)));
    accept(&link, record, size);
    assert(exchange.calls == 2 && exchange.sends == 4);

    size = make_record(record, true, 3, 4, 0, 1, PIECE + 1, 0, body, PIECE + 1);
    assert(size == WIRE_BUDGET + 1);
    accept(&link, record, size);
    size = make_record(record, true, 3, 4, 0, 2, 4097, 0, body, PIECE);
    accept(&link, record, size);
    assert(exchange.calls == 2);

    // An otherwise valid fragment is discarded when any authenticated header
    // byte changes, and that failure clears the pending logical message.
    size = make_record(record, true, 4, 5, 0, 2, 4, 0, body, 2);
    accept(&link, record, size);
    size = make_record(record, true, 5, 5, 1, 2, 4, 2, body + 2, 2);
    record[OUTER + 3] ^= 1;
    accept(&link, record, size);
    record[OUTER + 3] ^= 1;
    accept(&link, record, size);
    assert(exchange.calls == 2);

    // Each malformed continuation terminates assembly, even if the missing
    // fragment arrives later with the next valid AEAD record sequence.
    const uint32_t bad[][5] = {{2, 2, 4, 2, 2}, {1, 3, 4, 2, 1}, {1, 2, 4, 3, 1}, {1, 2, 5, 2, 2}};
    uint64_t sequence = 6;
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        uint32_t message_id = sequence + 1;
        size = make_record(record, true, sequence++, message_id, 0, 2, 4, 0, body, 2);
        accept(&link, record, size);
        size = make_record(record, true, sequence++, message_id, bad[i][0], bad[i][1], bad[i][2],
                           bad[i][3], body + 2, bad[i][4]);
        accept(&link, record, size);
        size = make_record(record, true, sequence++, message_id, 1, 2, 4, 2, body + 2, 2);
        accept(&link, record, size);
        assert(exchange.calls == 2);
    }
    uint32_t message_id = sequence + 1;
    size = make_record(record, true, sequence++, message_id, 0, 2, 4, 0, body, 2);
    accept(&link, record, size);
    private_protocol_host_time_us += STEADKEY_PRIVATE_FRAGMENT_IDLE_TIMEOUT_MS * INT64_C(1000);
    steadkey_private_tick();
    size = make_record(record, true, sequence++, message_id, 1, 2, 4, 2, body + 2, 2);
    accept(&link, record, size);
    assert(exchange.calls == 2);

    message_id = sequence + 1;
    size = make_record(record, true, sequence + 1, message_id, 0, 1, 2, 0, body, 2);
    accept(&link, record, size);
    assert(exchange.calls == 2);
    size = make_record(record, true, sequence++, message_id, 0, 1, 2, 0, body, 2);
    record[OUTER + 3] ^= 0x40; // Still valid structurally, but its tag authenticates the original ID.
    accept(&link, record, size);
    assert(exchange.calls == 2);
    record[OUTER + 3] ^= 0x40;
    accept(&link, record, size);
    uint8_t reply[2048];
    memcpy(reply, exchange.reply, exchange.last_length);
    accept(&link, record, size);
    assert(exchange.calls == 3 && exchange.sends == 6);
    assert(!memcmp(reply, exchange.reply, exchange.last_length));
    size = make_record(record, true, sequence++, message_id, 0, 1, 2, 0, body, 2);
    accept(&link, record, size);
    assert(exchange.calls == 3 && exchange.sends == 6);

    message_id = sequence + 1;
    size = make_record(record, true, sequence++, message_id, 0, 2, 4, 0, body, 2);
    accept(&link, record, size);
    steadkey_private_disconnect(link.carrier, link.connection, link.generation);
    steadkey_private_tick();
    size = make_record(record, true, sequence, message_id, 1, 2, 4, 2, body + 2, 2);
    accept(&link, record, size);
    assert(exchange.calls == 3 && exchange.sends == 6);
}

typedef struct {
    unsigned dispatches, response_records;
    size_t request_length, response_total, response_offset;
    uint32_t response_count, response_next_index;
    bool item_save;
} budget_exchange;

static size_t dispatch_item_budget(void *context, const steadkey_private_link *link, bool encrypted,
                                  const char *operation, const uint8_t *message, size_t length,
                                  uint8_t *response, size_t capacity)
{
    (void)link;
    budget_exchange *state = context;
    assert(encrypted && capacity >= 256);
    state->dispatches++;
    state->request_length = length;
    if (!strcmp(operation, STEADKEY_PRIVATE_OP_ITEM_SAVE)) {
        cbor_item envelope = {0};
        assert(cbor_parse(message, length, &envelope) && envelope.type == 5 && envelope.value == 3);
        assert(cbor_int_is(cbor_field(envelope, "version"), STEADKEY_PRIVATE_VERSION));
        cbor_item request_id = cbor_field(envelope, "requestId");
        cbor_item args = cbor_field(envelope, "args"), fields = cbor_key(args, 5);
        cbor_item note = cbor_key(fields, 31), business_id = cbor_key(args, 8);
        assert(request_id.type == 0 && request_id.value == UINT64_C(0x1020304050607080));
        assert(note.type == 3 && note.length == 16384);
        assert(business_id.type == 2 && business_id.length == 16);
        assert(request_id.value != UINT64_MAX && business_id.data[0] == 0x5a);
        state->item_save = true;
        cbor_writer writer = {.data = response, .capacity = capacity};
        cbor_head(&writer, 5, 1); cbor_int(&writer, 1); cbor_bool(&writer, true);
        assert(!writer.bad);
        return writer.length;
    }
    assert(!strcmp(operation, STEADKEY_PRIVATE_OP_ITEM_READ));
    cbor_item envelope = {0};
    assert(cbor_parse(message, length, &envelope) && envelope.type == 5);
    cbor_item args = cbor_field(envelope, "args");
    cbor_item kind = cbor_key(args, 2);
    assert(kind.type == 0 && kind.value >= 1 && kind.value <= 3);
    const steadkey_private_item_message_budget *budget = steadkey_private_item_message_budget_for(kind.value);
    assert(budget && capacity == budget->read_response_max_bytes);
    memset(response, 0x6c, capacity);
    return capacity;
}

static bool capture_budget_response(void *context, const uint8_t *record, size_t length)
{
    budget_exchange *state = context;
    assert(length <= WIRE_BUDGET && record[5] == 1);
    size_t operation_length = record[30];
    size_t outer = 33 + operation_length;
    const uint8_t *fragment = record + outer;
    uint32_t index = (uint32_t)fragment[4] << 24 | (uint32_t)fragment[5] << 16 |
                     (uint32_t)fragment[6] << 8 | fragment[7];
    uint32_t count = (uint32_t)fragment[8] << 24 | (uint32_t)fragment[9] << 16 |
                     (uint32_t)fragment[10] << 8 | fragment[11];
    uint32_t total = (uint32_t)fragment[12] << 24 | (uint32_t)fragment[13] << 16 |
                     (uint32_t)fragment[14] << 8 | fragment[15];
    uint32_t offset = (uint32_t)fragment[16] << 24 | (uint32_t)fragment[17] << 16 |
                      (uint32_t)fragment[18] << 8 | fragment[19];
    uint16_t payload = (uint16_t)((uint16_t)record[31 + operation_length] << 8 |
                                  record[32 + operation_length]);
    size_t piece = payload - 16;
    assert(index == state->response_next_index && offset == state->response_offset);
    if (!index) {
        state->response_count = count;
        state->response_total = total;
    }
    assert(count == state->response_count && total == state->response_total);
    state->response_next_index++;
    state->response_offset += piece;
    state->response_records++;
    return true;
}

static void test_operation_budget_fragments(void)
{
    const steadkey_private_link link = test_link(41, 606, 0x41);
    uint8_t session_id[16], proof[32], device_proof[32];
    memset(proof, 0x55, sizeof(proof));
    assert(start_host_handshake(link.connection, link.generation, 0x41, 0x51, session_id));
    assert(steadkey_private_handshake_finish(&link, session_id, proof, device_proof));

    uint8_t *message = malloc(STEADKEY_PRIVATE_FRAGMENT_MAX_REQUEST_BYTES);
    assert(message);
    uint8_t note[16384], operation_id[16] = {0x5a}, management[32] = {0x35};
    memset(note, 'N', sizeof(note));
    cbor_writer writer = {.data = message, .capacity = STEADKEY_PRIVATE_FRAGMENT_MAX_REQUEST_BYTES};
    cbor_head(&writer, 5, 3);
    cbor_text(&writer, "version"); cbor_int(&writer, STEADKEY_PRIVATE_VERSION);
    cbor_text(&writer, "requestId"); cbor_head(&writer, 0, UINT64_C(0x1020304050607080));
    cbor_text(&writer, "args"); cbor_head(&writer, 5, 4);
    cbor_int(&writer, 2); cbor_int(&writer, 3);
    cbor_int(&writer, 5); cbor_head(&writer, 5, 3);
    cbor_int(&writer, 5); cbor_text(&writer, "transport boundary");
    cbor_int(&writer, 30); cbor_int(&writer, 0);
    cbor_int(&writer, 31); cbor_text_bytes(&writer, note, sizeof(note));
    cbor_int(&writer, 8); cbor_bytes(&writer, operation_id, sizeof(operation_id));
    cbor_int(&writer, 99); cbor_bytes(&writer, management, sizeof(management));
    assert(!writer.bad && writer.length <= STEADKEY_PRIVATE_FRAGMENT_MAX_REQUEST_BYTES);

    budget_exchange save = {0};
    uint8_t record[2048];
    size_t piece_limit = WIRE_BUDGET - (33 + strlen(STEADKEY_PRIVATE_OP_ITEM_SAVE) + 20) - 16;
    uint32_t count = (uint32_t)((writer.length + piece_limit - 1) / piece_limit);
    uint64_t sequence = 0;
    for (uint32_t index = 0, offset = 0; index < count; index++) {
        size_t piece = writer.length - offset < piece_limit ? writer.length - offset : piece_limit;
        size_t length = make_record_operation(record, true, sequence++, STEADKEY_PRIVATE_OP_ITEM_SAVE,
            1, index, count, writer.length, offset, message + offset, piece);
        steadkey_private_receive(&link, record, length, dispatch_item_budget,
                                capture_budget_response, &save);
        offset += (uint32_t)piece;
    }
    assert(save.dispatches == 1 && save.item_save && save.request_length == writer.length);
    assert(save.response_records == 1 && save.response_total < 256 && save.response_offset == save.response_total);

    for (uint8_t kind = 1; kind <= 3; kind++) {
        budget_exchange read = {0};
        uint8_t read_message[128], item_id[16] = {0x31}; item_id[0] += kind;
        cbor_writer read_writer = {.data = read_message, .capacity = sizeof(read_message)};
        cbor_head(&read_writer, 5, 3);
        cbor_text(&read_writer, "version"); cbor_int(&read_writer, STEADKEY_PRIVATE_VERSION);
        cbor_text(&read_writer, "requestId"); cbor_int(&read_writer, 17 + kind);
        cbor_text(&read_writer, "args"); cbor_head(&read_writer, 5, 3);
        cbor_int(&read_writer, 2); cbor_int(&read_writer, kind);
        cbor_int(&read_writer, 3); cbor_bytes(&read_writer, item_id, sizeof(item_id));
        cbor_int(&read_writer, 4); cbor_int(&read_writer, 1);
        assert(!read_writer.bad);
        size_t length = make_record_operation(record, true, sequence++, STEADKEY_PRIVATE_OP_ITEM_READ,
            1 + kind, 0, 1, read_writer.length, 0, read_message, read_writer.length);
        steadkey_private_receive(&link, record, length, dispatch_item_budget,
                                capture_budget_response, &read);
        const steadkey_private_item_message_budget *budget = steadkey_private_item_message_budget_for(kind);
        assert(read.dispatches == 1 && read.request_length == read_writer.length);
        assert(read.response_total == budget->read_response_max_bytes &&
               read.response_offset == read.response_total && read.response_records > 1 &&
               read.response_records == read.response_count);
    }
    free(message);
    steadkey_private_disconnect(link.carrier, link.connection, link.generation);
}

static unsigned resumed_operations;
static bool resume_cancelled;
static int64_t resume_now = 10;

static bool resume_link_cancelled(void *context)
{
    (void)context;
    return resume_cancelled;
}

/* Install only the legacy application boundary. Protocol decoding, session
 * ownership and one-shot authorization below all use production source. */
static size_t stub_management_resume(const uint8_t *id, const uint8_t *identity, const uint8_t *token,
    const uint8_t *binding, size_t length, uint8_t response[CTAP_LIMIT], const ctap_ui *ui)
{
    const steadkey_management_resume_result result = steadkey_management_confirmation_consume(
        ui, true, resume_now, id, identity, token, binding, length);
    switch (result) {
    case STEADKEY_OK: resumed_operations++; response[0] = 0; break;
    case STEADKEY_ERR_CONFIRMATION_SESSION_MISMATCH:
    case STEADKEY_ERR_CONFIRMATION_REQUEST_NOT_CURRENT:
    case STEADKEY_ERR_CONFIRMATION_EXPIRED: response[0] = 0xe2; break;
    case STEADKEY_ERR_CONFIRMATION_PIN_REQUIRED: response[0] = 0x36; break;
    case STEADKEY_ERR_CONFIRMATION_NOT_ALLOWED: response[0] = 0x30; break;
    case STEADKEY_ERR_CONFIRMATION_OPERATION_MISMATCH: response[0] = 0x33; break;
    }
    return 1;
}

size_t steadkey_private_pin_resume(const uint8_t *id, const uint8_t *identity, const uint8_t *token,
    const uint8_t *binding, size_t length, uint8_t out[CTAP_LIMIT], const ctap_ui *ui)
{
    return stub_management_resume(id, identity, token, binding, length, out, ui);
}

size_t steadkey_private_confirmation_reject_continue(const uint8_t *id, const uint8_t *identity,
    const uint8_t *token, const uint8_t *binding, size_t length, uint8_t out[CTAP_LIMIT], const ctap_ui *ui)
{
    size_t result = stub_management_resume(id, identity, token,
        steadkey_private_management_binding_valid(binding, length) ? binding : NULL, length, out, ui);
    if (result && out[0] == STEADKEY_CTAP_STATUS_OK) out[0] = STEADKEY_CTAP_STATUS_INVALID_COMMAND;
    return result;
}


static unsigned fido_dispatches, passkey_dispatches;

size_t steadkey_fido_cbor_request(const uint8_t *request, size_t length, uint8_t response[CTAP_LIMIT], const ctap_ui *ui)
{
    assert(ui->private_session_ready && request && length);
    assert(request[0] == 0x04 || request[0] == CTAP_MAC_CATALOG || request[0] == CTAP_MAC_RESUME);
    fido_dispatches++;
    response[0] = STEADKEY_CTAP_STATUS_OK;
    return 1;
}

static unsigned direct_settings_dispatches;

uint8_t steadkey_private_settings_request(cbor_item args, cbor_writer *reply, const ctap_ui *ui)
{
    (void)args; (void)reply; (void)ui;
    assert(ui->private_session_ready && cbor_key(args, 1).type == 0);
    ++direct_settings_dispatches;
    return STEADKEY_CTAP_STATUS_OK;
}

uint8_t steadkey_private_device_hello(cbor_writer *reply, const ctap_ui *ui)
{
    (void)reply; (void)ui;
    return STEADKEY_CTAP_STATUS_INVALID_COMMAND;
}

uint8_t steadkey_private_passkey_request(uint64_t operation, cbor_item args, cbor_writer *reply, const ctap_ui *ui)
{
    assert(ui->private_session_ready && cbor_int_is(cbor_key(args, 1), operation));
    assert(operation == STEADKEY_PRIVATE_BUSINESS_PASSKEY_READ ||
           operation == STEADKEY_PRIVATE_BUSINESS_PASSKEY_LIST ||
           operation == STEADKEY_PRIVATE_BUSINESS_PASSKEY_DELETE);
    passkey_dispatches++;
    cbor_head(reply, 5, 0);
    return STEADKEY_CTAP_STATUS_OK;
}

static unsigned direct_pin_dispatches;

size_t steadkey_private_pin_request(const uint8_t *binding, size_t length, uint8_t response[CTAP_LIMIT],
    const ctap_ui *ui)
{
    (void)ui;
    cbor_item args;
    assert(length > 1 && cbor_parse(binding + 1, length - 1, &args));
    if (binding[0] == CTAP_MANAGEMENT_PIN) {
        assert(cbor_int_is(cbor_key(args, 1), 1));
        const cbor_item subcommand = cbor_key(args, 2);
        assert(subcommand.type == 0 && subcommand.value >= 3 && subcommand.value <= 5);
    } else {
        assert(binding[0] == CTAP_SETTINGS);
        assert(cbor_int_is(cbor_key(args, 1), STEADKEY_PRIVATE_BUSINESS_VAULT_LOCK));
    }
    ++direct_pin_dispatches;
    response[0] = STEADKEY_CTAP_STATUS_OK;
    return 1;
}

static void test_private_pin_dispatch(void)
{
    const steadkey_private_link link = test_link(48, 701, 0x43);
    private_protocol_host_time_us = 10;
    uint8_t session[16], proof[32], reply[32];
    memset(proof, 0x55, sizeof(proof));
    assert(start_host_handshake(link.connection, link.generation, 0x43, 0x51, session));
    assert(steadkey_private_handshake_finish(&link, session, proof, reply));
    const ctap_ui ui = {.mac_peer_id = link.peer};
    const char *const ops[] = {STEADKEY_PRIVATE_OP_PIN_SET, STEADKEY_PRIVATE_OP_PIN_CHANGE,
        STEADKEY_PRIVATE_OP_PIN_LOGIN, STEADKEY_PRIVATE_OP_VAULT_LOCK};
    for (size_t i = 0; i < sizeof(ops) / sizeof(ops[0]); ++i) {
        uint8_t request[64], response[128];
        cbor_writer writer = {.data = request, .capacity = sizeof(request)};
        cbor_head(&writer, 5, 3);
        cbor_text(&writer, "version"); cbor_int(&writer, STEADKEY_PRIVATE_VERSION);
        cbor_text(&writer, "requestId"); cbor_int(&writer, 12);
        cbor_text(&writer, "args"); cbor_head(&writer, 5, 0);
        const size_t n = steadkey_private_dispatch_message(&link, true, ops[i], request, writer.length,
                                                          response, sizeof(response), &ui);
        cbor_item envelope;
        assert(n && cbor_parse(response, n, &envelope));
        assert(cbor_text_is(cbor_field(envelope, "status"), "ok"));
        assert(direct_pin_dispatches == i + 1);
    }
    steadkey_private_disconnect(link.carrier, link.connection, link.generation);
}

static void test_fido_routes_skip_legacy_settings(void)
{
    const steadkey_private_link link = test_link(48, 702, 0x43);
    private_protocol_host_time_us = 10;
    uint8_t session[16], proof[32], reply[32];
    memset(proof, 0x55, sizeof(proof));
    assert(start_host_handshake(link.connection, link.generation, 0x43, 0x51, session));
    assert(steadkey_private_handshake_finish(&link, session, proof, reply));
    const ctap_ui ui = {.mac_peer_id = link.peer};
    const char *const ops[] = {STEADKEY_PRIVATE_OP_CTAP_FORWARD, STEADKEY_PRIVATE_OP_PASSKEY_CATALOG,
        STEADKEY_PRIVATE_OP_PIN_RESUMETOKEN, STEADKEY_PRIVATE_OP_PASSKEY_READ, STEADKEY_PRIVATE_OP_PASSKEY_LIST,
        STEADKEY_PRIVATE_OP_PASSKEY_DELETE, STEADKEY_PRIVATE_OP_TOTP_VIEW_OPEN};
    for (size_t i = 0; i < sizeof(ops) / sizeof(ops[0]); ++i) {
        uint8_t request[96], response[160];
        cbor_writer writer = {.data = request, .capacity = sizeof(request)};
        cbor_head(&writer, 5, 3);
        cbor_text(&writer, "version"); cbor_int(&writer, STEADKEY_PRIVATE_VERSION);
        cbor_text(&writer, "requestId"); cbor_int(&writer, i + 1);
        cbor_text(&writer, "args"); cbor_head(&writer, 5, i == 0 ? 1 : 0);
        if (i == 0) {
            const uint8_t get_info = 0x04;
            cbor_text(&writer, "request"); cbor_bytes(&writer, &get_info, sizeof(get_info));
        }
        const size_t n = steadkey_private_dispatch_message(&link, true, ops[i], request, writer.length,
                                                          response, sizeof(response), &ui);
        cbor_item envelope;
        assert(n && cbor_parse(response, n, &envelope));
        assert(cbor_text_is(cbor_field(envelope, "status"), "ok"));
    }
    assert(fido_dispatches == 3 && passkey_dispatches == 3);
    steadkey_private_disconnect(link.carrier, link.connection, link.generation);
}

static void test_settings_direct_route(void)
{
    const steadkey_private_link link = test_link(48, 703, 0x43);
    private_protocol_host_time_us = 10;
    uint8_t session[16], proof[32], reply[32];
    memset(proof, 0x55, sizeof(proof));
    assert(start_host_handshake(link.connection, link.generation, 0x43, 0x51, session));
    assert(steadkey_private_handshake_finish(&link, session, proof, reply));
    const ctap_ui ui = {.mac_peer_id = link.peer};
    const char *const ops[] = {STEADKEY_PRIVATE_OP_SETTINGS_READ, STEADKEY_PRIVATE_OP_DEVICE_LIGHT_STOP};
    for (size_t i = 0; i < sizeof(ops) / sizeof(ops[0]); ++i) {
        uint8_t request[96], response[160];
        cbor_writer writer = {.data = request, .capacity = sizeof(request)};
        cbor_head(&writer, 5, 3);
        cbor_text(&writer, "version"); cbor_int(&writer, STEADKEY_PRIVATE_VERSION);
        cbor_text(&writer, "requestId"); cbor_int(&writer, i + 1);
        cbor_text(&writer, "args"); cbor_head(&writer, 5, 0);
        const size_t n = steadkey_private_dispatch_message(&link, true, ops[i], request, writer.length,
            response, sizeof(response), &ui);
        cbor_item envelope;
        assert(n && cbor_parse(response, n, &envelope));
        assert(cbor_text_is(cbor_field(envelope, "status"), "ok"));
    }
    assert(direct_settings_dispatches == 2);
    steadkey_private_disconnect(link.carrier, link.connection, link.generation);
}

uint8_t steadkey_private_item_request(uint64_t operation, cbor_item args, cbor_writer *reply, const ctap_ui *ui)
{
    (void)operation; (void)args; (void)reply; (void)ui;
    return 0x01;
}

uint8_t steadkey_private_autofill_request(uint64_t operation, cbor_item args, cbor_writer *reply, const ctap_ui *ui)
{
    (void)operation; (void)args; (void)reply; (void)ui;
    return 0x01;
}

void ctap_private_session_update(bool ready, const uint8_t session_id[16])
{
    (void)ready; (void)session_id;
}

static void expect_management_resume(const steadkey_private_link *link, const ctap_ui *ui,
    const uint8_t id[16], const uint8_t identity[16], const uint8_t token[32], uint8_t kind, uint8_t status)
{
    uint8_t message[256], response[512];
    cbor_writer request = {.data = message, .capacity = sizeof(message)};
    cbor_head(&request, 5, 3);
    cbor_text(&request, "version"); cbor_int(&request, STEADKEY_PRIVATE_VERSION);
    cbor_text(&request, "requestId"); cbor_int(&request, 17);
    cbor_text(&request, "args"); cbor_head(&request, 5, 5);
    cbor_text(&request, "confirmationId"); cbor_bytes(&request, id, 16);
    cbor_text(&request, "identityToken"); cbor_bytes(&request, identity, 16);
    cbor_text(&request, "managementToken"); cbor_bytes(&request, token, 32);
    cbor_text(&request, "approvedOperation"); cbor_text(&request, STEADKEY_PRIVATE_OP_ITEM_VIEW_OPEN);
    cbor_text(&request, "approvedArgs"); cbor_head(&request, 5, 1);
    cbor_int(&request, 2); cbor_int(&request, kind);
    assert(!request.bad);

    size_t n = steadkey_private_dispatch_message(link, true, STEADKEY_PRIVATE_OP_PIN_CONFIRM_CONTINUE,
        message, request.length, response, sizeof(response), ui);
    cbor_item envelope;
    assert(n && cbor_parse(response, n, &envelope));
    assert(cbor_int_is(cbor_field(envelope, "requestId"), 17));
    assert(cbor_text_is(cbor_field(envelope, "status"), steadkey_private_status_name_for(status)));
}

static void test_private_management_resume(void)
{
    private_protocol_host_time_us = resume_now;
    const steadkey_private_link link = test_link(48, 701, 0x43);
    uint8_t session_id[16], proof[32], device_proof[32];
    memset(proof, 0x55, sizeof(proof));
    assert(start_host_handshake(link.connection, link.generation, 0x43, 0x51, session_id));
    assert(steadkey_private_handshake_finish(&link, session_id, proof, device_proof));
    uint8_t id[16] = {0x11}, identity[16] = {0x22}, token[32] = {0x33}, backup[32] = {0};
    uint8_t invalid_token[32] = {0};
    ctap_pin_cache cache = {.generation = link.generation};
    const ctap_ui ui = {.mac_peer_id = link.peer, .pin_cache = &cache, .cancelled = resume_link_cancelled};
    steadkey_management_bind(cache.generation, link.peer, identity, session_id, token, backup);
    const ctap_ui bound_ui = {.mac_peer_id = link.peer, .pin_cache = &cache, .cancelled = resume_link_cancelled,
                            .private_session_ready = true, .private_session_id = session_id};
    steadkey_confirmation_status snapshot;
    assert(steadkey_management_confirmation_begin(&bound_ui, STEADKEY_CONFIRMATION_PIN, 20,
        resume_now, NULL, NULL, 0) == STEADKEY_OK);
    assert(steadkey_management_confirmation_status(resume_now, &snapshot) == STEADKEY_OK);
    assert(!steadkey_management_pin_entry_authorized(&ui, resume_now, snapshot.id, snapshot.identity));
    assert(!steadkey_management_pin_entry_authorized(&bound_ui, resume_now, snapshot.id, identity));
    assert(!steadkey_management_pin_entry_authorized(&bound_ui, 20, snapshot.id, snapshot.identity));
    assert(steadkey_management_pin_entry_authorized(&bound_ui, resume_now, snapshot.id, snapshot.identity));
    steadkey_management_confirmation_clear();

    const uint8_t pin_change[] = {CTAP_MANAGEMENT_PIN, 0xa2, 1, 1, 2, 4};
    assert(steadkey_management_pin_change_begin(&bound_ui, true, resume_now, resume_now,
        invalid_token, identity, pin_change, sizeof(pin_change), &snapshot) == STEADKEY_ERR_CONFIRMATION_PIN_REQUIRED);
    assert(steadkey_management_confirmation_kind() == STEADKEY_CONFIRMATION_NONE);
    assert(steadkey_management_pin_change_begin(&bound_ui, true, resume_now, resume_now,
        token, identity, pin_change, sizeof(pin_change), &snapshot) == STEADKEY_OK);
    assert(snapshot.remaining_ms == 90000 && !snapshot.touched);
    memcpy(id, snapshot.id, sizeof(id));
    assert(steadkey_management_confirmation_consume(&bound_ui, true, resume_now, id, identity, token,
        pin_change, sizeof(pin_change)) == STEADKEY_ERR_CONFIRMATION_NOT_ALLOWED);
    steadkey_management_confirmation_note_touch(resume_now);
    assert(steadkey_management_confirmation_consume(&bound_ui, true, resume_now, id, identity, token,
        pin_change, sizeof(pin_change)) == STEADKEY_OK);
    assert(steadkey_management_confirmation_consume(&bound_ui, true, resume_now, id, identity, token,
        pin_change, sizeof(pin_change)) == STEADKEY_ERR_CONFIRMATION_SESSION_MISMATCH);

    /* Original normalized item.view.open: settings command, {2: 1, 1: 41}. */
    const uint8_t original[] = {CTAP_SETTINGS, 0xa2, 2, 1, 1, 0x18, 41};
    assert(steadkey_management_confirmation_begin(&bound_ui, STEADKEY_CONFIRMATION_OPERATION, 20,
        resume_now, identity, original, sizeof(original)) == STEADKEY_OK);
    assert(steadkey_management_confirmation_status(resume_now, &snapshot) == STEADKEY_OK);
    memcpy(id, snapshot.id, sizeof(id));

    expect_management_resume(&link, &ui, id, identity, token, 1, 0x30);
    steadkey_management_confirmation_note_touch(20);
    assert(steadkey_management_confirmation_status(resume_now, &snapshot) == STEADKEY_OK && !snapshot.touched);
    steadkey_management_confirmation_note_touch(resume_now);
    assert(steadkey_management_confirmation_status(resume_now, &snapshot) == STEADKEY_OK && snapshot.touched);
    resume_now = 20;
    expect_management_resume(&link, &ui, id, identity, token, 1, 0xe2);
    resume_now = 10;
    expect_management_resume(&link, &ui, id, identity, invalid_token, 1, 0x36);
    expect_management_resume(&link, &ui, id, identity, token, 2, 0x33);
    resume_cancelled = true;
    expect_management_resume(&link, &ui, id, identity, token, 1, 0x30);
    resume_cancelled = false;
    assert(!resumed_operations && steadkey_management_confirmation_kind() == STEADKEY_CONFIRMATION_OPERATION);
    expect_management_resume(&link, &ui, id, identity, token, 1, 0);
    expect_management_resume(&link, &ui, id, identity, token, 1, 0xe2);
    assert(resumed_operations == 1 && steadkey_management_confirmation_kind() == STEADKEY_CONFIRMATION_NONE);
    steadkey_management_clear();
    steadkey_private_disconnect(link.carrier, link.connection, link.generation);
}

static unsigned admitted_logins;

size_t steadkey_private_confirmation_control(steadkey_confirmation_action action,
    const uint8_t *id, const uint8_t *identity, const uint8_t *token,
    uint8_t response[CTAP_LIMIT], const ctap_ui *ui)
{
    steadkey_confirmation_status snapshot;
    const steadkey_confirmation_result result = steadkey_management_confirmation_control(
        ui, action, resume_now, true, true, id, identity, token, &snapshot);
    cbor_writer writer = {.data = response + 1, .capacity = CTAP_LIMIT - 1};
    switch (result) {
    case STEADKEY_OK:
        response[0] = 0;
        if (action == STEADKEY_CONFIRM_OPEN || action == STEADKEY_CONFIRM_POLL)
            steadkey_private_write_confirmation_status(&writer, snapshot.id, snapshot.remaining_ms, snapshot.touched,
                action == STEADKEY_CONFIRM_OPEN ? snapshot.identity : NULL);
        break;
    case STEADKEY_CONFIRM_RUN_LOGIN: {
        uint8_t encrypted[STEADKEY_MANAGEMENT_TOKEN_WIRE_BYTES];
        const steadkey_confirmation_result issued = steadkey_management_finish_login(ui, encrypted);
        assert(issued == STEADKEY_OK);
        admitted_logins++;
        response[0] = 0;
        steadkey_private_write_management_login(&writer, encrypted, sizeof(encrypted));
        break;
    }
    case STEADKEY_ERR_CONFIRMATION_BUSY: response[0] = 0xe3; break;
    case STEADKEY_ERR_CONFIRMATION_SESSION_MISMATCH:
    case STEADKEY_ERR_CONFIRMATION_REQUEST_NOT_CURRENT:
    case STEADKEY_ERR_CONFIRMATION_EXPIRED: response[0] = 0xe2; break;
    case STEADKEY_ERR_CONFIRMATION_PIN_REQUIRED: response[0] = 0x36; break;
    case STEADKEY_ERR_CONFIRMATION_CANCELLED: response[0] = 0x2d; break;
    case STEADKEY_ERR_CONFIRMATION_NOT_ALLOWED: response[0] = 0x30; break;
    default: response[0] = 0x7f; break;
    }
    return 1 + writer.length;
}

static void expect_confirmation_control(const steadkey_private_link *link, const ctap_ui *ui, const char *operation,
    const uint8_t *id, const uint8_t *identity, bool duplicate_cancel, uint8_t status, unsigned fields)
{
    uint8_t message[256], response[512];
    cbor_writer request = {.data = message, .capacity = sizeof(message)};
    cbor_head(&request, 5, 3);
    cbor_text(&request, "version"); cbor_int(&request, STEADKEY_PRIVATE_VERSION);
    cbor_text(&request, "requestId"); cbor_int(&request, 17);
    cbor_text(&request, "args"); cbor_head(&request, 5, (id != NULL) + (identity != NULL) + (duplicate_cancel ? 2 : 0));
    if (id) { cbor_int(&request, 3); cbor_bytes(&request, id, 16); }
    if (identity) { cbor_int(&request, 97); cbor_bytes(&request, identity, 16); }
    if (duplicate_cancel) {
        cbor_int(&request, 2); cbor_int(&request, 12);
        cbor_int(&request, 2); cbor_int(&request, 12);
    }
    assert(!request.bad);

    const size_t n = steadkey_private_dispatch_message(link, true, operation,
        message, request.length, response, sizeof(response), ui);
    cbor_item envelope;
    assert(n && cbor_parse(response, n, &envelope));
    assert(cbor_int_is(cbor_field(envelope, "requestId"), duplicate_cancel ? 0 : 17));
    assert(cbor_text_is(cbor_field(envelope, "status"), steadkey_private_status_name_for(status)));
    cbor_item result = cbor_field(envelope, "result");
    if (fields == 1) {
        const cbor_item encrypted = cbor_key(result, 2);
        assert(result.type == 5 && result.value == 1);
        assert(encrypted.type == 2 && encrypted.length == STEADKEY_MANAGEMENT_TOKEN_WIRE_BYTES);
        static const uint8_t wrap_label[] = "SteadKey management token wrap v1";
        uint8_t bound_session[16], wrap_key[32], aad[sizeof(wrap_label) - 1 + 16 + STEADKEY_MANAGEMENT_ID_BYTES], plain[STEADKEY_MANAGEMENT_TOKEN_BYTES];
        assert(steadkey_private_session_binding(link, bound_session));
        assert(steadkey_hmac(STEADKEY_HASH_SHA256, NULL, 0, wrap_label, sizeof(wrap_label) - 1, wrap_key) == STEADKEY_OK);
        memcpy(aad, wrap_label, sizeof(wrap_label) - 1);
        memcpy(aad + sizeof(wrap_label) - 1, bound_session, 16);
        memcpy(aad + sizeof(wrap_label) - 1 + 16, identity, STEADKEY_MANAGEMENT_ID_BYTES);
        assert(steadkey_gcm_key(false, wrap_key, sizeof(wrap_key), encrypted.data, aad, sizeof(aad),
                               encrypted.data + STEADKEY_MANAGEMENT_TOKEN_NONCE_BYTES,
                               STEADKEY_MANAGEMENT_TOKEN_BYTES + STEADKEY_MANAGEMENT_TOKEN_TAG_BYTES,
                               plain, sizeof(plain)) == STEADKEY_OK);
        for (size_t i = 0; i < sizeof(plain); ++i) assert(plain[i] == 0x5a);
        /* AAD binds the wrapped token to session and identity. */
        aad[sizeof(aad) - 1] ^= 1;
        assert(steadkey_gcm_key(false, wrap_key, sizeof(wrap_key), encrypted.data, aad, sizeof(aad),
                               encrypted.data + STEADKEY_MANAGEMENT_TOKEN_NONCE_BYTES,
                               STEADKEY_MANAGEMENT_TOKEN_BYTES + STEADKEY_MANAGEMENT_TOKEN_TAG_BYTES,
                               plain, sizeof(plain)) != STEADKEY_OK);
    } else if (fields) {
        assert(result.type == 5 && result.value == fields);
        assert(cbor_key(result, 90).type == 2 && cbor_key(result, 90).length == 16);
        assert(cbor_key(result, 91).type == 0);
        assert(cbor_key(result, 92).type == 7);
        assert((cbor_key(result, 93).data != NULL) == (fields == 4));
    }
}

static void test_private_confirmation_control(void)
{
    private_protocol_host_time_us = resume_now;
    const steadkey_private_link link = test_link(49, 702, 0x44);
    uint8_t session_id[16], proof[32], device_proof[32];
    memset(proof, 0x55, sizeof(proof));
    assert(start_host_handshake(link.connection, link.generation, 0x44, 0x51, session_id));
    assert(steadkey_private_handshake_finish(&link, session_id, proof, device_proof));
    ctap_pin_cache cache = {.generation = link.generation};
    const ctap_ui ui = {.mac_peer_id = link.peer, .pin_cache = &cache, .cancelled = resume_link_cancelled,
                        .management_until = 100000};
    expect_confirmation_control(&link, &ui, "pin.openEntry", NULL, NULL, false, 0, 4);
    uint8_t id[16], identity[16], wrong_identity[16] = {0};
    steadkey_confirmation_status snapshot;
    assert(steadkey_management_confirmation_status(resume_now, &snapshot) == STEADKEY_OK);
    memcpy(id, snapshot.id, sizeof(id));
    memcpy(identity, snapshot.identity, sizeof(identity));
    expect_confirmation_control(&link, &ui, "pin.confirm.poll", id, wrong_identity, false, 0xe2, 0);
    expect_confirmation_control(&link, &ui, "pin.confirm.poll", id, identity, false, 0, 3);
    expect_confirmation_control(&link, &ui, "pin.confirm.cancel", id, identity, true, 0x12, 0);
    expect_confirmation_control(&link, &ui, "pin.confirm.poll", id, identity, false, 0, 3);
    expect_confirmation_control(&link, &ui, "pin.confirm.cancel", id, identity, false, 0, 0);
    expect_confirmation_control(&link, &ui, "pin.confirm.poll", id, identity, false, 0xe2, 0);

    expect_confirmation_control(&link, &ui, "pin.openEntry", NULL, NULL, false, 0, 4);
    /* Model the successful business PIN check and pass only the negotiated key. */
    uint8_t negotiated_key[32];
    memset(negotiated_key, 0xa5, sizeof(negotiated_key));
    assert(steadkey_management_pin_verified(resume_now, negotiated_key) == STEADKEY_OK);
    assert(steadkey_management_confirmation_status(resume_now, &snapshot) == STEADKEY_OK);
    memcpy(id, snapshot.id, sizeof(id));
    memcpy(identity, snapshot.identity, sizeof(identity));
    expect_confirmation_control(&link, &ui, "pin.confirm.login", id, identity, false, 0x30, 0);
    steadkey_management_confirmation_note_touch(resume_now);
    assert(!steadkey_management_bound());
    expect_confirmation_control(&link, &ui, "pin.confirm.login", id, identity, false, 0, 1);
    const ctap_ui bound_ui = {.mac_peer_id = link.peer, .pin_cache = &cache, .private_session_ready = true,
        .private_session_id = session_id, .cancelled = resume_link_cancelled};
    uint8_t clear_token[STEADKEY_MANAGEMENT_TOKEN_BYTES], encrypted[STEADKEY_MANAGEMENT_TOKEN_WIRE_BYTES];
    memset(clear_token, 0x5a, sizeof(clear_token));
    assert(steadkey_management_authorized(&bound_ui, true, clear_token, identity));
    assert(steadkey_management_confirmation_kind() == STEADKEY_CONFIRMATION_NONE);
    expect_confirmation_control(&link, &ui, "pin.confirm.login", id, identity, false, 0xe2, 0);
    assert(admitted_logins == 1);

    /* Finishing distinguishes the final timeout from an invalidated session;
     * neither replaces an already authorized token. */
    for (unsigned changed_session = 0; changed_session < 2; ++changed_session) {
        private_protocol_host_time_us = resume_now;
        assert(steadkey_management_confirmation_begin(&bound_ui,
            STEADKEY_CONFIRMATION_PIN, 100, resume_now, NULL, NULL, 0) == STEADKEY_OK);
        assert(steadkey_management_pin_verified(resume_now, negotiated_key) == STEADKEY_OK);
        steadkey_management_confirmation_note_touch(resume_now);
        private_protocol_host_time_us = changed_session ? resume_now : 100;
        ctap_ui final_ui = bound_ui;
        if (changed_session) final_ui.private_session_ready = false;
        memset(encrypted, 0xaa, sizeof(encrypted));
        assert(steadkey_management_finish_login(&final_ui, encrypted) ==
            (changed_session ? STEADKEY_ERR_CONFIRMATION_SESSION_MISMATCH : STEADKEY_ERR_CONFIRMATION_CANCELLED));
        assert(steadkey_management_confirmation_kind() == STEADKEY_CONFIRMATION_NONE);
        for (size_t i = 0; i < sizeof(encrypted); ++i) assert(!encrypted[i]);
        assert(steadkey_management_authorized(&bound_ui, true, clear_token, identity));
    }

    steadkey_management_clear();
    steadkey_private_disconnect(link.carrier, link.connection, link.generation);
}

static unsigned reset_dispatches[4];

size_t steadkey_private_reset_dispatch(const steadkey_private_reset_request *request,
    uint8_t response[CTAP_LIMIT], const ctap_ui *ui)
{
    assert(request->action <= STEADKEY_PRIVATE_RESET_STATUS);
    ++reset_dispatches[request->action];
    if (!steadkey_management_authorized(ui, true, request->management_token, request->identity)) {
        response[0] = 0x36;
        return 1;
    }
    cbor_writer result = {.data = response + 1, .capacity = CTAP_LIMIT - 1};
    response[0] = 0;
    switch (request->action) {
    case STEADKEY_PRIVATE_RESET_CHALLENGE:
        assert(request->operation == 1 && request->resume_id && request->resume_id[0] == 0x19);
        steadkey_private_write_reset_challenge(&result, 1, request->resume_id, 16, "1234", 90000);
        break;
    case STEADKEY_PRIVATE_RESET_SUBMIT:
        assert(request->operation == 1 && request->challenge_token && request->challenge_token[0] == 0x19);
        assert(request->code && !memcmp(request->code, "1234", 4));
        steadkey_private_write_reset_wait(&result, 30000);
        break;
    case STEADKEY_PRIVATE_RESET_CANCEL:
        assert(request->challenge_token && request->challenge_token[0] == 0x19);
        break;
    case STEADKEY_PRIVATE_RESET_STATUS: {
        const uint8_t id[16] = {0x19};
        const steadkey_private_reset_status status = {
            .id = id, .phase = 1, .operation = 1, .progress = 65, .stage = 2, .worker_state = 1
        };
        steadkey_private_write_reset_status(&result, &status);
        break;
    }
    }
    assert(!result.bad);
    return 1 + result.length;
}

static void expect_reset_route(const steadkey_private_link *link, const ctap_ui *ui, const char *operation,
    int explicit_operation, const uint8_t identity[16], const uint8_t *token, unsigned status, int output_fields)
{
    uint8_t message[256], response[512];
    const uint8_t id[16] = {0x19};
    cbor_writer request = {.data = message, .capacity = sizeof(message)};
    cbor_head(&request, 5, 3);
    cbor_text(&request, "version"); cbor_int(&request, STEADKEY_PRIVATE_VERSION);
    cbor_text(&request, "requestId"); cbor_int(&request, 73);
    cbor_text(&request, "args"); cbor_head(&request, 5, 5 + (token != NULL) + (explicit_operation >= 0));
    if (explicit_operation >= 0) { cbor_int(&request, 1); cbor_int(&request, explicit_operation); }
    cbor_int(&request, 2); cbor_int(&request, 1);
    cbor_int(&request, 3); cbor_bytes(&request, id, 16);
    cbor_int(&request, 4); cbor_text(&request, "1234");
    cbor_int(&request, 5); cbor_bytes(&request, id, 16);
    cbor_int(&request, 97); cbor_bytes(&request, identity, 16);
    if (token) { cbor_int(&request, 99); cbor_bytes(&request, token, 32); }
    assert(!request.bad);
    const size_t n = steadkey_private_dispatch_message(link, true, operation,
        message, request.length, response, sizeof(response), ui);
    cbor_item envelope;
    assert(n && cbor_parse(response, n, &envelope));
    assert(cbor_int_is(cbor_field(envelope, "requestId"), 73));
    assert(cbor_text_is(cbor_field(envelope, "status"), steadkey_private_status_name_for(status)));
    const cbor_item body = cbor_field(envelope, "result");
    if (!output_fields) {
        assert(body.type == 7 && body.value == 22);
    } else {
        assert(body.type == 5 && body.value == (uint64_t)output_fields);
        if (output_fields == 8) {
            assert(cbor_key(body, 2).type == 2 && cbor_key(body, 2).length == 16);
            assert(cbor_int_is(cbor_key(body, 4), 65));
            assert(cbor_int_is(cbor_key(body, 7), 2));
            assert(cbor_int_is(cbor_key(body, 8), 1));
        }
    }
}

static void test_reset_confirmation(void)
{
    private_protocol_host_time_us = 10;
    const steadkey_private_link link = test_link(50, 703, 0x45);
    uint8_t session[16], proof[32], reply[32];
    memset(proof, 0x55, sizeof(proof));
    assert(start_host_handshake(link.connection, link.generation, 0x45, 0x51, session));
    assert(steadkey_private_handshake_finish(&link, session, proof, reply));

    uint8_t identity[16] = {1}, token[32] = {2}, backup[32] = {3};
    ctap_pin_cache cache = {.generation = link.generation, .relay_active = true};
    const ctap_ui ui = {.mac_peer_id = link.peer, .pin_cache = &cache, .private_session_id = session,
                        .private_session_ready = true, .cancelled = resume_link_cancelled};
    steadkey_management_bind(cache.generation, link.peer, identity, session, token, backup);

    expect_reset_route(&link, &ui, STEADKEY_PRIVATE_OP_DEVICE_RESET_CHALLENGE, -1, identity, token, 0, 4);
    expect_reset_route(&link, &ui, STEADKEY_PRIVATE_OP_DEVICE_RESET_SUBMIT, 0, identity, token, 0, 1);
    expect_reset_route(&link, &ui, STEADKEY_PRIVATE_OP_DEVICE_RESET_CANCEL,
        STEADKEY_PRIVATE_BUSINESS_DEVICE_RESET_CANCEL, identity, token, 0, 0);
    expect_reset_route(&link, &ui, STEADKEY_PRIVATE_OP_DEVICE_RESET_STATUS, -1, identity, token, 0, 8);
    expect_reset_route(&link, &ui, STEADKEY_PRIVATE_OP_DEVICE_RESET_STATUS, -1, identity, NULL, 0x36, 0);
    expect_reset_route(&link, &ui, STEADKEY_PRIVATE_OP_DEVICE_RESET_STATUS,
        STEADKEY_PRIVATE_BUSINESS_DEVICE_RESET_SUBMIT, identity, token, 0x02, 0);
    assert(reset_dispatches[0] == 1 && reset_dispatches[1] == 1 &&
           reset_dispatches[2] == 1 && reset_dispatches[3] == 2);


    assert(steadkey_management_confirmation_begin(&ui, STEADKEY_CONFIRMATION_PIN, 100, 10,
        NULL, NULL, 0) == STEADKEY_OK);
    steadkey_management_confirmation_expire(&cache, 1, 12);
    assert(steadkey_management_confirmation_kind() == STEADKEY_CONFIRMATION_PIN);
    steadkey_management_confirmation_session_changed(false, NULL);
    assert(steadkey_management_confirmation_kind() == STEADKEY_CONFIRMATION_NONE);

    steadkey_reset_prompt prompt;
    steadkey_reset_approval approval;
    uint32_t remaining_ms;
    assert(steadkey_reset_confirmation_begin(&ui, 1, 10, &prompt) == STEADKEY_OK);
    assert(prompt.remaining_ms == 90000 && strlen(prompt.digits) == 4);
    assert(!steadkey_reset_confirmation_note_touch(11));
    assert(steadkey_reset_confirmation_take(&approval) == STEADKEY_ERR_RESET_APPROVAL_MISSING);
    assert(steadkey_reset_confirmation_update(&ui, false, 1, prompt.token, NULL, 12, &remaining_ms) ==
           STEADKEY_ERR_CONFIRMATION_PARAMETER_INVALID);
    assert(steadkey_reset_confirmation_update(&ui, false, 1, prompt.token, (const uint8_t *)prompt.digits,
        13, &remaining_ms) == STEADKEY_OK && remaining_ms == 30000);
    assert(steadkey_reset_confirmation_waiting_since() == 13);
    assert(steadkey_reset_confirmation_note_touch(14));
    assert(steadkey_reset_confirmation_take(&approval) == STEADKEY_RESET_APPROVED);
    assert(approval.operation == 1 && !memcmp(approval.token, prompt.token, sizeof(approval.token)));
    assert(steadkey_reset_confirmation_take(&approval) == STEADKEY_ERR_RESET_APPROVAL_MISSING);

    assert(steadkey_reset_confirmation_begin(&ui, 1, 20, &prompt) == STEADKEY_OK);
    assert(steadkey_reset_confirmation_update(&ui, true, 0, prompt.token, NULL, 21, &remaining_ms) ==
           STEADKEY_OK);
    assert(!steadkey_reset_confirmation_note_touch(22));

    assert(steadkey_reset_confirmation_begin(&ui, 1, 25, &prompt) == STEADKEY_OK);
    assert(steadkey_reset_confirmation_update(&ui, false, 1, prompt.token, (const uint8_t *)prompt.digits,
        26, &remaining_ms) == STEADKEY_OK);
    assert(steadkey_reset_confirmation_note_touch(30000026));
    assert(steadkey_reset_confirmation_take(&approval) == STEADKEY_ERR_RESET_APPROVAL_MISSING);
    steadkey_reset_confirmation_expire(30000026);
    assert(!steadkey_reset_confirmation_armed());

    assert(steadkey_reset_confirmation_begin(&ui, 1, 30, &prompt) == STEADKEY_OK);
    assert(steadkey_reset_confirmation_update(&ui, false, 1, prompt.token, (const uint8_t *)prompt.digits,
        31, &remaining_ms) == STEADKEY_OK);
    assert(steadkey_reset_confirmation_note_touch(32));
    steadkey_management_clear();
    assert(steadkey_reset_confirmation_take(&approval) == STEADKEY_ERR_RESET_APPROVAL_SESSION_GONE);
    assert(steadkey_reset_confirmation_take(&approval) == STEADKEY_ERR_RESET_APPROVAL_MISSING);
    steadkey_private_disconnect(link.carrier, link.connection, link.generation);
}

static void test_ble_pairing_gate(void)
{
    steadkey_ble_access access = {.compare_connection = STEADKEY_BLE_NO_COMPARE};
    int64_t deadline = steadkey_ble_access_initial_link_deadline(&access, 1);
    assert(deadline == 10000001 && !steadkey_ble_access_expire_link(&deadline, deadline - 1));
    assert(steadkey_ble_access_expire_link(&deadline, 10000001) && deadline == 0);
    steadkey_ble_access_restart_link_deadline(&deadline, 2);
    steadkey_ble_access_restart_link_deadline(&deadline, 3);
    assert(deadline == 10000002);
    assert(!steadkey_ble_access_request_compare(&access, 3, 1, true, true, true, true));
    steadkey_ble_access_open_management(&access, 1);
    assert(!steadkey_ble_access_request_compare(&access, 3, 2, true, true, true, true));
    steadkey_ble_access_open_pairing(&access, 2);
    assert(!steadkey_ble_access_request_compare(&access, 3, 3, true, false, true, true));
    assert(!steadkey_ble_access_request_compare(&access, 3, 3, true, true, true, false));
    assert(steadkey_ble_access_request_compare(&access, 3, 3, true, true, true, true));
    assert(!steadkey_ble_access_accept_compare(&access, 4, 3, 4));
    assert(!steadkey_ble_access_accept_compare(&access, 3, 2, 4));
    assert(steadkey_ble_access_accept_compare(&access, 3, 3, 4));
    assert(!steadkey_ble_access_accept_compare(&access, 3, 3, 5));
    assert(!steadkey_ble_access_complete_compare(&access, 4, true));
    assert(steadkey_ble_access_complete_compare(&access, 3, true));
    assert(!steadkey_ble_access_may_retry_pairing(&access, 5, true));
    assert(steadkey_ble_access_management_open(&access));
    assert(steadkey_ble_access_allow_bond_replacement(true, false, false, true, true));
    assert(!steadkey_ble_access_allow_bond_replacement(true, true, false, true, true));
    assert(!steadkey_ble_access_allow_bond_replacement(true, false, false, true, false));
    assert(!steadkey_ble_access_close_insecure_link(true, false, true, true));
    assert(steadkey_ble_access_close_insecure_link(false, false, true, true));
    assert(steadkey_ble_access_close_insecure_link(true, true, true, true));
}

static void test_private_result_encoders_match(void)
{
    uint8_t left[128] = {0}, right[128];
    left[64] = 1; /* A CBOR unsigned integer. */
    cbor_writer writer = {.data = right, .capacity = sizeof(right)};
    assert(steadkey_private_write_response(&writer, STEADKEY_PRIVATE_VERSION, UINT64_MAX, true, "ok", left + 64, 1));
    assert(steadkey_private_write_result_in_place(left, sizeof(left), UINT64_MAX, 0, 64, 1) == writer.length);
    assert(!memcmp(left, right, writer.length));
    assert(!steadkey_private_write_result_in_place(left, sizeof(left), 1, 0, 128, 1));
}

static void test_public_handshake_dispatch(void)
{
    const steadkey_private_link link = test_link(42, 314, 0x23);
    private_protocol_host_time_us += 100000000;
    uint8_t request[STEADKEY_PRIVATE_FRAGMENT_MAX_PUBLIC_BYTES], response[STEADKEY_PRIVATE_FRAGMENT_MAX_PUBLIC_BYTES];
    uint8_t random[32] = {0x51}, point[65], proof[32], id[16];
    uint8_t kem_ek[STEADKEY_MLKEM768_PK_BYTES], kem_dk[STEADKEY_MLKEM768_SK_BYTES], kem_ss[32];
    uint8_t kem_d[32] = {0x12}, kem_z[32] = {0x34};
    assert(steadkey_mlkem768_keypair_derand(kem_ek, kem_dk, kem_d, kem_z) == STEADKEY_OK);
    memset(point, 4, sizeof(point));
    memset(proof, 0x55, sizeof(proof));
    const char *operation = STEADKEY_PRIVATE_OP_HANDSHAKE_BEGIN;
    cbor_writer writer = {.data = request, .capacity = sizeof(request)};
    cbor_head(&writer, 5, 3);
    cbor_text(&writer, "version"); cbor_int(&writer, STEADKEY_PRIVATE_VERSION);
    cbor_text(&writer, "operation"); cbor_text(&writer, operation);
    cbor_text(&writer, "args"); cbor_head(&writer, 5, 3);
    cbor_text(&writer, "clientRandom"); cbor_bytes(&writer, random, sizeof(random));
    cbor_text(&writer, "clientPublicKey"); cbor_bytes(&writer, point, sizeof(point));
    cbor_text(&writer, "clientKemPublicKey"); cbor_bytes(&writer, kem_ek, sizeof(kem_ek));
    assert(!writer.bad);
    assert(!steadkey_private_dispatch_message(&link, false, STEADKEY_PRIVATE_OP_HANDSHAKE_FINISH,
        request, writer.length, response, sizeof(response), NULL));
    size_t length = steadkey_private_dispatch_message(&link, false, operation, request, writer.length,
        response, sizeof(response), NULL);
    cbor_item body, envelope;
    assert(length && cbor_parse(response, length, &envelope) && envelope.value == 3);
    assert(cbor_text_is(cbor_field(envelope, "status"), "ok"));
    body = cbor_field(envelope, "result");
    const cbor_item session_id = cbor_field(body, "sessionId");
    const cbor_item kem_ct = cbor_field(body, "kemCiphertext");
    assert(session_id.length == sizeof(id) && cbor_field(body, "devicePublicKey").length == sizeof(point));
    assert(kem_ct.type == 2 && kem_ct.length == STEADKEY_MLKEM768_CT_BYTES);
    assert(steadkey_mlkem768_decaps(kem_ss, kem_ct.data, kem_dk) == STEADKEY_OK);
    memcpy(id, session_id.data, sizeof(id));

    operation = STEADKEY_PRIVATE_OP_HANDSHAKE_FINISH;
    writer.length = 0;
    cbor_head(&writer, 5, 3);
    cbor_text(&writer, "version"); cbor_int(&writer, STEADKEY_PRIVATE_VERSION);
    cbor_text(&writer, "operation"); cbor_text(&writer, operation);
    cbor_text(&writer, "args"); cbor_head(&writer, 5, 2);
    cbor_text(&writer, "sessionId"); cbor_bytes(&writer, id, sizeof(id));
    cbor_text(&writer, "proof"); cbor_bytes(&writer, proof, sizeof(proof));
    length = steadkey_private_dispatch_message(&link, false, operation, request, writer.length,
        response, sizeof(response), NULL);
    assert(length && cbor_parse(response, length, &envelope));
    assert(cbor_text_is(cbor_field(envelope, "status"), "ok"));
    body = cbor_field(envelope, "result");
    assert(cbor_field(body, "proof").length == sizeof(proof));
    steadkey_private_disconnect(link.carrier, link.connection, link.generation);
}

static void test_ctap_pin_channel(void)
{
    uint8_t point[65], decoded[65], secret[64], proof[32], wire[80];
    assert(steadkey_ctap_pin_agreement_public(point));
    cbor_writer writer = {.data = wire, .capacity = sizeof(wire)};
    ctap_wire_cose_key(&writer, -25, point);
    cbor_item cose;
    assert(!writer.bad && cbor_parse(wire, writer.length, &cose));
    assert(ctap_wire_decode_agreement(cose, decoded) && !memcmp(point, decoded, sizeof(point)));
    assert(!steadkey_ctap_pin_agreement_secret(decoded, 1, secret));
    assert(!steadkey_ctap_pin_agreement_secret(decoded, 2, secret));
    memset(proof, 0x55, sizeof(proof));
    assert(steadkey_ctap_pin_verify_proof(1, secret, point, sizeof(point), proof, 16));
    assert(!steadkey_ctap_pin_verify_proof(1, secret, point, sizeof(point), proof, sizeof(proof)));
    assert(steadkey_ctap_pin_verify_proof(2, secret, point, sizeof(point), proof, sizeof(proof)));
    proof[0] ^= 1;
    assert(!steadkey_ctap_pin_verify_proof(2, secret, point, sizeof(point), proof, sizeof(proof)));
    assert(steadkey_ctap_pin_encrypted_length(1, 32) == 32 && steadkey_ctap_pin_encrypted_length(2, 32) == 48);
    assert(!steadkey_ctap_pin_cipher(1, true, secret, proof, wire, 32));
    steadkey_ctap_pin_clear_agreement();
    assert(steadkey_ctap_pin_agreement_secret(decoded, 1, secret) != 0);
}

static void test_ctap_continuation_grants(void)
{
    const ctap_pin_cache a = {.generation = 17, .epoch = 8, .verified_at = 1}, b = {.generation = 18};
    const int64_t now = 42, deadline = now + 30000000;
    assert(steadkey_ctap_standard_token_allowed(&a, 8, 30, 17, 100, now, true, false));
    assert(!steadkey_ctap_standard_token_allowed(&a, 8, 30, 17, 100, now, true, true));
    assert(!steadkey_ctap_standard_token_allowed(&a, 8, 30, 17, 100, now, false, false));
    assert(!steadkey_ctap_standard_token_allowed(&a, 9, 30, 17, 100, now, true, false));
    assert(!steadkey_ctap_standard_token_allowed(&a, 8, 30, 18, 100, now, true, false));
    assert(!steadkey_ctap_standard_token_allowed(&a, 8, 30, 17, 100, 100, true, false));
    steadkey_ctap_cm_clear();
    steadkey_ctap_cm_start(&a, 3, true, now);
    steadkey_ctap_cm_set_next(3);
    assert(steadkey_ctap_cm_check_next(3, 3));
    assert(steadkey_ctap_cm_ppuat_live(&a, deadline - 1));
    assert(!steadkey_ctap_cm_ppuat_live(&a, deadline));
    assert(!steadkey_ctap_cm_ppuat_live(&b, now));
    steadkey_ctap_cm_interrupt(&b, 0);
    assert(steadkey_ctap_cm_check_next(3, 3));
    assert(!steadkey_ctap_cm_check_next(3, 4) && !steadkey_ctap_cm_uses_ppuat());
    steadkey_ctap_cm_start(NULL, 7, true, now);
    steadkey_ctap_cm_set_next(5);
    assert(steadkey_ctap_cm_ppuat_live(NULL, now) && !steadkey_ctap_cm_ppuat_live(&a, now));
    steadkey_ctap_cm_interrupt(&b, 0);
    assert(!steadkey_ctap_cm_check_next(5, 7));
    steadkey_ctap_cm_start(&a, 8, false, 0);
    steadkey_ctap_cm_set_next(5);
    assert(steadkey_ctap_cm_same_link(&a) && !steadkey_ctap_cm_same_link(&b));
    steadkey_ctap_cm_interrupt(&b, a.generation);
    assert(steadkey_ctap_cm_check_next(5, 8));
    steadkey_ctap_cm_interrupt(&a, a.generation);
    assert(!steadkey_ctap_cm_check_next(5, 8));

    steadkey_ctap_assertion_start(&a, 3, now, true, 90);
    assert(steadkey_ctap_assertion_matches(&a, 3) && !steadkey_ctap_assertion_matches(&b, 3));
    assert(!steadkey_ctap_assertion_matches(&a, 4));
    assert(steadkey_ctap_assertion_live(89) && !steadkey_ctap_assertion_live(90));
    assert(!steadkey_ctap_assertion_should_expire(true, 89));
    assert(steadkey_ctap_assertion_should_expire(false, 89));
    steadkey_ctap_assertion_start(&b, 4, now, false, 90);
    assert(!steadkey_ctap_assertion_same_link(&a) && steadkey_ctap_assertion_same_link(&b));
    assert(steadkey_ctap_assertion_live(deadline - 1) && !steadkey_ctap_assertion_live(deadline));
    steadkey_ctap_assertion_clear();
    assert(!steadkey_ctap_assertion_same_link(&b) && !steadkey_ctap_assertion_should_expire(false, deadline));
}

static void test_ctap_auth_message_wire(void)
{
    const uint8_t params[] = {0xa1, 0x01, 0x18, 0x01};
    cbor_item item;
    assert(cbor_parse(params, sizeof(params), &item));
    uint8_t cm[CTAP_CM_AUTH_MESSAGE_MAX], config[CTAP_CONFIG_AUTH_MESSAGE_MAX];
    assert(ctap_wire_cm_auth_message(cm, 4, item) == sizeof(params) + 1);
    assert(cm[0] == 4 && !memcmp(cm + 1, params, sizeof(params)));
    assert(ctap_wire_config_auth_message(config, 3, item) == sizeof(params) + 34);
    assert(config[0] == 0xff && config[31] == 0xff && config[32] == CTAP_AUTHENTICATOR_CONFIG &&
           config[33] == 3 && !memcmp(config + 34, params, sizeof(params)));
    uint8_t digest[32] = {0x42}, blob[CTAP_LARGE_BLOB_AUTH_MESSAGE_BYTES], catalog[CTAP_MAC_CATALOG_AUTH_MESSAGE_BYTES];
    ctap_wire_large_blob_auth_message(blob, UINT32_C(0x01020304), digest);
    assert(blob[32] == CTAP_LARGE_BLOBS && blob[33] == 0 && blob[34] == 4 && blob[37] == 1 &&
           !memcmp(blob + 38, digest, sizeof(digest)));
    ctap_wire_mac_catalog_auth_message(catalog, 0x0102, UINT32_C(0x03040506), digest);
    assert(!memcmp(catalog, "\x40\x01\x01\x02\x03\x04\x05\x06", 8) &&
           !memcmp(catalog + 8, digest, sizeof(digest)));
}

int main(void)
{
    test_ctap_continuation_grants();
    test_ctap_auth_message_wire();
    test_ctap_pin_channel();
    test_ble_pairing_gate();
    test_private_result_encoders_match();
    test_disconnect_owner_generation();
    test_ctap_forward_response_boundary();
    test_common_error_response_envelope();
    test_private_handshake_timeout_and_disconnect_recovery();
    test_pending_session_survives_relay_tick();
    test_fragment_exchange();
    test_operation_budget_fragments();
    test_private_management_resume();
    test_private_pin_dispatch();
    test_fido_routes_skip_legacy_settings();
    test_settings_direct_route();
    test_private_confirmation_control();
    test_reset_confirmation();
    test_public_handshake_dispatch();
    puts("PASS private record authentication boundary, message dispatch, replay, framing, management continuation, login issuance, reset routing and approval");
    return 0;
}


bool steadkey_private_oath_operation(uint64_t op)
{
    return op == 4 || op == 5 || op == 6 || op == 18 || op == 31 || op == 32 || op == 35;
}

uint8_t steadkey_private_oath_request(cbor_item args, const uint8_t *binding, size_t length,
    cbor_writer *writer, const ctap_ui *ui, bool confirmed)
{
    assert(!confirmed && ui->private_session_ready && binding && length);
    assert(cbor_int_is(cbor_key(args, 1), STEADKEY_PRIVATE_BUSINESS_TOTP_VIEW_OPEN));
    cbor_head(writer, 5, 0);
    return STEADKEY_CTAP_STATUS_OK;
}

size_t steadkey_private_oath_resume(const uint8_t *id, const uint8_t *identity, const uint8_t *token,
    const uint8_t *binding, size_t length, cbor_item args, uint8_t response[CTAP_LIMIT], const ctap_ui *ui)
{
    (void)id; (void)identity; (void)token; (void)binding; (void)length; (void)args; (void)ui;
    response[0] = 0x01;
    return 1;
}

uint8_t steadkey_private_item_view(cbor_item args, const uint8_t *binding, size_t length,
    cbor_writer *writer, const ctap_ui *ui, bool confirmed)
{
    (void)args; (void)binding; (void)length; (void)writer; (void)ui; (void)confirmed;
    return 0x01;
}

size_t steadkey_private_item_view_resume(const uint8_t *id, const uint8_t *identity, const uint8_t *token,
    const uint8_t *binding, size_t length, cbor_item args, uint8_t out[CTAP_LIMIT], const ctap_ui *ui)
{
    (void)args;
    return stub_management_resume(id, identity, token, binding, length, out, ui);
}

bool steadkey_private_backup_operation(uint64_t op)
{
    return (op >= 10 && op <= 15) || op == 30;
}
uint8_t steadkey_private_backup_request(cbor_item args, const uint8_t *binding, size_t length,
    cbor_writer *writer, const ctap_ui *ui, bool confirmed)
{
    (void)args; (void)binding; (void)length; (void)writer; (void)ui; (void)confirmed;
    return STEADKEY_CTAP_STATUS_INVALID_COMMAND;
}
size_t steadkey_private_backup_resume(const uint8_t *id, const uint8_t *identity, const uint8_t *token,
    const uint8_t *binding, size_t length, cbor_item args, uint8_t out[CTAP_LIMIT], const ctap_ui *ui)
{
    (void)args;
    return stub_management_resume(id, identity, token, binding, length, out, ui);
}
