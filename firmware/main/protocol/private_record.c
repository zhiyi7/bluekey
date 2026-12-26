#include "common/byte_order.h"
#include "private_record.h"
#include "protocol/private_fragments.h"
#include "auth/private_session_internal.h"
#include "protocol/private_message.h"
#include "hal/platform_runtime.h"
#include "mbedtls/platform_util.h"

#include <stdlib.h>
#include <string.h>

enum { PRIVATE_HEADER_FIXED = 33, PRIVATE_OPERATION_MAX = STEADKEY_PRIVATE_MAX_OPERATION_NAME_BYTES,
       PRIVATE_TAG_BYTES = STEADKEY_PRIVATE_TAG_BYTES, PRIVATE_RECORD_MAX = STEADKEY_PRIVATE_MAX_RECORD_BYTES,
       FRAGMENT_HEADER = STEADKEY_PRIVATE_FRAGMENT_HEADER_BYTES };

static steadkey_fragment_rx assembly;
static char assembly_operation[PRIVATE_OPERATION_MAX + 1];
static uint8_t record_scratch[PRIVATE_RECORD_MAX];

void steadkey_private_record_clear_assembly(void)
{
    steadkey_fragment_clear(&assembly);
    memset(assembly_operation, 0, sizeof(assembly_operation));
}

static size_t record_budget(const steadkey_private_link *link)
{
    size_t limit = link->record_limit < PRIVATE_RECORD_MAX ? link->record_limit : PRIVATE_RECORD_MAX;
    return limit > STEADKEY_PRIVATE_FRAGMENT_RECORD_HEADROOM_BYTES ?
           limit - STEADKEY_PRIVATE_FRAGMENT_RECORD_HEADROOM_BYTES : 0;
}

static bool send_response(const steadkey_private_link *link, bool encrypted, const char *operation,
                          uint32_t message_id, const uint8_t *response, size_t length,
                          steadkey_private_send_record send, void *context)
{
    size_t op_length = strlen(operation);
    size_t header_length = PRIVATE_HEADER_FIXED + op_length + FRAGMENT_HEADER;
    size_t tag_length = encrypted ? PRIVATE_TAG_BYTES : 0;
    size_t budget = record_budget(link);
    size_t message_limit = steadkey_private_message_response_limit(operation, encrypted);
    if (!response || !length || length > message_limit || budget <= header_length + tag_length) return false;
    size_t piece_limit = budget - header_length - tag_length;
    if (piece_limit > STEADKEY_PRIVATE_MAX_PLAINTEXT_BYTES) piece_limit = STEADKEY_PRIVATE_MAX_PLAINTEXT_BYTES;
    size_t count = (length + piece_limit - 1) / piece_limit;
    if (count > STEADKEY_PRIVATE_FRAGMENT_MAX_FRAGMENTS ||
        (encrypted && !steadkey_private_auth_can_send(link, count)) ||
        (!encrypted && count != 1)) return false;
    uint8_t *record = record_scratch;
    for (size_t index = 0, offset = 0; index < count; index++) {
        size_t piece = length - offset < piece_limit ? length - offset : piece_limit;
        size_t payload_length = piece + tag_length;
        memcpy(record, "SKPR", 4);
        record[4] = STEADKEY_PRIVATE_VERSION;
        record[5] = encrypted ? 1 : 3;
        uint64_t sequence = 0;
        if (encrypted) {
            if (!steadkey_private_auth_send_header(link, record + 6, &sequence)) return false;
        } else {
            memset(record + 6, 0, 16);
        }
        steadkey_write_be64(record + 22, sequence);
        record[30] = (uint8_t)op_length;
        memcpy(record + 31, operation, op_length);
        record[31 + op_length] = (uint8_t)(payload_length >> 8);
        record[32 + op_length] = (uint8_t)payload_length;
        steadkey_fragment_write(record + header_length - FRAGMENT_HEADER,
                       (steadkey_fragment_header){message_id, index, count, length, offset});
        if (encrypted) {
            if (!steadkey_private_auth_seal_response(record, sizeof(record_scratch), header_length,
                    response + offset, piece, count == 1)) return false;
        } else {
            memcpy(record + header_length, response + offset, piece);
        }
        if (!send(context, record, header_length + payload_length)) return false;
        offset += piece;
    }
    return true;
}

static bool collect_fragment(const char *operation, steadkey_fragment_header fragment, const uint8_t *body, size_t length)
{
    const size_t maximum = steadkey_private_message_request_limit(operation, true);
    if (!steadkey_fragment_fits(fragment, length, maximum, STEADKEY_PRIVATE_FRAGMENT_MAX_FRAGMENTS)) return false;
    if (!assembly.body) {
        if (fragment.index || fragment.offset || !steadkey_private_auth_begin_message(fragment.id)) return false;
        strcpy(assembly_operation, operation);
    } else if (strcmp(operation, assembly_operation)) return false;
    return steadkey_fragment_collect(&assembly, fragment, body, length, platform_time_us());
}

void steadkey_private_receive(const steadkey_private_link *link, const uint8_t *record, size_t length,
                             steadkey_private_dispatch dispatch, steadkey_private_send_record send,
                             void *context)
{
    steadkey_private_tick();
    const bool owned = steadkey_private_auth_record_owned(link);
    if (length <= PRIVATE_HEADER_FIXED + FRAGMENT_HEADER || length > record_budget(link) ||
        memcmp(record, "SKPR", 4) || record[4] != STEADKEY_PRIVATE_VERSION ||
        (record[5] != 0 && record[5] != 2)) goto invalid;
    bool encrypted = record[5] == 0;
    size_t op_length = record[30];
    size_t header_length = PRIVATE_HEADER_FIXED + op_length + FRAGMENT_HEADER;
    if (length <= header_length || !steadkey_private_operation_name_valid(record + 31, op_length)) goto invalid;
    size_t payload_length = (size_t)record[31 + op_length] << 8 | record[32 + op_length];
    size_t tag_length = encrypted ? PRIVATE_TAG_BYTES : 0;
    if (payload_length != length - header_length || payload_length <= tag_length ||
        payload_length - tag_length > STEADKEY_PRIVATE_MAX_PLAINTEXT_BYTES) goto invalid;
    size_t piece_length = payload_length - tag_length;
    char operation[PRIVATE_OPERATION_MAX + 1];
    memcpy(operation, record + 31, op_length);
    operation[op_length] = '\0';

    const uint8_t *piece = record + header_length;
    uint64_t sequence = steadkey_read_be64(record + 22);
    if (encrypted) {
        const uint8_t *retry = NULL;
        size_t retry_length = 0;
        if (!owned) goto invalid;
        switch (steadkey_private_auth_receive_record(record + 6, sequence, record, length, header_length,
                                                   record_scratch, sizeof(record_scratch), &retry, &retry_length)) {
        case STEADKEY_ERR_PRIVATE_RECORD_REJECTED: goto invalid;
        case STEADKEY_PRIVATE_RX_DUPLICATE:
            if (retry_length) send(context, retry, retry_length);
            return;
        case STEADKEY_PRIVATE_RX_ACCEPTED: break;
        }
        piece = record_scratch;
    } else {
        const uint8_t zero[16] = {0};
        if (sequence || memcmp(record + 6, zero, sizeof(zero)) || !steadkey_private_auth_plain_operation(operation)) goto invalid;
    }

    steadkey_fragment_header fragment = steadkey_fragment_read(record + header_length - FRAGMENT_HEADER);
    uint8_t *assembled = NULL;
    if (encrypted) {
        if (!collect_fragment(operation, fragment, piece, piece_length)) goto invalid;
        mbedtls_platform_zeroize(record_scratch, piece_length);
        if (assembly.next.index != fragment.count) return;
        assembled = steadkey_fragment_take(&assembly);
        steadkey_private_record_clear_assembly();
        if (!steadkey_private_auth_record_connected(link)) goto release;
        piece = assembled;
    } else if (!steadkey_fragment_fits(fragment, piece_length, STEADKEY_PRIVATE_FRAGMENT_MAX_PUBLIC_BYTES,
                                    STEADKEY_PRIVATE_FRAGMENT_MAX_FRAGMENTS) ||
               fragment.count != 1 || fragment.offset != 0) {
        goto invalid;
    }

    const size_t response_capacity =
        steadkey_private_message_response_capacity(operation, encrypted, piece, fragment.total);
    uint8_t *response = malloc(response_capacity);
    if (!response) goto release;
    size_t response_length = dispatch(context, link, encrypted, operation, piece, fragment.total,
                                      response, response_capacity);
    if (response_length <= response_capacity)
        send_response(link, encrypted, operation, fragment.id, response, response_length, send, context);
    mbedtls_platform_zeroize(response, response_capacity);
    free(response);
    mbedtls_platform_zeroize(record_scratch, sizeof(record_scratch));
release:
    if (assembled) {
        mbedtls_platform_zeroize(assembled, fragment.total);
        free(assembled);
    }
    return;

invalid:
    if (owned) steadkey_private_record_clear_assembly();
    mbedtls_platform_zeroize(record_scratch, sizeof(record_scratch));
}


void steadkey_private_tick(void)
{
    steadkey_private_auth_tick();
    const int64_t now = platform_time_us();
    if (steadkey_fragment_expired(&assembly, now, (int64_t)STEADKEY_PRIVATE_FRAGMENT_IDLE_TIMEOUT_MS * 1000,
                                (int64_t)STEADKEY_PRIVATE_FRAGMENT_MESSAGE_TIMEOUT_MS * 1000))
        steadkey_private_record_clear_assembly();
}
