#pragma once
#include "steadkey_errors.h"
#include <stdbool.h>
#include "protocol/private_link.h"
#include "protocol/steadkey_private_protocol.generated.h"

enum { STEADKEY_PRIVATE_RX_ACCEPTED = 1, STEADKEY_PRIVATE_RX_DUPLICATE = 2 };
typedef steadkey_result steadkey_private_rx_result;

/* Only the serialized private carrier worker calls these operations. */

bool steadkey_private_auth_record_owned(const steadkey_private_link *link);
bool steadkey_private_auth_record_connected(const steadkey_private_link *link);
bool steadkey_private_auth_begin_message(uint32_t id);
/* Operations below reuse the link ownership established in this worker turn. */
void steadkey_private_auth_tick(void);
bool steadkey_private_auth_plain_operation(const char *operation);

steadkey_private_rx_result steadkey_private_auth_receive_record(const uint8_t session_id[16], uint64_t sequence,
    const uint8_t *record, size_t length, size_t header_length, uint8_t *output, size_t capacity,
    const uint8_t **retry, size_t *retry_length);
bool steadkey_private_auth_can_send(const steadkey_private_link *link, size_t count);
bool steadkey_private_auth_send_header(const steadkey_private_link *link, uint8_t session_id[16], uint64_t *sequence);
bool steadkey_private_auth_seal_response(uint8_t *record, size_t capacity, size_t header_length,
    const uint8_t *plaintext, size_t length, bool cache_single_record);
