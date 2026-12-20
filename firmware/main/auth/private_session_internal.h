#pragma once
#include "bluekey_errors.h"
#include <stdbool.h>
#include "protocol/private_link.h"
#include "protocol/bluekey_private_protocol.generated.h"

enum { BLUEKEY_PRIVATE_RX_ACCEPTED = 1, BLUEKEY_PRIVATE_RX_DUPLICATE = 2 };
typedef bluekey_result bluekey_private_rx_result;

/* Only the serialized private carrier worker calls these operations. */

bool bluekey_private_auth_record_owned(const bluekey_private_link *link);
bool bluekey_private_auth_record_connected(const bluekey_private_link *link);
bool bluekey_private_auth_begin_message(uint32_t id);
/* Operations below reuse the link ownership established in this worker turn. */
void bluekey_private_auth_tick(void);
bool bluekey_private_auth_plain_operation(const char *operation);

bluekey_private_rx_result bluekey_private_auth_receive_record(const uint8_t session_id[16], uint64_t sequence,
    const uint8_t *record, size_t length, size_t header_length, uint8_t *output, size_t capacity,
    const uint8_t **retry, size_t *retry_length);
bool bluekey_private_auth_can_send(const bluekey_private_link *link, size_t count);
bool bluekey_private_auth_send_header(const bluekey_private_link *link, uint8_t session_id[16], uint64_t *sequence);
bool bluekey_private_auth_seal_response(uint8_t *record, size_t capacity, size_t header_length,
    const uint8_t *plaintext, size_t length, bool cache_single_record);
