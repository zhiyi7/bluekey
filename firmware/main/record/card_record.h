#pragma once

#include "types_record.h"

enum { CARD_TITLE_MAX = 128, CARD_NETWORK_MAX = 32, CARD_LAST_DIGITS_MAX = 4 };
typedef struct {
    vault_item_buffer workspace;
    uint32_t revision;
    vault_text_view title, cardholder, network, number, cvv, issuer, notes;
    bool has_expiry;
    uint16_t expiry_year;
    uint8_t expiry_month;
} card_item_data;


/* Caller supplies the selected area, record key and holds the execution lock.
 * Read views refer to the caller workspace; a zero revision means current. */
steadkey_result card_find_unique(const vault_record_context *storage, const vault_entry_id *id,
    uint32_t expected_revision, card_item_data *out);
/* NULL id generates a unique ID. A supplied ID must be unused. */
steadkey_result card_create(const vault_record_context *storage, const vault_entry_id *id,
    const card_item_data *data, vault_item_write_result *result);
steadkey_result card_update(const vault_record_context *storage, const vault_entry_id *id,
    const card_item_data *data, const vault_item_write_request *request, vault_item_write_result *result);
steadkey_result card_upsert(const vault_record_context *storage, const vault_entry_id *id,
    const card_item_data *data, const vault_item_write_request *request, vault_item_write_result *result);
steadkey_result card_delete(const vault_record_context *storage, const vault_entry_id *id,
    const vault_item_write_request *request, vault_item_write_result *result);
steadkey_result card_find_many(const vault_record_context *storage, vault_item_cursor *cursor, vault_entry_id *out);

enum { CARD_WIRE_HEADER_BYTES = 12, CARD_HOLDER_MAX = 128, CARD_NUMBER_MAX = 24,
    CARD_CVV_MAX = 6, CARD_ISSUER_MAX = 128, CARD_NOTES_MAX = 1024, CARD_FIELD_COUNT = 7,
    CARD_WIRE_LIMIT = CARD_WIRE_HEADER_BYTES + CARD_FIELD_COUNT * 2 + CARD_TITLE_MAX +
        CARD_HOLDER_MAX + CARD_NETWORK_MAX + CARD_NUMBER_MAX + CARD_CVV_MAX + CARD_ISSUER_MAX + CARD_NOTES_MAX };
