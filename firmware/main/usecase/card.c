#include "usecase/card.h"
#include "usecase/item_access.h"

steadkey_result steadkey_card_read(const vault_entry_id *id, uint32_t revision, card_item_data *out)
{
    record_banked_access access = {0};
    steadkey_result rc = steadkey_item_access_open(RECORD_BANK_CARD, &access);
    if (rc == STEADKEY_OK) {
        rc = card_find_unique(&access.records, id, revision, out);
    }
    record_banked_access_close(&access);
    return rc;
}

steadkey_result steadkey_card_list(vault_item_cursor *cursor, vault_entry_id *id)
{
    record_banked_access access = {0};
    steadkey_result rc = steadkey_item_access_open(RECORD_BANK_CARD, &access);
    if (rc == STEADKEY_OK) {
        rc = card_find_many(&access.records, cursor, id);
    }
    record_banked_access_close(&access);
    return rc;
}

steadkey_result steadkey_card_count(uint32_t *out)
{
    record_banked_access access = {0};
    steadkey_result rc = steadkey_item_access_open(RECORD_BANK_CARD, &access);
    if (rc == STEADKEY_OK) {
        rc = record_banked_count(RECORD_BANK_CARD, access.records.area, out);
    }
    record_banked_access_close(&access);
    return rc;
}

steadkey_result steadkey_card_save(const vault_entry_id *id, uint32_t revision, const card_item_data *data,
    vault_item_write_result *out)
{
    if (!data || !data->number.bytes || !data->number.length || data->number.length > 24 ||
        (data->has_expiry && (data->expiry_year < 1000 || data->expiry_year > 9999 ||
        data->expiry_month < 1 || data->expiry_month > 12)) ||
        (data->cvv.bytes && (data->cvv.length < 3 || data->cvv.length > 6)))
        return STEADKEY_ERR_INVALID_ARGUMENT;
    for (size_t i = 0; i < data->number.length; ++i)
        if (data->number.bytes[i] < '0' || data->number.bytes[i] > '9') return STEADKEY_ERR_INVALID_ARGUMENT;
    for (size_t i = 0; i < data->cvv.length; ++i)
        if (!data->cvv.bytes || data->cvv.bytes[i] < '0' || data->cvv.bytes[i] > '9') return STEADKEY_ERR_INVALID_ARGUMENT;
    const vault_item_write_request request = {.expected_revision = revision};
    record_banked_access access = {0};
    steadkey_result rc = steadkey_item_access_open(RECORD_BANK_CARD, &access);
    if (rc == STEADKEY_OK) {
        rc = revision ? card_update(&access.records, id, data, &request, out) :
        card_create(&access.records, id, data, out);
        if (rc == STEADKEY_OK) steadkey_item_catalog_changed();
    }
    record_banked_access_close(&access);
    return rc;
}

steadkey_result steadkey_card_remove(const vault_entry_id *id, uint32_t revision, vault_item_write_result *out)
{
    const vault_item_write_request request = {.expected_revision = revision};
    record_banked_access access = {0};
    steadkey_result rc = steadkey_item_access_open(RECORD_BANK_CARD, &access);
    if (rc == STEADKEY_OK) {
        rc = card_delete(&access.records, id, &request, out);
        if (rc == STEADKEY_OK) steadkey_item_catalog_changed();
    }
    record_banked_access_close(&access);
    return rc;
}
