#include "usecase/note.h"
#include "usecase/item_access.h"

steadkey_result steadkey_note_load(const vault_entry_id *id, uint32_t revision, note_item_data *out)
{
    record_banked_access access = {0};
    steadkey_result rc = steadkey_item_access_open(RECORD_BANK_NOTE, &access);
    if (rc == STEADKEY_OK) rc = note_load(&access.records, id, revision, out);
    record_banked_access_close(&access);
    return rc;
}

steadkey_result steadkey_note_list(vault_item_cursor *cursor, vault_entry_id *id)
{
    record_banked_access access = {0};
    steadkey_result rc = steadkey_item_access_open(RECORD_BANK_NOTE, &access);
    if (rc == STEADKEY_OK) {
        rc = note_find_many(&access.records, cursor, id);
    }
    record_banked_access_close(&access);
    return rc;
}

steadkey_result steadkey_note_count(uint32_t *out)
{
    record_banked_access access = {0};
    steadkey_result rc = steadkey_item_access_open(RECORD_BANK_NOTE, &access);
    if (rc == STEADKEY_OK) {
        rc = record_banked_count(RECORD_BANK_NOTE, access.records.area, out);
    }
    record_banked_access_close(&access);
    return rc;
}

steadkey_result steadkey_note_save(const vault_entry_id *id, uint32_t revision, const note_item_data *data,
    vault_item_write_result *out)
{
    if (!data || !data->body.bytes || data->format != NOTE_FORMAT_PLAIN_TEXT)
        return STEADKEY_ERR_INVALID_ARGUMENT;
    if (data->body.length > NOTE_BODY_MAX) return STEADKEY_ERR_NOTE_BODY_SIZE_LIMIT_EXCEEDED;
    const vault_item_write_request request = {.expected_revision = revision};
    record_banked_access access = {0};
    steadkey_result rc = steadkey_item_access_open(RECORD_BANK_NOTE, &access);
    if (rc == STEADKEY_OK) {
        rc = revision ? note_update(&access.records, id, data, &request, out) :
        note_create(&access.records, id, data, out);
        if (rc == STEADKEY_OK) steadkey_item_catalog_changed();
    }
    record_banked_access_close(&access);
    return rc;
}

steadkey_result steadkey_note_remove(const vault_entry_id *id, uint32_t revision, vault_item_write_result *out)
{
    const vault_item_write_request request = {.expected_revision = revision};
    record_banked_access access = {0};
    steadkey_result rc = steadkey_item_access_open(RECORD_BANK_NOTE, &access);
    if (rc == STEADKEY_OK) {
        rc = note_delete(&access.records, id, &request, out);
        if (rc == STEADKEY_OK) steadkey_item_catalog_changed();
    }
    record_banked_access_close(&access);
    return rc;
}
