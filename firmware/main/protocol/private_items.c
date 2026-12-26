#include "usecase/device_backup.h"
#include "protocol/steadkey_status.h"
#include "protocol/private_items.h"
#include "auth/credential_sessions.h"
#include "auth/private_management.h"
#include "hal/platform_runtime.h"
#include "protocol/steadkey_private_protocol.generated.h"
#include "protocol/private_message.h"
#include "usecase/device_reset.h"
#include "usecase/item_access.h"
#include "usecase/pin_vault.h"
#include "bootstrap.h"
#include "protocol/vault_item_limits.generated.h"

#include <stdlib.h>
#include <string.h>
#include "mbedtls/platform_util.h"

#define BIT(n) (UINT64_C(1) << (n))

static struct {
    vault_item_cursor cursor;
    uint64_t next;
    uint32_t revision;
    uint8_t token[STEADKEY_ITEM_VIEW_TOKEN_BYTES];
} browsing[3];

bool steadkey_private_management_admitted(cbor_item args, const ctap_ui *ui)
{
    const uint8_t *identity, *proof;
    steadkey_private_decode_management_proof(args, &identity, &proof);
    return ui && ui->mac_peer_id && identity && proof &&
        steadkey_management_authorized(ui, pin_vault_is_unlocked(), proof, identity);
}

static bool supported(uint8_t kind)
{
    return kind == STEADKEY_ITEM_LOGIN || kind == STEADKEY_ITEM_CARD || (kind == STEADKEY_ITEM_NOTE && steadkey_item_notes_supported());
}

static uint8_t gate(cbor_item args, const ctap_ui *ui)
{
    if (!steadkey_private_management_admitted(args, ui)) return STEADKEY_CTAP_STATUS_PIN_REQUIRED;
    if (ui->cancelled && ui->cancelled(ui->context)) return STEADKEY_CTAP_STATUS_CANCELLED;
    if (steadkey_runtime_read_only()) return STEADKEY_PRIVATE_STATUS_STORAGEREADONLY;
    if (!steadkey_runtime_available()) return STEADKEY_CTAP_STATUS_OTHER;
    if (steadkey_device_reset_pending() || steadkey_reset_confirmation_armed() || steadkey_device_reset_restarting() ||
        steadkey_management_confirmation_kind() != STEADKEY_CONFIRMATION_NONE || steadkey_device_backup_active(platform_time_us()))
        return STEADKEY_PRIVATE_STATUS_MANAGEMENTBUSY;
    return STEADKEY_CTAP_STATUS_OK;
}

uint8_t steadkey_item_status(steadkey_result rc)
{
    switch (rc) {
    case STEADKEY_OK: return STEADKEY_CTAP_STATUS_OK;
    case STEADKEY_ERR_ACCESS_DENIED: return STEADKEY_CTAP_STATUS_PIN_REQUIRED;
    case STEADKEY_ERR_COMMIT_UNCONFIRMED: return STEADKEY_PRIVATE_STATUS_RESULTUNKNOWN;
    case STEADKEY_ERR_RECORD_NOT_FOUND: case STEADKEY_ERR_FILL_CLIENT_NOT_FOUND: return STEADKEY_CTAP_STATUS_NO_CREDENTIALS;
    case STEADKEY_ERR_ALREADY_EXISTS: case STEADKEY_ERR_STALE_CURSOR: case STEADKEY_ERR_STATE_CONFLICT:
        return STEADKEY_PRIVATE_STATUS_CONFLICT;
    case STEADKEY_ERR_VAULT_RECORD_TOO_LARGE: case STEADKEY_ERR_NOTE_BODY_SIZE_LIMIT_EXCEEDED:
    case STEADKEY_ERR_INVALID_ARGUMENT: return STEADKEY_CTAP_STATUS_INVALID_PARAMETER;
    case STEADKEY_ERR_BUFFER_TOO_SMALL: case STEADKEY_ERR_NO_SPACE: return STEADKEY_PRIVATE_STATUS_SPACEINSUFFICIENT;
    case STEADKEY_ERR_DATA_CORRUPT: case STEADKEY_ERR_RECORD_FORMAT_INVALID:
    case STEADKEY_ERR_VAULT_RECORD_AUTHENTICATION_FAILED: case STEADKEY_ERR_VAULT_ENVELOPE_FORMAT_INVALID:
        return STEADKEY_PRIVATE_STATUS_CORRUPT;
    default: return STEADKEY_CTAP_STATUS_OTHER;
    }
}

static size_t workspace_size(uint8_t kind)
{
    return kind == STEADKEY_ITEM_LOGIN ? LOGIN_WORKSPACE_BYTES :
        kind == STEADKEY_ITEM_CARD ? CARD_WORKSPACE_BYTES : NOTE_WORKSPACE_BYTES;
}

static steadkey_result read_item(uint8_t kind, const vault_entry_id *id, uint32_t rev, steadkey_wire_item *row,
    uint8_t *buffer, size_t size, uint32_t *actual)
{
    const vault_item_buffer workspace = {.bytes = buffer, .capacity = size};
    steadkey_result rc;
    if (kind == STEADKEY_ITEM_LOGIN) {
        row->login.workspace = workspace;
        rc = steadkey_login_read(id, rev, &row->login);
        *actual = row->login.revision;
    } else if (kind == STEADKEY_ITEM_CARD) {
        row->card.workspace = workspace;
        rc = steadkey_card_read(id, rev, &row->card);
        *actual = row->card.revision;
    } else {
        rc = steadkey_note_load(id, rev, &row->note);
        *actual = row->note.revision;
    }
    return rc;
}

static void masked_summary(uint8_t kind, const steadkey_wire_item *row, cbor_writer *writer)
{
    vault_text_view title, primary = {0}, secondary = {0};
    char lookup_key[LOGIN_LOOKUP_KEY_BYTES];
    if (kind == STEADKEY_ITEM_LOGIN) {
        title = row->login.title;
        primary = row->login.username;
        /* Only the normalized site identity is listed; URLs may contain secrets. */
        secondary = steadkey_login_site_preview(&row->login, lookup_key);
    } else if (kind == STEADKEY_ITEM_CARD) {
        title = row->card.title;
        primary = row->card.network;
        if (row->card.number.length > CARD_LAST_DIGITS_MAX) {
            secondary.bytes = row->card.number.bytes + row->card.number.length - CARD_LAST_DIGITS_MAX;
            secondary.length = CARD_LAST_DIGITS_MAX;
        }
    } else title = row->note.title;
    cbor_head(writer, 5, (title.bytes != NULL) + (primary.bytes != NULL) + (secondary.bytes != NULL));
    const vault_text_view fields[] = {title, primary, secondary};
    for (size_t i = 0; i < 3; ++i) {
        if (!fields[i].bytes) continue;
        size_t n = fields[i].length;
        if (n > 256) {
            n = 256;
            while (n && (fields[i].bytes[n] & 0xc0) == 0x80) --n;
        }
        cbor_int(writer, 5 + i); cbor_text_bytes(writer, fields[i].bytes, n);
    }
}

uint8_t steadkey_item_capabilities(cbor_writer *writer)
{
    steadkey_item_inventory inventory;
    const steadkey_result rc = steadkey_item_read_inventory(&inventory);
    if (rc != STEADKEY_OK) return steadkey_item_status(rc);
    const uint32_t counts[] = {inventory.login_count, inventory.card_count, inventory.note_count};
    cbor_head(writer, 5, 5);
    cbor_int(writer, 1); cbor_text(writer, inventory.board);
    cbor_int(writer, 2); cbor_int(writer, STEADKEY_PRIVATE_FRAGMENT_MAX_REQUEST_BYTES);
    cbor_int(writer, 3); cbor_head(writer, 0, inventory.partition_bytes);
    cbor_int(writer, 4); cbor_head(writer, 0, inventory.writable_bytes);
    /* Client discovers unsupported kinds from omission. */
    cbor_int(writer, 5); cbor_head(writer, 4, inventory.notes_supported ? 3 : 2);
    for (uint8_t kind = 1; supported(kind); ++kind) {
        cbor_head(writer, 5, 5);
        cbor_int(writer, 1); cbor_int(writer, kind);
        cbor_int(writer, 2); cbor_head(writer, 7, 22);
        cbor_int(writer, 3); cbor_head(writer, 0, counts[kind - 1]);
        cbor_int(writer, 4); cbor_int(writer, kind == STEADKEY_ITEM_NOTE ? NOTE_BODY_MAX : workspace_size(kind));
        cbor_int(writer, 5);
        const size_t count = sizeof(steadkey_item_field_limits) / sizeof(steadkey_item_field_limits[0]);
        size_t included = 0;
        for (size_t i = 0; i < count; ++i)
            if (!steadkey_item_field_limits[i].kind || steadkey_item_field_limits[i].kind == kind) ++included;
        cbor_head(writer, 4, included);
        for (size_t i = 0; i < count; ++i) {
            const steadkey_item_field_limit *f = &steadkey_item_field_limits[i];
            if (f->kind && f->kind != kind) continue;
            size_t fields = 1;
            for (unsigned k = 0; k < 7; ++k) if (f->mask & (1u << k)) ++fields;
            cbor_head(writer, 5, fields);
            cbor_int(writer, 1); cbor_text(writer, f->name);
            for (unsigned k = 0; k < 7; ++k)
                if (f->mask & (1u << k)) { cbor_int(writer, k + 2); cbor_head(writer, 0, f->limits[k]); }
        }
    }
    return STEADKEY_CTAP_STATUS_OK;
}

static uint8_t list_item(uint8_t kind, cbor_item args, const uint8_t *grant, cbor_writer *writer)
{
    const cbor_item at = cbor_key(args, 10), revision = cbor_key(args, 11);
    if (!at.encoded || at.type != 0) return STEADKEY_CTAP_STATUS_INVALID_PARAMETER;
    const size_t which = kind - 1;
    const uint32_t catalog = steadkey_item_catalog();
    if (!at.value) {
        memset(&browsing[which], 0, sizeof(browsing[which]));
        browsing[which].revision = catalog;
        memcpy(browsing[which].token, grant, sizeof(browsing[which].token));
    } else if (at.value != browsing[which].next || revision.type != 0 || revision.value != catalog ||
        browsing[which].revision != catalog || memcmp(browsing[which].token, grant, sizeof(browsing[which].token))) {
        return STEADKEY_PRIVATE_STATUS_CONFLICT;
    }
    vault_item_cursor cursor = browsing[which].cursor;
    vault_entry_id id;
    const steadkey_result next = kind == STEADKEY_ITEM_LOGIN ? steadkey_login_list(&cursor, &id) :
        kind == STEADKEY_ITEM_CARD ? steadkey_card_list(&cursor, &id) : steadkey_note_list(&cursor, &id);
    if (next != STEADKEY_CURSOR_END && next != STEADKEY_OK) return steadkey_item_status(next);
    if (next == STEADKEY_CURSOR_END) {
        cbor_head(writer, 5, 2);
        cbor_int(writer, 10); cbor_head(writer, 0, UINT64_MAX);
        cbor_int(writer, 11); cbor_head(writer, 0, catalog);
        return STEADKEY_CTAP_STATUS_OK;
    }
    const size_t size = kind == STEADKEY_ITEM_NOTE ? 0 : workspace_size(kind);
    uint8_t *buffer = size ? malloc(size) : NULL;
    if (size && !buffer) return STEADKEY_CTAP_STATUS_OTHER;
    steadkey_wire_item row = {0};
    uint32_t actual = 0;
    const steadkey_result result = read_item(kind, &id, 0, &row, buffer, size, &actual);
    cbor_head(writer, 5, 3);
    cbor_int(writer, 1); cbor_head(writer, 5, 4);
    cbor_int(writer, 1); steadkey_item_write_id(writer, &id);
    cbor_int(writer, 2); cbor_head(writer, 0, actual);
    cbor_int(writer, 3); cbor_int(writer, kind);
    cbor_int(writer, 5);
    if (result == STEADKEY_OK) masked_summary(kind, &row, writer);
    else { cbor_head(writer, 5, 1); cbor_int(writer, 90); cbor_int(writer, steadkey_item_status(result)); }
    cbor_int(writer, 10); cbor_head(writer, 0, at.value + 1);
    cbor_int(writer, 11); cbor_head(writer, 0, catalog);
    if (!writer->bad) { browsing[which].cursor = cursor; browsing[which].next = at.value + 1; }
    if (kind == STEADKEY_ITEM_NOTE) note_release(&row.note);
    if (buffer) { mbedtls_platform_zeroize(buffer, size); free(buffer); }
    return STEADKEY_CTAP_STATUS_OK;
}

static uint8_t read_details(uint8_t kind, const vault_entry_id *id, uint32_t revision, cbor_writer *writer)
{
    const size_t size = kind == STEADKEY_ITEM_NOTE ? 0 : workspace_size(kind);
    uint8_t *buffer = size ? malloc(size) : NULL;
    if (size && !buffer) return STEADKEY_CTAP_STATUS_OTHER;
    steadkey_wire_item row = {0};
    uint32_t actual = 0;
    const steadkey_result rc = read_item(kind, id, revision, &row, buffer, size, &actual);
    uint8_t status = steadkey_item_status(rc);
    if (rc == STEADKEY_OK) {
        cbor_writer measure = {.capacity = steadkey_private_item_message_budget_for(kind)->detail_max_bytes};
        steadkey_item_write_fields(&measure, kind, &row, id, actual);
        if (measure.bad) status = STEADKEY_PRIVATE_STATUS_INVALIDLENGTH;
        else {
            cbor_head(writer, 5, 4);
            cbor_int(writer, 1); steadkey_item_write_id(writer, id);
            cbor_int(writer, 2); cbor_head(writer, 0, actual);
            cbor_int(writer, 5); cbor_head(writer, 0, measure.length);
            /* Response contains one encoded item at offset zero. */
            cbor_int(writer, 6); cbor_head(writer, 4, 1);
            cbor_head(writer, 5, 2);
            cbor_int(writer, 1); cbor_int(writer, 0);
            cbor_int(writer, 2); cbor_head(writer, 2, measure.length);
            steadkey_item_write_fields(writer, kind, &row, id, actual);
        }
    }
    if (kind == STEADKEY_ITEM_NOTE) note_release(&row.note);
    if (buffer) { mbedtls_platform_zeroize(buffer, size); free(buffer); }
    return status;
}

static bool request_shape(uint64_t op, cbor_item args)
{
    uint64_t fields = BIT(1)|BIT(2);
    if (op == STEADKEY_PRIVATE_BUSINESS_ITEM_LIST) fields |= BIT(10)|BIT(11);
    if (op == STEADKEY_PRIVATE_BUSINESS_ITEM_READ || op == STEADKEY_PRIVATE_BUSINESS_ITEM_DELETE ||
        op == STEADKEY_PRIVATE_BUSINESS_ITEM_SAVE) fields |= BIT(3)|BIT(4);
    if (op == STEADKEY_PRIVATE_BUSINESS_ITEM_SAVE) fields |= BIT(5);
    unsigned auth = 0;
    cbor_reader reader = cbor_children(args);
    for (size_t i = 0; i < args.value; ++i) {
        cbor_item key, value;
        if (!cbor_read(&reader, &key) || !cbor_read(&reader, &value) || key.type != 0) return false;
        if (key.value >= 97 && key.value <= 99) {
            const unsigned bit = 1u << (key.value - 97);
            if (auth & bit) return false;
            auth |= bit;
        } else {
            if (key.value >= 64 || !(fields & BIT(key.value))) return false;
            fields &= ~BIT(key.value);
            if (key.value == 1 && (value.type != 0 || value.value != op)) return false;
        }
    }
    return true;
}

uint8_t steadkey_private_item_request(uint64_t op, cbor_item args, cbor_writer *writer, const ctap_ui *ui)
{
    if (args.type != 5 || !request_shape(op, args)) return STEADKEY_CTAP_STATUS_INVALID_PARAMETER;
    const uint8_t admission = gate(args, ui);
    if (admission) return admission;
    if (op == STEADKEY_PRIVATE_BUSINESS_ITEM_CAPABILITIES) return steadkey_item_capabilities(writer);
    const cbor_item tag = cbor_key(args, 2);
    if (tag.type != 0 || tag.value < 1 || tag.value > 3) return STEADKEY_CTAP_STATUS_INVALID_PARAMETER;
    const uint8_t kind = tag.value;
    if (!supported(kind)) return STEADKEY_PRIVATE_STATUS_UNSUPPORTED;
    const uint8_t *grant = cbor_fixed_bytes(cbor_key(args, 98), STEADKEY_ITEM_VIEW_TOKEN_BYTES);
    const bool allowed = grant && steadkey_item_view_authorized(steadkey_item_view_grants(), kind, grant);
    const cbor_item encoded_id = cbor_key(args, 3), revision = cbor_key(args, 4);
    const bool create = op == STEADKEY_PRIVATE_BUSINESS_ITEM_SAVE && !encoded_id.encoded && !revision.encoded;
    if (!create && !allowed) return STEADKEY_PRIVATE_STATUS_VIEWREQUIRED;
    if (op == STEADKEY_PRIVATE_BUSINESS_ITEM_LIST) return list_item(kind, args, grant, writer);
    vault_entry_id id;
    if (!create && (!steadkey_item_wire_id(encoded_id, &id) || revision.type != 0 ||
        !revision.encoded || !revision.value || revision.value > UINT32_MAX)) return STEADKEY_CTAP_STATUS_INVALID_PARAMETER;
    if (op == STEADKEY_PRIVATE_BUSINESS_ITEM_READ) return read_details(kind, &id, revision.value, writer);
    vault_item_write_result result;
    steadkey_result rc;
    if (op == STEADKEY_PRIVATE_BUSINESS_ITEM_DELETE) {
        rc = kind == STEADKEY_ITEM_LOGIN ? steadkey_login_remove(&id, revision.value, &result) :
            kind == STEADKEY_ITEM_CARD ? steadkey_card_remove(&id, revision.value, &result) :
            steadkey_note_remove(&id, revision.value, &result);
    } else if (op == STEADKEY_PRIVATE_BUSINESS_ITEM_SAVE) {
        const cbor_item fields = cbor_key(args, 5);
        steadkey_wire_item row = {0};
        if (!steadkey_item_decode_fields(kind, fields, &row)) return STEADKEY_CTAP_STATUS_INVALID_PARAMETER;
        rc = kind == STEADKEY_ITEM_LOGIN ? steadkey_login_save(create ? NULL : &id, revision.value, &row.login, &result) :
            kind == STEADKEY_ITEM_CARD ? steadkey_card_save(create ? NULL : &id, revision.value, &row.card, &result) :
            steadkey_note_save(create ? NULL : &id, revision.value, &row.note, &result);
    } else return STEADKEY_CTAP_STATUS_INVALID_COMMAND;
    if (rc == STEADKEY_OK) {
        cbor_head(writer, 5, 3);
        cbor_int(writer, 1); steadkey_item_write_id(writer, &result.id);
        cbor_int(writer, 2); cbor_head(writer, 0, result.revision);
        cbor_int(writer, 3); cbor_bool(writer, result.deleted);
    }
    return steadkey_item_status(rc);
}

uint8_t steadkey_private_item_view(cbor_item args, const uint8_t *binding, size_t length,
    cbor_writer *writer, const ctap_ui *ui, bool confirmed)
{
    const uint8_t admission = gate(args, ui);
    if (admission) return admission;
    const cbor_item kind = cbor_key(args, 2);
    if (kind.type != 0 || kind.value < 1 || kind.value > 3) return STEADKEY_CTAP_STATUS_INVALID_PARAMETER;
    if (!supported(kind.value)) return STEADKEY_PRIVATE_STATUS_UNSUPPORTED;
    if (cbor_int_is(cbor_key(args, 1), STEADKEY_PRIVATE_BUSINESS_ITEM_VIEW_CLOSE)) {
        const uint8_t *token = cbor_fixed_bytes(cbor_key(args, 98), STEADKEY_ITEM_VIEW_TOKEN_BYTES);
        if (!token || !steadkey_item_view_authorized(steadkey_item_view_grants(), kind.value, token))
            return STEADKEY_PRIVATE_STATUS_VIEWREQUIRED;
        steadkey_item_view_clear_kind(steadkey_item_view_grants(), kind.value);
        memset(&browsing[kind.value - 1], 0, sizeof(browsing[0]));
        return STEADKEY_CTAP_STATUS_OK;
    }
    if (!confirmed) {
        const int64_t now = platform_time_us();
        const uint8_t *identity = cbor_fixed_bytes(cbor_key(args, 97), STEADKEY_MANAGEMENT_ID_BYTES);
        steadkey_confirmation_result rc = steadkey_management_confirmation_begin(ui, STEADKEY_CONFIRMATION_OPERATION,
            now + INT64_C(90000000), now, identity, binding, length);
        if (rc != STEADKEY_OK) return steadkey_private_confirmation_status_code(rc);
        steadkey_confirmation_status info;
        rc = steadkey_management_confirmation_status(now, &info);
        if (rc == STEADKEY_OK) steadkey_private_write_confirmation_status(writer, info.id, info.remaining_ms, info.touched, NULL);
        return steadkey_private_confirmation_status_code(rc);
    }
    uint8_t grant[STEADKEY_ITEM_VIEW_TOKEN_BYTES];
    if (!steadkey_item_view_issue(steadkey_item_view_grants(), kind.value, grant)) return STEADKEY_CTAP_STATUS_OTHER;
    steadkey_private_write_item_view(writer, grant, sizeof(grant));
    mbedtls_platform_zeroize(grant, sizeof(grant));
    return STEADKEY_CTAP_STATUS_OK;
}

size_t steadkey_private_item_view_resume(const uint8_t *id, const uint8_t *identity, const uint8_t *token,
    const uint8_t *binding, size_t length, cbor_item args, uint8_t out[CTAP_LIMIT], const ctap_ui *ui)
{
    const steadkey_management_resume_result verdict = steadkey_management_confirmation_consume(ui,
        pin_vault_is_unlocked(), platform_time_us(), id, identity, token, binding, length);
    cbor_writer writer = {.data = out + 1, .capacity = CTAP_LIMIT - 1};
    const uint8_t status = verdict == STEADKEY_OK
        ? steadkey_private_item_view(args, binding, length, &writer, ui, true) : steadkey_private_resume_status_code(verdict);
    out[0] = writer.bad ? STEADKEY_CTAP_STATUS_OTHER : status;
    return out[0] == STEADKEY_CTAP_STATUS_OK ? 1 + writer.length : 1;
}
