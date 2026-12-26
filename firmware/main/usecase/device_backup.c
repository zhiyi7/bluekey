#include "hal/platform_runtime.h"
#include "usecase/device_backup.h"
#include "usecase/device_reset.h"
#include "usecase/oath.h"
#include "usecase/pin_vault.h"
#include "protocol/item_wire.h"
#include "protocol/steadkey_private_protocol.generated.h"
#include "usecase/fido.h"
#include "usecase/shortcut.h"
#include "record/banked_record.h"
#include "hal/crypto.h"
#include "hal/random.h"
#include "bootstrap.h"
#include "common/byte_order.h"
#include "common/utf8.h"
#include "mbedtls/platform_util.h"
#include <stdlib.h>
#include <string.h>

static steadkey_result export_vault_item(uint8_t kind, vault_item_cursor *cursor, uint8_t *out,
    size_t capacity, size_t *length)
{
    vault_entry_id id;
    steadkey_result rc;
    size_t scratch;
    switch (kind) {
    case STEADKEY_ITEM_LOGIN: scratch = LOGIN_WORKSPACE_BYTES; rc = steadkey_login_list(cursor, &id); break;
    case STEADKEY_ITEM_CARD: scratch = CARD_WORKSPACE_BYTES; rc = steadkey_card_list(cursor, &id); break;
    case STEADKEY_ITEM_NOTE: scratch = 0; rc = steadkey_note_list(cursor, &id); break;
    default: return STEADKEY_ERR_INVALID_ARGUMENT;
    }
    if (rc != STEADKEY_OK) return rc;
    uint8_t *buffer = scratch ? malloc(scratch) : NULL;
    if (scratch && !buffer) return STEADKEY_ERR_NO_MEMORY;
    const vault_item_buffer workspace = {.bytes = buffer, .capacity = scratch};
    steadkey_wire_item row = {0};
    if (kind == STEADKEY_ITEM_LOGIN) {
        row.login.workspace = workspace;
        rc = steadkey_login_read(&id, 0, &row.login);
    } else if (kind == STEADKEY_ITEM_CARD) {
        row.card.workspace = workspace;
        rc = steadkey_card_read(&id, 0, &row.card);
    } else {
        rc = steadkey_note_load(&id, 0, &row.note);
    }
    if (rc == STEADKEY_OK) {
        /* The portable entry contains the original logical ID and fields, not the native record envelope. */
        cbor_writer writer = {.data = out, .capacity = capacity};
        cbor_head(&writer, 4, 2);
        steadkey_item_write_id(&writer, &id);
        steadkey_item_write_fields(&writer, kind, &row, NULL, 0);
        if (writer.bad) rc = STEADKEY_ERR_BUFFER_TOO_SMALL;
        else *length = writer.length;
    }
    if (kind == STEADKEY_ITEM_NOTE) note_release(&row.note);
    if (buffer) { mbedtls_platform_zeroize(buffer, scratch); free(buffer); }
    return rc;
}

static steadkey_result import_vault_item(uint8_t kind, const uint8_t *data, size_t length)
{
    cbor_item frame, id, fields;
    if (!cbor_parse(data, length, &frame) || frame.type != 4 || frame.value != 2)
        return STEADKEY_ERR_RECORD_FORMAT_INVALID;
    cbor_reader reader = cbor_children(frame);
    steadkey_wire_item row = {0};
    vault_entry_id original;
    if (!cbor_read(&reader, &id) || !steadkey_item_wire_id(id, &original) ||
        !cbor_read(&reader, &fields) || !steadkey_item_decode_fields(kind, fields, &row))
        return STEADKEY_ERR_RECORD_FORMAT_INVALID;
    vault_item_write_result saved;
    if (kind == STEADKEY_ITEM_LOGIN) return steadkey_login_save(&original, 0, &row.login, &saved);
    if (kind == STEADKEY_ITEM_CARD) return steadkey_card_save(&original, 0, &row.card, &saved);
    if (kind == STEADKEY_ITEM_NOTE) {
        if (!platform_secure_notes_supported()) return STEADKEY_ERR_NOTE_NOT_ENABLED;
        return steadkey_note_save(&original, 0, &row.note, &saved);
    }
    return STEADKEY_ERR_INVALID_ARGUMENT;
}

static steadkey_result export_shortcut(vault_item_cursor *cursor, uint8_t *out, size_t capacity, size_t *length)
{
    vault_entry_id id;
    shortcut_item_data item = {0};
    steadkey_result rc = steadkey_shortcut_export(cursor, &id, &item);
    if (!rc) {
        cbor_writer writer = {.data = out, .capacity = capacity};
        cbor_head(&writer, 4, 3);
        steadkey_item_write_id(&writer, &id);
        cbor_head(&writer, 0, item.binding);
        cbor_text_bytes(&writer, item.text, item.length);
        if (writer.bad) rc = STEADKEY_ERR_BUFFER_TOO_SMALL;
        else *length = writer.length;
    }
    mbedtls_platform_zeroize(&item, sizeof(item));
    return rc;
}

static steadkey_result import_shortcut(const uint8_t *bytes, size_t length)
{
    cbor_item frame, id, binding, text;
    vault_entry_id original;
    if (!cbor_parse(bytes, length, &frame) || frame.type != 4 || frame.value != 3)
        return STEADKEY_ERR_RECORD_FORMAT_INVALID;
    cbor_reader reader = cbor_children(frame);
    if (!cbor_read(&reader, &id) || !steadkey_item_wire_id(id, &original) ||
        !cbor_read(&reader, &binding) || binding.type != 0 || binding.value > STEADKEY_SHORTCUT_LONG ||
        !cbor_read(&reader, &text) || text.type != 3 || text.length > SHORTCUT_TEXT_MAX)
        return STEADKEY_ERR_RECORD_FORMAT_INVALID;
    shortcut_item_data item = {.binding = binding.value, .length = text.length};
    memcpy(item.text, text.data, text.length);
    const steadkey_result rc = steadkey_shortcut_import(&original, &item);
    mbedtls_platform_zeroize(&item, sizeof(item));
    return rc;
}

static uint8_t item_kind(device_backup_kind kind)
{
    switch (kind) {
    case DEVICE_BACKUP_LOGIN: return STEADKEY_ITEM_LOGIN;
    case DEVICE_BACKUP_CARD: return STEADKEY_ITEM_CARD;
    case DEVICE_BACKUP_NOTE: return STEADKEY_ITEM_NOTE;
    default: return 0;
    }
}

static size_t archive_entry_limit(device_backup_kind kind)
{
    switch (kind) {
    case DEVICE_BACKUP_LARGE_BLOB: return FIDO_LARGE_BLOB_MAX_BYTES;
    case DEVICE_BACKUP_PASSKEY: return 540;
    case DEVICE_BACKUP_OATH: return 540;
    case DEVICE_BACKUP_SHORTCUT: return 128;
    case DEVICE_BACKUP_NOTE:
        if (!platform_secure_notes_supported()) return 0;
        break;
    default: break;
    }
    const steadkey_private_item_message_budget *budget = steadkey_private_item_message_budget_for(item_kind(kind));
    return budget ? budget->backup_entry_max_bytes : 0;
}

static steadkey_result read_passkey(vault_item_cursor *cursor, cbor_writer *out)
{
    passkey_credential_id id;
    passkey_item_data row = {0};
    steadkey_result rc = fido_inventory_next(cursor, &id);
    if (rc == STEADKEY_OK) rc = fido_find(id.bytes, sizeof(id.bytes), NULL, true, &row);
    if (rc == STEADKEY_OK) {
        cbor_head(out, 4, 8);
        cbor_bytes(out, id.bytes, sizeof(id.bytes));
        cbor_bytes(out, row.rp_id, row.rp_id_length);
        cbor_bytes(out, row.user_id, row.user_id_length);
        cbor_bytes(out, row.user_name, row.user_name_length);
        cbor_bytes(out, row.key_material, passkey_key_bytes(row.algorithm));
        cbor_bytes(out, row.cred_blob, row.cred_blob_length);
        cbor_head(out, 0, row.uv_policy);
        uint8_t flags = row.backup_eligible | (row.backed_up << 1) |
            (row.has_large_blob_key << 2) | (row.has_hmac_secret << 3) |
            ((passkey_algorithm_tag(row.algorithm) - 1) << 4);
        cbor_head(out, 0, flags);
    }
    mbedtls_platform_zeroize(&row, sizeof(row));
    return rc;
}

static bool oath_text_valid(const uint8_t *name, size_t name_length, const uint8_t *label, size_t label_length,
    const uint8_t *issuer, size_t issuer_length)
{
    return name_length && name_length <= OATH_NAME_MAX && steadkey_valid_printable_utf8(name, name_length) &&
        steadkey_valid_printable_utf8(label, label_length) && steadkey_valid_printable_utf8(issuer, issuer_length);
}

static steadkey_result read_oath(bool granted, vault_item_cursor *cursor, cbor_writer *out)
{
    totp_item_data row = {0};
    vault_entry_id id;
    steadkey_result rc = oath_next(granted, cursor, &id, &row);
    if (rc == STEADKEY_OK && !oath_text_valid(row.canonical_name, row.canonical_name_length,
        row.label, row.label_length, row.issuer, row.issuer_length)) rc = STEADKEY_ERR_RECORD_FORMAT_INVALID;
    if (rc == STEADKEY_OK) {
        cbor_head(out, 4, 9);
        cbor_bytes(out, id.bytes, sizeof(id.bytes));
        cbor_bytes(out, row.canonical_name, row.canonical_name_length);
        cbor_bytes(out, row.label, row.label_length);
        cbor_bytes(out, row.issuer, row.issuer_length);
        cbor_bytes(out, row.seed, row.seed_length);
        cbor_head(out, 0, row.algorithm);
        cbor_head(out, 0, row.digits);
        cbor_head(out, 0, row.period_seconds);
        cbor_bool(out, row.touch_required);
    }
    mbedtls_platform_zeroize(&row, sizeof(row));
    return rc;
}

steadkey_result steadkey_device_backup_read_entry(device_backup_kind kind, bool oath_granted,
    vault_item_cursor *cursor, uint8_t *out, size_t capacity, size_t *length)
{
    if (kind == DEVICE_BACKUP_LARGE_BLOB) {
        if (cursor->query_kind) return STEADKEY_CURSOR_END;
        cursor->query_kind = kind;
        const steadkey_result rc = fido_large_blob_find_unique(out, capacity, length);
        if (rc == STEADKEY_ERR_FIDO_LARGE_BLOB_NOT_FOUND ||
            (rc == STEADKEY_OK && *length == 17 && out[0] == 0x80)) return STEADKEY_CURSOR_END;
        return rc;
    }
    if (kind == DEVICE_BACKUP_SHORTCUT) return export_shortcut(cursor, out, capacity, length);
    const uint8_t item = item_kind(kind);
    if (item) return export_vault_item(item, cursor, out, capacity, length);
    cbor_writer writer = {.data = out, .capacity = capacity};
    const steadkey_result rc = kind == DEVICE_BACKUP_PASSKEY ? read_passkey(cursor, &writer) :
        kind == DEVICE_BACKUP_OATH ? read_oath(oath_granted, cursor, &writer) : STEADKEY_ERR_INVALID_ARGUMENT;
    if (rc != STEADKEY_OK) return rc;
    if (writer.bad) return STEADKEY_ERR_BUFFER_TOO_SMALL;
    *length = writer.length;
    return STEADKEY_OK;
}

static bool binary(cbor_item field, size_t min, size_t max)
{
    return field.type == 2 && field.length >= min && field.length <= max;
}

static bool number(cbor_item field, uint32_t limit)
{
    return field.type == 0 && field.value <= limit;
}

static steadkey_result create_passkey(const cbor_item v[8])
{
    if (!binary(v[0], 32, 32) || !binary(v[1], 1, PASSKEY_RP_ID_MAX) ||
        !binary(v[2], 0, PASSKEY_USER_ID_MAX) || !binary(v[3], 0, PASSKEY_USER_NAME_MAX) ||
        !binary(v[4], 32, PASSKEY_KEY_MATERIAL_BYTES) || !binary(v[5], 0, PASSKEY_CRED_BLOB_MAX) ||
        !number(v[6], PASSKEY_UV_REQUIRED) || !number(v[7], 255))
        return STEADKEY_ERR_RECORD_FORMAT_INVALID;
    passkey_credential_id id;
    passkey_item_data row = {.algorithm = passkey_from_tag(1 + (v[7].value >> 4)),
        .rp_id_length = v[1].length,
        .user_id_length = v[2].length, .user_name_length = v[3].length, .cred_blob_length = v[5].length,
        .uv_policy = v[6].value,
        .backup_eligible = (v[7].value & 1) != 0, .backed_up = (v[7].value & 2) != 0,
        .has_large_blob_key = (v[7].value & 4) != 0, .has_hmac_secret = (v[7].value & 8) != 0};
    if (!row.algorithm || v[4].length != passkey_key_bytes(row.algorithm))
        return STEADKEY_ERR_RECORD_FORMAT_INVALID;
    memcpy(id.bytes, v[0].data, sizeof(id.bytes));
    memcpy(row.rp_id, v[1].data, v[1].length);
    memcpy(row.user_id, v[2].data, v[2].length);
    memcpy(row.user_name, v[3].data, v[3].length);
    memcpy(row.key_material, v[4].data, v[4].length);
    memcpy(row.cred_blob, v[5].data, v[5].length);
    const steadkey_result rc = fido_create_resident(&id, &row);
    mbedtls_platform_zeroize(&row, sizeof(row));
    return rc;
}

static steadkey_result create_oath(bool granted, const cbor_item v[9])
{
    if (!binary(v[0], VAULT_ITEM_NAME_BYTES, VAULT_ITEM_NAME_BYTES) || !binary(v[1], 1, OATH_NAME_MAX) ||
        !binary(v[2], 0, TOTP_LABEL_MAX) || !binary(v[3], 0, TOTP_ISSUER_MAX) || !binary(v[4], 1, TOTP_SEED_MAX) ||
        !number(v[5], TOTP_SHA512) || !number(v[6], 8) || (v[6].value != 6 && v[6].value != 8) ||
        !number(v[7], 120) || v[7].value < 15 || v[8].type != 7 || (v[8].value != 20 && v[8].value != 21))
        return STEADKEY_ERR_RECORD_FORMAT_INVALID;
    if (!oath_text_valid(v[1].data, v[1].length, v[2].data, v[2].length, v[3].data, v[3].length))
        return STEADKEY_ERR_RECORD_FORMAT_INVALID;
    vault_entry_id id, saved;
    memcpy(id.bytes, v[0].data, sizeof(id.bytes));
    totp_item_data row = {.canonical_name_length = v[1].length, .label_length = v[2].length,
        .issuer_length = v[3].length, .seed_length = v[4].length, .algorithm = v[5].value,
        .digits = v[6].value, .period_seconds = v[7].value, .touch_required = v[8].value == 21};
    memcpy(row.canonical_name, v[1].data, v[1].length);
    memcpy(row.label, v[2].data, v[2].length);
    memcpy(row.issuer, v[3].data, v[3].length);
    memcpy(row.seed, v[4].data, v[4].length);
    const steadkey_result rc = oath_create(granted, &id, &row, &saved);
    mbedtls_platform_zeroize(&row, sizeof(row));
    return rc;
}

steadkey_result steadkey_device_backup_create_entry(device_backup_kind kind, bool oath_granted,
    const uint8_t *data, size_t length)
{
    if (kind == DEVICE_BACKUP_LARGE_BLOB) {
        if (length < 17 || (length == 17 && data && data[0] == 0x80)) return STEADKEY_ERR_RECORD_FORMAT_INVALID;
        const steadkey_result rc = fido_large_blob_check_empty();
        return rc == STEADKEY_OK ? fido_large_blob_upsert(data, length) : rc;
    }
    if (kind == DEVICE_BACKUP_SHORTCUT) return import_shortcut(data, length);
    const uint8_t item = item_kind(kind);
    if (item) return import_vault_item(item, data, length);
    cbor_item root, fields[9];
    const size_t field_count = kind == DEVICE_BACKUP_PASSKEY ? 8 : 9;
    if (!cbor_parse(data, length, &root) || root.type != 4 || root.value != field_count || root.encoded_length != length)
        return STEADKEY_ERR_RECORD_FORMAT_INVALID;
    cbor_reader reader = cbor_children(root);
    for (size_t i = 0; i < field_count; ++i)
        if (!cbor_read(&reader, &fields[i])) return STEADKEY_ERR_RECORD_FORMAT_INVALID;
    return kind == DEVICE_BACKUP_PASSKEY ? create_passkey(fields) :
        kind == DEVICE_BACKUP_OATH ? create_oath(oath_granted, fields) : STEADKEY_ERR_INVALID_ARGUMENT;
}

enum { IDLE, EXPORTING, RESTORING };
enum { FIRST = 1, LAST = 2, PREFIX = 3 };
static const uint8_t magic[] = {'S','T','E','A','D','K','E','Y',DEVICE_BACKUP_VERSION};
static const int64_t idle_us = INT64_C(90000000);
static struct {
    unsigned mode;
    int64_t until;
    uint32_t sequence, omissions, record_number;
    device_backup_kind kind;
    vault_item_cursor cursor;
    uint8_t header[DEVICE_BACKUP_HEADER], key[DEVICE_BACKUP_KEY];
    uint8_t *payload;
    size_t capacity, length, offset;
    bool skip_unreadable, oath_empty;
} transfer;

static void release_payload(void)
{
    if (transfer.payload) {
        mbedtls_platform_zeroize(transfer.payload, transfer.capacity);
        free(transfer.payload);
    }
    transfer.payload = NULL;
    transfer.capacity = transfer.length = transfer.offset = 0;
}

void steadkey_device_backup_abort(void)
{
    release_payload();
    mbedtls_platform_zeroize(&transfer, sizeof(transfer));
}

bool steadkey_device_backup_active(int64_t now)
{
    if (transfer.mode && now >= transfer.until) steadkey_device_backup_abort();
    return transfer.mode != IDLE;
}

static steadkey_result admit(int64_t now, bool restore)
{
    if (steadkey_device_backup_active(now) || steadkey_device_reset_pending() ||
        steadkey_device_reset_restarting()) return STEADKEY_ERR_BACKUP_TRANSFER_BUSY;
    if (!steadkey_runtime_available() || (restore && steadkey_runtime_read_only())) return STEADKEY_ERR_BACKUP_STORAGE_UNAVAILABLE;
    if (!pin_vault_is_unlocked()) return STEADKEY_ERR_ACCESS_DENIED;
    return STEADKEY_OK;
}

steadkey_result steadkey_device_backup_check_empty(int64_t now)
{
    steadkey_result rc = admit(now, true);
    if (rc != STEADKEY_OK) return rc;
    pin_vault_status pin;
    rc = pin_vault_get_status(&pin);
    if (rc != STEADKEY_OK) return rc;
    if (pin.change_pending) return STEADKEY_ERR_PIN_CHANGE_IN_PROGRESS;
    for (char area = 'a'; area <= 'b'; ++area) {
        for (record_banked_group group = RECORD_BANK_PASSKEY; group < RECORD_BANK_GROUP_COUNT; ++group) {
            uint32_t count;
            rc = record_banked_count(group, area, &count);
            if (rc != STEADKEY_OK) return rc;
            if (count) return STEADKEY_ERR_BACKUP_TARGET_NOT_EMPTY;
        }
        uint32_t count;
        rc = totp_count(area, &count);
        if (rc != STEADKEY_OK) return rc;
        if (count) return STEADKEY_ERR_BACKUP_TARGET_NOT_EMPTY;
    }
    rc = fido_large_blob_check_empty();
    return rc == STEADKEY_ERR_ALREADY_EXISTS ? STEADKEY_ERR_BACKUP_TARGET_NOT_EMPTY : rc;
}

static bool crypt(bool encrypt, uint32_t sequence, const uint8_t *input, size_t size, uint8_t *output)
{
    uint8_t aad[DEVICE_BACKUP_HEADER + 4], nonce[DEVICE_BACKUP_NONCE];
    memcpy(aad, transfer.header, DEVICE_BACKUP_HEADER);
    steadkey_write_be32(aad + DEVICE_BACKUP_HEADER, sequence);
    memcpy(nonce, transfer.header + DEVICE_BACKUP_HEADER - DEVICE_BACKUP_NONCE, sizeof(nonce));
    for (size_t i = 0; i < 4; ++i) nonce[sizeof(nonce) - 4 + i] ^= aad[DEVICE_BACKUP_HEADER + i];
    return steadkey_gcm(encrypt, transfer.key, nonce, aad, sizeof(aad), input,
        encrypt ? size : size + DEVICE_BACKUP_TAG, output,
        encrypt ? size + DEVICE_BACKUP_TAG : size) == STEADKEY_OK;
}

static steadkey_result fail(steadkey_result result)
{
    steadkey_device_backup_abort();
    return result;
}

static void start(unsigned mode, int64_t now)
{
    transfer.mode = mode;
    transfer.until = now + idle_us;
    transfer.sequence = 1;
}

steadkey_result steadkey_device_backup_begin_export(const uint8_t key[DEVICE_BACKUP_KEY],
    const uint8_t salt[DEVICE_BACKUP_SALT], bool oath_granted, bool skip_unreadable, int64_t now,
    uint8_t header[DEVICE_BACKUP_HEADER], uint8_t tag[DEVICE_BACKUP_TAG])
{
    steadkey_result rc = admit(now, false);
    if (rc != STEADKEY_OK) return rc;
    if (!key || !salt || !header || !tag) return STEADKEY_ERR_INVALID_ARGUMENT;
    uint32_t count;
    bool protected;
    rc = oath_count(&count);
    if (rc == STEADKEY_OK) rc = oath_access(&protected, NULL, NULL);
    if (rc != STEADKEY_OK) return rc;
    if (count && protected && !oath_granted) return STEADKEY_ERR_OATH_AUTHORIZATION_REQUIRED;
    memcpy(transfer.key, key, sizeof(transfer.key));
    memcpy(transfer.header, magic, sizeof(magic));
    memcpy(transfer.header + sizeof(magic), salt, DEVICE_BACKUP_SALT);
    if (random_bytes(transfer.header + sizeof(magic) + DEVICE_BACKUP_SALT, DEVICE_BACKUP_NONCE) != STEADKEY_OK)
        return fail(STEADKEY_ERR_RANDOM_GENERATION_FAILED);
    uint8_t dummy = 0;
    if (!crypt(true, 0, &dummy, 0, tag)) return fail(STEADKEY_ERR_CRYPTO_OPERATION_FAILED);
    memcpy(header, transfer.header, sizeof(transfer.header));
    /* Older v10 readers reject the new kind before committing any other records. */
    transfer.kind = DEVICE_BACKUP_LARGE_BLOB;
    transfer.skip_unreadable = skip_unreadable;
    transfer.oath_empty = count == 0;
    start(EXPORTING, now);
    return STEADKEY_OK;
}

static bool skippable(steadkey_result rc)
{
    return rc == STEADKEY_ERR_RECORD_FORMAT_INVALID || rc == STEADKEY_ERR_VAULT_RECORD_AUTHENTICATION_FAILED ||
        rc == STEADKEY_ERR_VAULT_ENVELOPE_FORMAT_INVALID || rc == STEADKEY_ERR_RECORD_BINDING_MISMATCH ||
        rc == STEADKEY_ERR_DATA_CORRUPT;
}

steadkey_result steadkey_device_backup_export_next(uint32_t sequence, bool oath_granted, int64_t now,
    device_backup_export_frame *out)
{
    if (!out || !steadkey_device_backup_active(now) || transfer.mode != EXPORTING ||
        sequence != transfer.sequence || sequence == UINT32_MAX) return STEADKEY_ERR_BACKUP_SEQUENCE_INVALID;
    if (!pin_vault_is_unlocked()) return fail(STEADKEY_ERR_ACCESS_DENIED);
    *out = (device_backup_export_frame){0};
    while (!transfer.length && transfer.kind != 0) {
        const size_t limit = transfer.kind == DEVICE_BACKUP_OATH && transfer.oath_empty ? 0 :
            archive_entry_limit(transfer.kind);
        if (limit) {
            if (!transfer.payload) {
                transfer.payload = malloc(limit);
                if (!transfer.payload) return fail(STEADKEY_ERR_NO_MEMORY);
                transfer.capacity = limit;
            }
            const vault_item_filename before = transfer.cursor.scan.after;
            steadkey_result rc = steadkey_device_backup_read_entry(transfer.kind, oath_granted,
                &transfer.cursor, transfer.payload, transfer.capacity, &transfer.length);
            if (rc == STEADKEY_OK) {
                ++transfer.record_number;
                break;
            }
            release_payload();
            if (rc != STEADKEY_CURSOR_END) {
                if (!transfer.skip_unreadable || !skippable(rc) ||
                    (transfer.kind != DEVICE_BACKUP_LARGE_BLOB &&
                     !memcmp(&before, &transfer.cursor.scan.after, sizeof(before)))) return fail(rc);
                out->omitted = true;
                out->record_kind = transfer.kind;
                out->record_number = ++transfer.record_number;
                ++transfer.omissions;
                transfer.until = now + idle_us;
                return STEADKEY_OK;
            }
        }
        if (transfer.kind == DEVICE_BACKUP_LARGE_BLOB) transfer.kind = DEVICE_BACKUP_PASSKEY;
        else if (transfer.kind == DEVICE_BACKUP_NOTE) transfer.kind = 0;
        else transfer.kind++;
        transfer.record_number = 0;
        transfer.cursor = (vault_item_cursor){0};
    }
    uint8_t plain[PREFIX + DEVICE_BACKUP_CHUNK];
    size_t length = 0;
    if (transfer.length) {
        const size_t remaining = transfer.length - transfer.offset;
        const size_t n = remaining < DEVICE_BACKUP_CHUNK ? remaining : DEVICE_BACKUP_CHUNK;
        plain[0] = transfer.kind;
        plain[1] = (!transfer.offset ? FIRST : 0) | (remaining == n ? LAST : 0);
        plain[2] = 0;
        memcpy(plain + PREFIX, transfer.payload + transfer.offset, n);
        transfer.offset += n;
        length = n + PREFIX;
    }
    const bool ok = crypt(true, sequence, plain, length, out->bytes);
    mbedtls_platform_zeroize(plain, sizeof(plain));
    if (!ok) return fail(STEADKEY_ERR_CRYPTO_OPERATION_FAILED);
    out->length = length + DEVICE_BACKUP_TAG;
    out->omissions = transfer.omissions;
    if (!length) steadkey_device_backup_abort();
    else {
        if (transfer.offset == transfer.length) release_payload();
        transfer.sequence++;
        transfer.until = now + idle_us;
    }
    return STEADKEY_OK;
}

steadkey_result steadkey_device_backup_begin_restore(const uint8_t key[DEVICE_BACKUP_KEY],
    const uint8_t header[DEVICE_BACKUP_HEADER], const uint8_t tag[DEVICE_BACKUP_TAG],
    int64_t now)
{
    if (!key || !header || !tag || memcmp(header, magic, sizeof(magic)))
        return STEADKEY_ERR_BACKUP_FORMAT_INVALID;
    const steadkey_result rc = steadkey_device_backup_check_empty(now);
    if (rc != STEADKEY_OK) return rc;
    memcpy(transfer.key, key, sizeof(transfer.key));
    memcpy(transfer.header, header, sizeof(transfer.header));
    uint8_t dummy = 0;
    if (!crypt(false, 0, tag, 0, &dummy)) return fail(STEADKEY_ERR_BACKUP_AUTHENTICATION_FAILED);
    start(RESTORING, now);
    return STEADKEY_OK;
}

static steadkey_result restore_record(const uint8_t *plain, size_t length, bool oath_granted)
{
    const device_backup_kind kind = plain[0];
    const uint8_t flags = plain[1];
    const size_t limit = archive_entry_limit(kind), n = length - PREFIX;
    if (!limit || plain[2] || (flags & ~(FIRST | LAST)) || n > limit)
        return STEADKEY_ERR_BACKUP_FORMAT_INVALID;
    if ((flags & FIRST) && transfer.payload) return STEADKEY_ERR_BACKUP_FORMAT_INVALID;
    if (flags == (FIRST | LAST))
        return steadkey_device_backup_create_entry(kind, oath_granted, plain + PREFIX, n);
    if (flags & FIRST) {
        transfer.payload = malloc(limit);
        if (!transfer.payload) return STEADKEY_ERR_NO_MEMORY;
        transfer.capacity = limit;
        transfer.kind = kind;
    }
    if (!transfer.payload || transfer.kind != kind || n > transfer.capacity - transfer.length)
        return STEADKEY_ERR_BACKUP_FORMAT_INVALID;
    memcpy(transfer.payload + transfer.length, plain + PREFIX, n);
    transfer.length += n;
    if (!(flags & LAST)) return STEADKEY_OK;
    const steadkey_result rc = steadkey_device_backup_create_entry(kind, oath_granted, transfer.payload, transfer.length);
    release_payload();
    return rc;
}

steadkey_result steadkey_device_backup_restore_next(uint32_t sequence, const uint8_t *frame, size_t length,
    bool finish, bool oath_granted, int64_t now)
{
    if (!steadkey_device_backup_active(now) || transfer.mode != RESTORING ||
        sequence != transfer.sequence || sequence == UINT32_MAX) return STEADKEY_ERR_BACKUP_SEQUENCE_INVALID;
    if (!pin_vault_is_unlocked()) return fail(STEADKEY_ERR_ACCESS_DENIED);
    if (!frame || (finish ? length != DEVICE_BACKUP_TAG || transfer.payload :
        length <= DEVICE_BACKUP_TAG + PREFIX || length > DEVICE_BACKUP_FRAME_MAX))
        return fail(STEADKEY_ERR_BACKUP_FORMAT_INVALID);
    uint8_t plain[PREFIX + DEVICE_BACKUP_CHUNK];
    const size_t size = length - DEVICE_BACKUP_TAG;
    steadkey_result rc = STEADKEY_ERR_BACKUP_AUTHENTICATION_FAILED;
    if (crypt(false, sequence, frame, size, plain))
        rc = finish ? STEADKEY_OK : restore_record(plain, size, oath_granted);
    mbedtls_platform_zeroize(plain, sizeof(plain));
    if (rc != STEADKEY_OK) return fail(rc);
    if (finish) {
        steadkey_device_backup_abort();
    } else {
        transfer.sequence++;
        transfer.until = now + idle_us;
    }
    return STEADKEY_OK;
}
