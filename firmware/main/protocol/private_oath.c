#include "common/utf8.h"
#include "usecase/device_backup.h"
#include "protocol/steadkey_status.h"
#include "protocol/private_oath.h"
#include "auth/credential_sessions.h"
#include "auth/oath_session.h"
#include "auth/private_management.h"
#include "hal/platform_runtime.h"
#include "protocol/steadkey_private_protocol.generated.h"
#include "protocol/private_message.h"
#include "usecase/device_reset.h"
#include "usecase/oath.h"
#include "usecase/pin_vault.h"
#include "bootstrap.h"
#include "mbedtls/platform_util.h"

#include <string.h>

static uint8_t result_status(steadkey_result rc)
{
    switch (rc) {
    case STEADKEY_OK: return STEADKEY_CTAP_STATUS_OK;
    case STEADKEY_ERR_RECORD_NOT_FOUND: return STEADKEY_CTAP_STATUS_NO_CREDENTIALS;
    case STEADKEY_ERR_INVALID_ARGUMENT: return STEADKEY_CTAP_STATUS_INVALID_PARAMETER;
    case STEADKEY_ERR_ALREADY_EXISTS:
    case STEADKEY_ERR_TOTP_FULL_NAME_NOT_UNIQUE: return STEADKEY_PRIVATE_STATUS_CONFLICT;
    case STEADKEY_ERR_NO_SPACE: return STEADKEY_CTAP_STATUS_KEY_STORE_FULL;
    case STEADKEY_ERR_OATH_CHANGE_IN_PROGRESS: return STEADKEY_PRIVATE_STATUS_ROTATIONPENDING;
    case STEADKEY_ERR_OATH_AUTHORIZATION_REQUIRED: return STEADKEY_PRIVATE_STATUS_VIEWREQUIRED;
    case STEADKEY_ERR_OATH_PROOF_MISMATCH: return STEADKEY_CTAP_STATUS_PIN_INVALID;
    default: return STEADKEY_CTAP_STATUS_OTHER;
    }
}

bool steadkey_private_oath_operation(uint64_t operation)
{
    switch (operation) {
    case STEADKEY_PRIVATE_BUSINESS_TOTP_VIEW_OPEN:
    case STEADKEY_PRIVATE_BUSINESS_TOTP_VIEW_CLOSE:
    case STEADKEY_PRIVATE_BUSINESS_TOTP_ACCESS_SET:
    case STEADKEY_PRIVATE_BUSINESS_TOTP_LIST:
    case STEADKEY_PRIVATE_BUSINESS_TOTP_READ:
    case STEADKEY_PRIVATE_BUSINESS_TOTP_WRITE:
    case STEADKEY_PRIVATE_BUSINESS_TOTP_DELETE: return true;
    default: return false;
    }
}

static const uint8_t *view_token(cbor_item args)
{
    const cbor_item view = cbor_key(args, 98);
    return cbor_bytes_of(view, STEADKEY_OATH_VIEW_BYTES) ? view.data : NULL;
}

static uint8_t open_view(cbor_item args, cbor_writer *writer)
{
    bool protected;
    oath_application_id id;
    uint8_t key[OATH_AUTH_KEY_BYTES] = {0};
    const steadkey_private_oath_view_request request = steadkey_private_decode_oath_view(args);
    steadkey_oath_web_reply reply = {0};
    steadkey_result result = oath_access(&protected, &id, key);
    if (result == STEADKEY_OK) result = steadkey_oath_web_open(protected, key,
        request.has_exchange, request.proof, request.challenge, &reply);
    mbedtls_platform_zeroize(key, sizeof(key));
    uint8_t status = STEADKEY_CTAP_STATUS_OK;
    switch (result) {
    case STEADKEY_OATH_WEB_PUBLIC:
        steadkey_private_write_oath_view(writer, id.bytes, false, reply.token, NULL, NULL);
        break;
    case STEADKEY_OATH_WEB_CHALLENGE:
        steadkey_private_write_oath_view(writer, id.bytes, true, NULL, reply.challenge, NULL);
        break;
    case STEADKEY_OATH_WEB_GRANTED:
        if (oath_prepare_session() != STEADKEY_OK) {
            steadkey_oath_web_clear();
            status = STEADKEY_CTAP_STATUS_OTHER;
        } else steadkey_private_write_oath_view(writer, id.bytes, true, reply.token, NULL, reply.proof);
        break;
    case STEADKEY_ERR_OATH_WEB_EXCHANGE_INPUT_INVALID: status = STEADKEY_CTAP_STATUS_INVALID_PARAMETER; break;
    default: status = result_status(result); break;
    }
    mbedtls_platform_zeroize(&reply, sizeof(reply));
    return status;
}

static bool read_id(cbor_item field, vault_entry_id *id)
{
    if (!cbor_bytes_of(field, sizeof(id->bytes))) return false;
    memcpy(id->bytes, field.data, sizeof(id->bytes));
    return true;
}

static bool valid_timestamp(cbor_item time)
{
    return time.data && time.type == 0 && time.value <= UINT64_C(253402300799);
}

static uint8_t write_row(const totp_item_data *data, const vault_entry_id *id,
    uint64_t time, bool confirmed, cbor_writer *writer)
{
    if (!data->canonical_name_length || data->canonical_name_length > OATH_NAME_MAX ||
        !steadkey_valid_printable_utf8(data->canonical_name, data->canonical_name_length) ||
        !steadkey_valid_printable_utf8(data->label, data->label_length) ||
        !steadkey_valid_printable_utf8(data->issuer, data->issuer_length)) return STEADKEY_PRIVATE_STATUS_CORRUPT;
    char code[9] = {0};
    const oath_code_result r = oath_calculate_at(data, time, confirmed, code, sizeof(code));
    const bool calculated = r == OATH_CODE_OK;
    if (!calculated && r != OATH_CODE_NEEDS_TOUCH) return STEADKEY_CTAP_STATUS_OTHER;
    cbor_head(writer, 5, 6 + (data->issuer_length != 0) + (calculated ? 2 : 0));
    cbor_int(writer, 1); cbor_text_bytes(writer, data->label, data->label_length);
    if (calculated) { cbor_int(writer, 2); cbor_text(writer, code); }
    mbedtls_platform_zeroize(code, sizeof(code));
    cbor_int(writer, 3); cbor_int(writer, data->period_seconds);
    cbor_int(writer, 4); cbor_int(writer, data->algorithm);
    cbor_int(writer, 5); cbor_int(writer, data->digits);
    if (data->issuer_length) { cbor_int(writer, 6); cbor_text_bytes(writer, data->issuer, data->issuer_length); }
    cbor_int(writer, 7); cbor_bytes(writer, id->bytes, sizeof(id->bytes));
    if (calculated) { cbor_int(writer, 8); cbor_head(writer, 0, time + data->period_seconds - time % data->period_seconds); }
    cbor_int(writer, 9); cbor_bool(writer, data->touch_required);
    return STEADKEY_CTAP_STATUS_OK;
}

static uint8_t begin_touch(cbor_item args, const uint8_t *binding, size_t length, const ctap_ui *ui, cbor_writer *writer)
{
    const int64_t now = platform_time_us();
    const cbor_item identity = cbor_key(args, 97);
    steadkey_confirmation_result r = steadkey_management_confirmation_begin(ui, STEADKEY_CONFIRMATION_OPERATION,
        now + INT64_C(90000000), now, identity.data, binding, length);
    if (r != STEADKEY_OK) return steadkey_private_confirmation_status_code(r);
    steadkey_confirmation_status info;
    r = steadkey_management_confirmation_status(now, &info);
    if (r == STEADKEY_OK)
        steadkey_private_write_confirmation_status(writer, info.id, info.remaining_ms, info.touched, NULL);
    return steadkey_private_confirmation_status_code(r);
}

static uint8_t read_one(cbor_item args, const uint8_t *binding, size_t length,
    const ctap_ui *ui, bool authorized, bool confirmed, cbor_writer *writer)
{
    vault_entry_id id;
    const cbor_item time = cbor_key(args, 3);
    if (!valid_timestamp(time) || !read_id(cbor_key(args, 2), &id)) return STEADKEY_CTAP_STATUS_INVALID_PARAMETER;
    totp_item_data data = {0};
    const steadkey_result rc = oath_find(authorized, &id, NULL, 0, NULL, &data);
    uint8_t status = result_status(rc);
    if (rc == STEADKEY_OK) {
        status = data.touch_required && !confirmed ? begin_touch(args, binding, length, ui, writer)
            : write_row(&data, &id, time.value, confirmed, writer);
    }
    mbedtls_platform_zeroize(&data, sizeof(data));
    return status;
}

static struct {
    vault_item_cursor cursor;
    uint8_t token[STEADKEY_OATH_VIEW_BYTES];
    uint32_t epoch, position, total;
} listing;

static steadkey_result seek_page(vault_item_cursor *cursor, uint32_t position, uint32_t *total)
{
    steadkey_result rc = oath_count(total);
    if (rc != STEADKEY_OK) return rc;
    if (position > *total) return STEADKEY_ERR_INVALID_ARGUMENT;
    *cursor = (vault_item_cursor){0};
    vault_entry_id id;
    for (uint32_t i = 0; i < position; ++i) {
        rc = oath_next(true, cursor, &id, NULL);
        if (rc != STEADKEY_OK) return rc;
    }
    return STEADKEY_OK;
}

static uint8_t list_page(cbor_item args, const uint8_t *token, cbor_writer *writer)
{
    const cbor_item time = cbor_key(args, 2), offset = cbor_key(args, 3);
    if (!valid_timestamp(time) || !offset.data || offset.type != 0 || offset.value > UINT32_MAX)
        return STEADKEY_CTAP_STATUS_INVALID_PARAMETER;
    uint32_t total = listing.total;
    vault_item_cursor cursor;
    vault_entry_id id;
    uint32_t position = (uint32_t)offset.value;
    const uint32_t epoch = oath_epoch();
    /* Only reuse the count when the first step will validate the namespace
     * revision. At EOF a new write may have appended another row. */
    bool resume = position && position < total && position == listing.position && listing.epoch == epoch &&
        !memcmp(listing.token, token, sizeof(listing.token));
    if (resume) cursor = listing.cursor;
    else {
        const steadkey_result rc = seek_page(&cursor, position, &total);
        if (rc != STEADKEY_OK) return result_status(rc);
    }
    cbor_head(writer, 5, 3);
    cbor_int(writer, 1);
    const size_t array = writer->length;
    cbor_head(writer, 4, 0);
    uint8_t count = 0;
    while (position < total && count < 16) {
        totp_item_data data = {0};
        vault_item_cursor next = cursor;
        const steadkey_result r = oath_next(true, &next, &id, &data);
        if (r == STEADKEY_ERR_STALE_CURSOR && resume) {
            resume = false;
            const steadkey_result rc = seek_page(&cursor, position, &total);
            if (rc != STEADKEY_OK) return result_status(rc);
            continue;
        }
        resume = false;
        cbor_writer row = *writer;
        row.capacity -= 15;
        if (r == STEADKEY_CURSOR_END) { position = total; break; }
        uint8_t status = r == STEADKEY_OK ? write_row(&data, &id, time.value, false, &row) : result_status(r);
        mbedtls_platform_zeroize(&data, sizeof(data));
        if (status == STEADKEY_PRIVATE_STATUS_VIEWREQUIRED || status == STEADKEY_PRIVATE_STATUS_ROTATIONPENDING) return status;
        if (status != STEADKEY_CTAP_STATUS_OK) {
            if (r != STEADKEY_ERR_RECORD_FORMAT_INVALID && r != STEADKEY_ERR_RECORD_NOT_FOUND &&
                r != STEADKEY_ERR_VAULT_RECORD_AUTHENTICATION_FAILED && r != STEADKEY_ERR_VAULT_ENVELOPE_FORMAT_INVALID && r != STEADKEY_OK)
                return status;
            row = *writer;
            row.capacity -= 15;
            cbor_head(&row, 5, 1); cbor_int(&row, 90); cbor_head(&row, 4, 3);
            cbor_int(&row, 'T'); cbor_int(&row, position); cbor_int(&row, status);
        }
        if (row.bad) { if (!count) return STEADKEY_CTAP_STATUS_OTHER; break; }
        writer->length = row.length;
        cursor = next;
        ++count;
        ++position;
    }
    writer->data[array] = (4 << 5) | count;
    cbor_int(writer, 2); cbor_head(writer, 0, position);
    cbor_int(writer, 3); cbor_head(writer, 0, total);
    if (!writer->bad) {
        listing.cursor = cursor;
        listing.position = position;
        listing.total = total;
        listing.epoch = epoch;
        memcpy(listing.token, token, sizeof(listing.token));
    }
    return STEADKEY_CTAP_STATUS_OK;
}

static bool printable(cbor_item text, size_t max, bool empty)
{
    return text.type == 3 && text.length <= max && (empty || text.length) &&
        steadkey_valid_printable_utf8(text.data, text.length);
}

static uint8_t write_account(cbor_item args, bool authorized, cbor_writer *writer)
{
    const cbor_item selector = cbor_key(args, 7), label = cbor_key(args, 2), seed = cbor_key(args, 3);
    const cbor_item algorithm = cbor_key(args, 4), digits = cbor_key(args, 5), period = cbor_key(args, 6);
    const cbor_item issuer = cbor_key(args, 8), touch = cbor_key(args, 9);
    vault_entry_id id, saved;
    if ((selector.data && !read_id(selector, &id)) || !printable(label, TOTP_LABEL_MAX, false) ||
        (issuer.data && !printable(issuer, TOTP_ISSUER_MAX, true)) ||
        (touch.data && (touch.type != 7 || (touch.value != 20 && touch.value != 21))) ||
        (seed.data && (seed.type != 2 || seed.length < 10 || seed.length > TOTP_SEED_MAX)) ||
        (!seed.data && !selector.data) || !algorithm.data || algorithm.type != 0 || algorithm.value > 2 ||
        !digits.data || digits.type != 0 || (digits.value != 6 && digits.value != 8) ||
        !period.data || period.type != 0 || period.value < 15 || period.value > 120)
        return STEADKEY_CTAP_STATUS_INVALID_PARAMETER;
    const bool touch_required = touch.value == 21;
    const oath_account_update update = {.label = label.data, .label_length = label.length,
        .issuer = issuer.data, .issuer_length = issuer.length, .seed = seed.data, .seed_length = seed.length,
        .algorithm = algorithm.value, .digits = digits.value, .period = period.value,
        .touch = touch.data ? &touch_required : NULL};
    const steadkey_result rc = oath_save_web_account(authorized, selector.data ? &id : NULL, &update, &saved);
    if (rc == STEADKEY_OK) {
        cbor_head(writer, 5, 1); cbor_int(writer, 7); cbor_bytes(writer, saved.bytes, sizeof(saved.bytes));
    }
    return result_status(rc);
}

static uint8_t change_password(cbor_item args, bool authorized)
{
    const cbor_item key = cbor_key(args, 2), challenge = cbor_key(args, 3), proof = cbor_key(args, 4);
    if (!key.data && !challenge.data && !proof.data) return result_status(oath_set_access(authorized, NULL));
    if (!cbor_bytes_of(key, OATH_AUTH_KEY_BYTES) || !cbor_bytes_of(challenge, OATH_CHALLENGE_BYTES) ||
        !cbor_bytes_of(proof, OATH_PROOF_BYTES)) return STEADKEY_CTAP_STATUS_INVALID_PARAMETER;
    const steadkey_result verified = oath_verify_proof(key.data, challenge.data, proof.data);
    if (verified != STEADKEY_OK) return verified == STEADKEY_ERR_OATH_PROOF_MISMATCH ? STEADKEY_CTAP_STATUS_PIN_INVALID :
        STEADKEY_CTAP_STATUS_OTHER;
    return result_status(oath_set_access(authorized, key.data));
}

uint8_t steadkey_private_oath_request(cbor_item args, const uint8_t *binding, size_t length,
    cbor_writer *writer, const ctap_ui *ui, bool confirmed)
{
    const cbor_item operation = cbor_key(args, 1);
    if (!operation.data || operation.type != 0) return STEADKEY_CTAP_STATUS_INVALID_PARAMETER;
    if (!steadkey_credential_sessions_ready()) return STEADKEY_CTAP_STATUS_OTHER;
    if (steadkey_device_reset_pending() || steadkey_device_reset_restarting() || steadkey_reset_confirmation_armed())
        return STEADKEY_PRIVATE_STATUS_MANAGEMENTBUSY;
    const uint8_t *identity, *proof;
    steadkey_private_decode_management_proof(args, &identity, &proof);
    if (!ui->mac_peer_id || !identity || !proof || !steadkey_management_authorized(ui, pin_vault_is_unlocked(), proof, identity))
        return STEADKEY_CTAP_STATUS_PIN_REQUIRED;
    if (ui->cancelled && ui->cancelled(ui->context)) return STEADKEY_CTAP_STATUS_CANCELLED;
    if (!steadkey_runtime_available()) return STEADKEY_CTAP_STATUS_OTHER;
    if (steadkey_device_backup_active(platform_time_us())) return STEADKEY_CTAP_STATUS_INVALID_PARAMETER;
    steadkey_oath_web_epoch(oath_epoch());
    const uint8_t *token = view_token(args);
    const bool granted = steadkey_oath_web_granted(token);
    switch (operation.value) {
    case STEADKEY_PRIVATE_BUSINESS_TOTP_VIEW_OPEN:
        return open_view(args, writer);
    case STEADKEY_PRIVATE_BUSINESS_TOTP_VIEW_CLOSE:
        steadkey_oath_web_close(token);
        oath_forget_key();
        return STEADKEY_CTAP_STATUS_OK;
    case STEADKEY_PRIVATE_BUSINESS_TOTP_LIST:
        return granted ? list_page(args, token, writer) : STEADKEY_PRIVATE_STATUS_VIEWREQUIRED;
    case STEADKEY_PRIVATE_BUSINESS_TOTP_READ:
        return granted ? read_one(args, binding, length, ui, granted, confirmed, writer) : STEADKEY_PRIVATE_STATUS_VIEWREQUIRED;
    }
    if (steadkey_runtime_read_only()) return STEADKEY_PRIVATE_STATUS_STORAGEREADONLY;
    switch (operation.value) {
    case STEADKEY_PRIVATE_BUSINESS_TOTP_ACCESS_SET:
        return granted ? change_password(args, granted) : STEADKEY_PRIVATE_STATUS_VIEWREQUIRED;
    case STEADKEY_PRIVATE_BUSINESS_TOTP_WRITE:
        return write_account(args, granted, writer);
    case STEADKEY_PRIVATE_BUSINESS_TOTP_DELETE: {
        if (!granted) return STEADKEY_PRIVATE_STATUS_VIEWREQUIRED;
        vault_entry_id id;
        return read_id(cbor_key(args, 2), &id) ? result_status(oath_remove(granted, &id, NULL, 0)) :
            STEADKEY_CTAP_STATUS_INVALID_PARAMETER;
    }
    default: return STEADKEY_CTAP_STATUS_INVALID_COMMAND;
    }
}

size_t steadkey_private_oath_resume(const uint8_t *id, const uint8_t *identity, const uint8_t *token,
    const uint8_t *binding, size_t length, cbor_item args, uint8_t response[CTAP_LIMIT], const ctap_ui *ui)
{
    const steadkey_management_resume_result verdict = steadkey_management_confirmation_consume(ui,
        pin_vault_is_unlocked(), platform_time_us(), id, identity, token, binding, length);
    cbor_writer writer = {.data = response + 1, .capacity = CTAP_LIMIT - 1};
    const uint8_t status = verdict == STEADKEY_OK
        ? steadkey_private_oath_request(args, binding, length, &writer, ui, true)
        : steadkey_private_resume_status_code(verdict);
    response[0] = writer.bad ? STEADKEY_CTAP_STATUS_OTHER : status;
    return response[0] == STEADKEY_CTAP_STATUS_OK ? 1 + writer.length : 1;
}
