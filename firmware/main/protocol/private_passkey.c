#include "usecase/device_backup.h"
#include "protocol/private_passkey.h"

#include "auth/credential_sessions.h"
#include "auth/private_management.h"
#include "steadkey_errors.h"
#include "protocol/steadkey_status.h"
#include "hal/platform_runtime.h"
#include "protocol/steadkey_private_protocol.generated.h"
#include "protocol/fido_cbor.h"
#include "protocol/private_message.h"
#include "usecase/device_reset.h"
#include "usecase/fido.h"
#include "usecase/pin_vault.h"
#include "bootstrap.h"
#include <string.h>

static uint8_t query_status(steadkey_result rc)
{
    return rc == STEADKEY_OK ? STEADKEY_CTAP_STATUS_OK : rc == STEADKEY_ERR_RECORD_NOT_FOUND
        ? STEADKEY_CTAP_STATUS_NO_CREDENTIALS : STEADKEY_CTAP_STATUS_OTHER;
}

static void write_passkey(cbor_writer *reply, const fido_managed_passkey *row)
{
    cbor_head(reply, 5, 4);
    cbor_int(reply, 1); cbor_bytes(reply, row->id.bytes, sizeof(row->id.bytes));
    cbor_int(reply, 2); cbor_bytes(reply, row->rp_hash.bytes, sizeof(row->rp_hash.bytes));
    cbor_int(reply, 3); cbor_text_bytes(reply, row->name, row->name_length);
    cbor_int(reply, 5); cbor_text_bytes(reply, row->rp, row->rp_length);
}

static uint8_t show_passkey(uint16_t ordinal, cbor_writer *reply)
{
    fido_managed_passkey row;
    const steadkey_result rc = fido_management_passkey_read(ordinal, &row);
    if (rc == STEADKEY_OK) write_passkey(reply, &row);
    return query_status(rc);
}

static uint8_t list_passkeys(cbor_item offset, cbor_writer *reply)
{
    if (!offset.data || offset.type != 0 || offset.value >= UINT16_MAX) return STEADKEY_CTAP_STATUS_INVALID_PARAMETER;
    fido_passkey_page page;
    steadkey_result rc = fido_management_passkeys_begin((uint16_t)offset.value, &page);
    if (rc != STEADKEY_OK) return rc == STEADKEY_ERR_INVALID_ARGUMENT ?
        STEADKEY_CTAP_STATUS_INVALID_PARAMETER : STEADKEY_CTAP_STATUS_OTHER;

    cbor_head(reply, 5, 3);
    cbor_int(reply, 1);
    const size_t array = reply->length;
    cbor_head(reply, 4, 0);
    if (reply->bad) return STEADKEY_CTAP_STATUS_OTHER;
    uint8_t count = 0;
    uint16_t next = page.next;
    while (count < FIDO_PASSKEY_PAGE_ROWS) {
        fido_managed_passkey entry;
        uint16_t ordinal;
        steadkey_result fault;
        rc = fido_management_passkeys_next(&page, &ordinal, &entry, &fault);
        next = page.next;
        if (rc == STEADKEY_CURSOR_END) break;
        if (rc != STEADKEY_OK || reply->capacity < 8) return STEADKEY_CTAP_STATUS_OTHER;
        cbor_writer row = *reply;
        row.capacity -= 8;
        if (fault == STEADKEY_OK) write_passkey(&row, &entry);
        else {
            cbor_head(&row, 5, 1); cbor_int(&row, 90);
            cbor_head(&row, 4, 3); cbor_int(&row, 'C'); cbor_int(&row, ordinal); cbor_int(&row, query_status(fault));
        }
        if (row.bad) {
            if (!count) return STEADKEY_CTAP_STATUS_OTHER;
            next = ordinal;
            break;
        }
        reply->length = row.length;
        ++count;
    }
    reply->data[array] = (4 << 5) | count;
    cbor_int(reply, 2); cbor_int(reply, next);
    cbor_int(reply, 3); cbor_int(reply, page.end);
    return STEADKEY_CTAP_STATUS_OK;
}

uint8_t steadkey_private_passkey_request(uint64_t operation, cbor_item args, cbor_writer *reply, const ctap_ui *ui)
{
    steadkey_fido_interrupt_continuations(CTAP_SETTINGS, ui);
    if (!steadkey_credential_sessions_ready()) return STEADKEY_CTAP_STATUS_OTHER;
    if (steadkey_device_reset_pending() || steadkey_device_reset_restarting() || steadkey_reset_confirmation_armed())
        return STEADKEY_PRIVATE_STATUS_MANAGEMENTBUSY;
    const uint8_t *identity, *proof;
    steadkey_private_decode_management_proof(args, &identity, &proof);
    if (!ui->mac_peer_id || !identity || !proof ||
        !steadkey_management_authorized(ui, pin_vault_is_unlocked(), proof, identity))
        return STEADKEY_CTAP_STATUS_PIN_REQUIRED;
    if (steadkey_device_backup_active(platform_time_us())) return STEADKEY_CTAP_STATUS_INVALID_PARAMETER;

    const cbor_item selector = cbor_key(args, 2);
    switch (operation) {
    case STEADKEY_PRIVATE_BUSINESS_PASSKEY_READ:
        return selector.type == 0 && selector.data && selector.value < UINT16_MAX
            ? show_passkey((uint16_t)selector.value, reply) : STEADKEY_CTAP_STATUS_INVALID_PARAMETER;
    case STEADKEY_PRIVATE_BUSINESS_PASSKEY_LIST:
        return list_passkeys(selector, reply);
    case STEADKEY_PRIVATE_BUSINESS_PASSKEY_DELETE: {
        if (steadkey_runtime_read_only()) return STEADKEY_PRIVATE_STATUS_STORAGEREADONLY;
        passkey_credential_id id;
        if (!cbor_bytes_of(selector, sizeof(id.bytes))) return STEADKEY_CTAP_STATUS_INVALID_PARAMETER;
        memcpy(id.bytes, selector.data, sizeof(id.bytes));
        const steadkey_result rc = fido_delete_credential(&id);
        return query_status(rc);
    }
    default: return STEADKEY_CTAP_STATUS_INVALID_COMMAND;
    }
}
