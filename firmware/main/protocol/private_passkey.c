#include "usecase/device_backup.h"
#include "protocol/private_passkey.h"

#include "auth/credential_sessions.h"
#include "auth/private_management.h"
#include "bluekey_errors.h"
#include "protocol/bluekey_status.h"
#include "hal/platform_runtime.h"
#include "protocol/bluekey_private_protocol.generated.h"
#include "protocol/fido_cbor.h"
#include "protocol/private_message.h"
#include "usecase/device_reset.h"
#include "usecase/fido.h"
#include "usecase/pin_vault.h"
#include "bootstrap.h"
#include <string.h>

static uint8_t query_status(bluekey_result rc)
{
    return rc == BLUEKEY_OK ? BLUEKEY_CTAP_STATUS_OK : rc == BLUEKEY_ERR_RECORD_NOT_FOUND
        ? BLUEKEY_CTAP_STATUS_NO_CREDENTIALS : BLUEKEY_CTAP_STATUS_OTHER;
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
    const bluekey_result rc = fido_management_passkey_read(ordinal, &row);
    if (rc == BLUEKEY_OK) write_passkey(reply, &row);
    return query_status(rc);
}

static uint8_t list_passkeys(cbor_item offset, cbor_writer *reply)
{
    if (!offset.data || offset.type != 0 || offset.value >= UINT16_MAX) return BLUEKEY_CTAP_STATUS_INVALID_PARAMETER;
    fido_passkey_page page;
    bluekey_result rc = fido_management_passkeys_begin((uint16_t)offset.value, &page);
    if (rc != BLUEKEY_OK) return rc == BLUEKEY_ERR_INVALID_ARGUMENT ?
        BLUEKEY_CTAP_STATUS_INVALID_PARAMETER : BLUEKEY_CTAP_STATUS_OTHER;

    cbor_head(reply, 5, 3);
    cbor_int(reply, 1);
    const size_t array = reply->length;
    cbor_head(reply, 4, 0);
    if (reply->bad) return BLUEKEY_CTAP_STATUS_OTHER;
    uint8_t count = 0;
    uint16_t next = page.next;
    while (count < FIDO_PASSKEY_PAGE_ROWS) {
        fido_managed_passkey entry;
        uint16_t ordinal;
        bluekey_result fault;
        rc = fido_management_passkeys_next(&page, &ordinal, &entry, &fault);
        next = page.next;
        if (rc == BLUEKEY_CURSOR_END) break;
        if (rc != BLUEKEY_OK || reply->capacity < 8) return BLUEKEY_CTAP_STATUS_OTHER;
        cbor_writer row = *reply;
        row.capacity -= 8;
        if (fault == BLUEKEY_OK) write_passkey(&row, &entry);
        else {
            cbor_head(&row, 5, 1); cbor_int(&row, 90);
            cbor_head(&row, 4, 3); cbor_int(&row, 'C'); cbor_int(&row, ordinal); cbor_int(&row, query_status(fault));
        }
        if (row.bad) {
            if (!count) return BLUEKEY_CTAP_STATUS_OTHER;
            next = ordinal;
            break;
        }
        reply->length = row.length;
        ++count;
    }
    reply->data[array] = (4 << 5) | count;
    cbor_int(reply, 2); cbor_int(reply, next);
    cbor_int(reply, 3); cbor_int(reply, page.end);
    return BLUEKEY_CTAP_STATUS_OK;
}

uint8_t bluekey_private_passkey_request(uint64_t operation, cbor_item args, cbor_writer *reply, const ctap_ui *ui)
{
    bluekey_fido_interrupt_continuations(CTAP_SETTINGS, ui);
    if (!bluekey_credential_sessions_ready()) return BLUEKEY_CTAP_STATUS_OTHER;
    if (bluekey_device_reset_pending() || bluekey_device_reset_restarting() || bluekey_reset_confirmation_armed())
        return BLUEKEY_PRIVATE_STATUS_MANAGEMENTBUSY;
    const uint8_t *identity, *proof;
    bluekey_private_decode_management_proof(args, &identity, &proof);
    if (!ui->mac_peer_id || !identity || !proof ||
        !bluekey_management_authorized(ui, pin_vault_is_unlocked(), proof, identity))
        return BLUEKEY_CTAP_STATUS_PIN_REQUIRED;
    if (bluekey_device_backup_active(platform_time_us())) return BLUEKEY_CTAP_STATUS_INVALID_PARAMETER;

    const cbor_item selector = cbor_key(args, 2);
    switch (operation) {
    case BLUEKEY_PRIVATE_BUSINESS_PASSKEY_READ:
        return selector.type == 0 && selector.data && selector.value < UINT16_MAX
            ? show_passkey((uint16_t)selector.value, reply) : BLUEKEY_CTAP_STATUS_INVALID_PARAMETER;
    case BLUEKEY_PRIVATE_BUSINESS_PASSKEY_LIST:
        return list_passkeys(selector, reply);
    case BLUEKEY_PRIVATE_BUSINESS_PASSKEY_DELETE: {
        if (bluekey_runtime_read_only()) return BLUEKEY_PRIVATE_STATUS_STORAGEREADONLY;
        passkey_credential_id id;
        if (!cbor_bytes_of(selector, sizeof(id.bytes))) return BLUEKEY_CTAP_STATUS_INVALID_PARAMETER;
        memcpy(id.bytes, selector.data, sizeof(id.bytes));
        const bluekey_result rc = fido_delete_credential(&id);
        return query_status(rc);
    }
    default: return BLUEKEY_CTAP_STATUS_INVALID_COMMAND;
    }
}
