#include "auth/credential_sessions.h"
#include "protocol/bluekey_status.h"
#include "protocol/private_backup.h"
#include "auth/private_management.h"
#include "hal/platform_runtime.h"
#include "usecase/device_backup.h"
#include "usecase/oath.h"
#include "auth/oath_session.h"
#include "hal/crypto.h"
#include "hal/random.h"
#include "mbedtls/platform_util.h"
#include <string.h>
#include "protocol/bluekey_private_protocol.generated.h"
#include "protocol/private_items.h"
#include "protocol/private_message.h"
#include "usecase/device_reset.h"
#include "usecase/pin_vault.h"

static uint32_t backup_entropy_sequence;
static uint8_t oath_grant[BLUEKEY_OATH_VIEW_BYTES];

void bluekey_private_backup_new_grant(void)
{
    backup_entropy_sequence = 0;
    mbedtls_platform_zeroize(oath_grant, sizeof(oath_grant));
}

static bool backup_bytes(cbor_item item, size_t length)
{
    return item.type == 2 && item.encoded && item.length == length;
}

static bool backup_add_entropy(cbor_item args, const uint8_t transport[32], cbor_item wrapped, cbor_item salt)
{
    static const uint8_t label[] = "BlueKey DRBG backup v1";
    cbor_item envelope = cbor_key(args, 5), token = cbor_key(args, 99);
    enum { SEQUENCE_SIZE = 4, INPUT_SIZE = 32 };
    if (!backup_bytes(envelope, SEQUENCE_SIZE + DEVICE_BACKUP_NONCE + INPUT_SIZE + DEVICE_BACKUP_TAG) ||
        !backup_bytes(token, 32)) return true;
    uint32_t sequence = 0;
    for (size_t i = 0; i < SEQUENCE_SIZE; i++) sequence = sequence << 8 | envelope.data[i];
    if (sequence <= backup_entropy_sequence) return true;
    uint8_t aad[sizeof(label) - 1 + SEQUENCE_SIZE + DEVICE_BACKUP_NONCE + DEVICE_BACKUP_SALT + 32];
    size_t offset = sizeof(label) - 1;
    memcpy(aad, label, offset);
    memcpy(aad + offset, envelope.data, SEQUENCE_SIZE);
    offset += SEQUENCE_SIZE;
    memcpy(aad + offset, wrapped.data, DEVICE_BACKUP_NONCE);
    offset += DEVICE_BACKUP_NONCE;
    memcpy(aad + offset, salt.data, DEVICE_BACKUP_SALT);
    offset += DEVICE_BACKUP_SALT;
    memcpy(aad + offset, token.data, 32);
    uint8_t input[INPUT_SIZE];
    bool ok = true;
    if (!bluekey_gcm(false, transport, envelope.data + SEQUENCE_SIZE, aad, sizeof(aad),
                     envelope.data + SEQUENCE_SIZE + DEVICE_BACKUP_NONCE, INPUT_SIZE + DEVICE_BACKUP_TAG, input, sizeof(input))) {
        backup_entropy_sequence = sequence;
        ok = random_reseed_with_supplement(input) == BLUEKEY_OK;
    }
    mbedtls_platform_zeroize(input, sizeof(input));
    mbedtls_platform_zeroize(aad, sizeof(aad));
    return ok;
}

static uint8_t transfer_status(bluekey_result rc)
{
    switch (rc) {
    case BLUEKEY_ERR_BACKUP_TRANSFER_BUSY: return BLUEKEY_PRIVATE_STATUS_MANAGEMENTBUSY;
    case BLUEKEY_ERR_BACKUP_STORAGE_UNAVAILABLE: return BLUEKEY_PRIVATE_STATUS_STORAGEREADONLY;
    case BLUEKEY_ERR_BACKUP_TARGET_NOT_EMPTY: return BLUEKEY_PRIVATE_STATUS_RESTORETARGETNOTEMPTY;
    case BLUEKEY_ERR_BACKUP_FORMAT_INVALID: case BLUEKEY_ERR_BACKUP_SEQUENCE_INVALID:
        return BLUEKEY_PRIVATE_STATUS_INVALIDARGUMENT;
    case BLUEKEY_ERR_BACKUP_AUTHENTICATION_FAILED: return BLUEKEY_PRIVATE_STATUS_PINAUTHINVALID;
    case BLUEKEY_ERR_OATH_AUTHORIZATION_REQUIRED: return BLUEKEY_PRIVATE_STATUS_VIEWREQUIRED;
    case BLUEKEY_ERR_PIN_CHANGE_IN_PROGRESS: return BLUEKEY_PRIVATE_STATUS_ROTATIONPENDING;
    default: return bluekey_item_status(rc);
    }
}

static bool open_key(cbor_item wrapped, cbor_item header, bool restore, const uint8_t *transport,
                     uint8_t key[DEVICE_BACKUP_KEY])
{
    uint8_t aad[1 + DEVICE_BACKUP_HEADER] = {
        restore ? BLUEKEY_PRIVATE_BUSINESS_BACKUP_RESTORE_BEGIN : BLUEKEY_PRIVATE_BUSINESS_BACKUP_EXPORT_BEGIN
    };
    memcpy(aad + 1, header.data, header.length);
    return bluekey_gcm(false, transport, wrapped.data, aad, 1 + header.length,
        wrapped.data + DEVICE_BACKUP_NONCE, DEVICE_BACKUP_KEY + DEVICE_BACKUP_TAG, key, DEVICE_BACKUP_KEY) == BLUEKEY_OK;
}

static uint8_t begin(cbor_item args, cbor_writer *writer, bool restore, int64_t now)
{
    if (bluekey_device_backup_active(now)) return BLUEKEY_PRIVATE_STATUS_MANAGEMENTBUSY;
    const uint8_t *transport = bluekey_management_backup_key();
    const cbor_item wrapped = cbor_key(args, 2), header = cbor_key(args, 3), tag = cbor_key(args, 4),
        choice = cbor_key(args, 6), grant = cbor_key(args, 98);
    if (!transport || !backup_bytes(wrapped, DEVICE_BACKUP_NONCE + DEVICE_BACKUP_KEY + DEVICE_BACKUP_TAG) ||
        !backup_bytes(header, restore ? DEVICE_BACKUP_HEADER : DEVICE_BACKUP_SALT) ||
        (restore && !backup_bytes(tag, DEVICE_BACKUP_TAG)) ||
        (!restore && choice.encoded && (choice.type != 7 || (choice.value != 20 && choice.value != 21))))
        return BLUEKEY_PRIVATE_STATUS_INVALIDARGUMENT;
    bluekey_oath_web_epoch(oath_epoch());
    const bool granted = backup_bytes(grant, sizeof(oath_grant)) && bluekey_oath_web_granted(grant.data);
    uint8_t material[DEVICE_BACKUP_KEY] = {0};
    bluekey_result rc = BLUEKEY_ERR_BACKUP_AUTHENTICATION_FAILED;
    if (open_key(wrapped, header, restore, transport, material)) {
        if (restore) {
            rc = bluekey_device_backup_begin_restore(material, header.data, tag.data, now);
        } else {
            uint8_t exported[DEVICE_BACKUP_HEADER], auth[DEVICE_BACKUP_TAG];
            rc = !backup_add_entropy(args, transport, wrapped, header) ? BLUEKEY_ERR_RANDOM_GENERATION_FAILED :
                bluekey_device_backup_begin_export(material, header.data, granted, choice.type == 7 && choice.value == 21, now, exported, auth);
            if (rc == BLUEKEY_OK) {
                cbor_head(writer, 5, 2);
                cbor_int(writer, 1); cbor_bytes(writer, exported, sizeof(exported));
                cbor_int(writer, 2); cbor_bytes(writer, auth, sizeof(auth));
            }
        }
    }
    mbedtls_platform_zeroize(material, sizeof(material));
    if (rc == BLUEKEY_OK) {
        mbedtls_platform_zeroize(oath_grant, sizeof(oath_grant));
        if (granted) memcpy(oath_grant, grant.data, sizeof(oath_grant));
    }
    return transfer_status(rc);
}

static uint8_t run_transfer(uint64_t op, cbor_item args, cbor_writer *writer, int64_t now)
{
    if (op == BLUEKEY_PRIVATE_BUSINESS_BACKUP_EXPORT_BEGIN || op == BLUEKEY_PRIVATE_BUSINESS_BACKUP_RESTORE_BEGIN)
        return begin(args, writer, op == BLUEKEY_PRIVATE_BUSINESS_BACKUP_RESTORE_BEGIN, now);
    if (op == BLUEKEY_PRIVATE_BUSINESS_BACKUP_TRANSFER_ABORT) {
        bluekey_device_backup_abort();
        mbedtls_platform_zeroize(oath_grant, sizeof(oath_grant));
        return BLUEKEY_PRIVATE_STATUS_OK;
    }
    const cbor_item field = cbor_key(args, 2);
    if (field.type != 0 || !field.encoded || field.value >= UINT32_MAX)
        return BLUEKEY_PRIVATE_STATUS_INVALIDARGUMENT;
    bluekey_oath_web_epoch(oath_epoch());
    const bool granted = bluekey_oath_web_granted(oath_grant);
    if (op == BLUEKEY_PRIVATE_BUSINESS_BACKUP_EXPORT_NEXT) {
        device_backup_export_frame frame;
        const bluekey_result rc = bluekey_device_backup_export_next(field.value, granted, now, &frame);
        if (rc != BLUEKEY_OK) return transfer_status(rc);
        if (frame.omitted) {
            cbor_head(writer, 5, 1); cbor_int(writer, 3);
            cbor_head(writer, 4, 3); cbor_int(writer, frame.record_kind);
            cbor_head(writer, 0, frame.record_number); cbor_int(writer, BLUEKEY_PRIVATE_STATUS_CORRUPT);
        } else {
            const bool end = frame.length == DEVICE_BACKUP_TAG;
            cbor_head(writer, 5, end ? 2 : 1);
            cbor_int(writer, 1); cbor_bytes(writer, frame.bytes, frame.length);
            if (end) { cbor_int(writer, 2); cbor_head(writer, 0, frame.omissions); }
        }
        return BLUEKEY_PRIVATE_STATUS_OK;
    }
    const cbor_item frame = cbor_key(args, 3);
    if (frame.type != 2 || !frame.encoded) return BLUEKEY_PRIVATE_STATUS_INVALIDARGUMENT;
    return transfer_status(bluekey_device_backup_restore_next(field.value, frame.data, frame.length,
        op == BLUEKEY_PRIVATE_BUSINESS_BACKUP_RESTORE_FINISH, granted, now));
}

bool bluekey_private_backup_operation(uint64_t op)
{
    return op >= BLUEKEY_PRIVATE_BUSINESS_BACKUP_EXPORT_BEGIN &&
        op <= BLUEKEY_PRIVATE_BUSINESS_BACKUP_TRANSFER_ABORT;
}

uint8_t bluekey_private_backup_request(cbor_item args, const uint8_t *binding, size_t length,
    cbor_writer *writer, const ctap_ui *ui, bool confirmed)
{
    const cbor_item op = cbor_key(args, 1);
    if (op.type != 0 || !op.encoded || !bluekey_private_backup_operation(op.value))
        return BLUEKEY_CTAP_STATUS_INVALID_COMMAND;
    if (!bluekey_private_management_admitted(args, ui)) return BLUEKEY_CTAP_STATUS_PIN_REQUIRED;
    if (ui->cancelled && ui->cancelled(ui->context)) return BLUEKEY_CTAP_STATUS_CANCELLED;
    if (bluekey_device_reset_pending() || bluekey_reset_confirmation_armed() || bluekey_device_reset_restarting())
        return BLUEKEY_PRIVATE_STATUS_MANAGEMENTBUSY;
    const int64_t now = platform_time_us();
    const bool restore = op.value == BLUEKEY_PRIVATE_BUSINESS_BACKUP_RESTORE_BEGIN;
    if (!confirmed && (restore || op.value == BLUEKEY_PRIVATE_BUSINESS_BACKUP_EXPORT_BEGIN)) {
        if (bluekey_device_backup_active(now)) return BLUEKEY_PRIVATE_STATUS_MANAGEMENTBUSY;
        if (restore) {
            const uint8_t status = transfer_status(bluekey_device_backup_check_empty(now));
            if (status) return status;
        }
        const uint8_t *identity = cbor_fixed_bytes(cbor_key(args, 97), BLUEKEY_MANAGEMENT_ID_BYTES);
        bluekey_confirmation_result rc = bluekey_management_confirmation_begin(ui, BLUEKEY_CONFIRMATION_OPERATION,
            now + INT64_C(90000000), now, identity, binding, length);
        if (rc != BLUEKEY_OK) return bluekey_private_confirmation_status_code(rc);
        bluekey_confirmation_status info;
        rc = bluekey_management_confirmation_status(now, &info);
        if (rc == BLUEKEY_OK) bluekey_private_write_confirmation_status(writer, info.id, info.remaining_ms, info.touched, NULL);
        return bluekey_private_confirmation_status_code(rc);
    }
    const uint8_t status = run_transfer(op.value, args, writer, now);
    if (!status && restore) bluekey_clear_autofill_session();
    return status;
}

size_t bluekey_private_backup_resume(const uint8_t *id, const uint8_t *identity, const uint8_t *token,
    const uint8_t *binding, size_t length, cbor_item args, uint8_t out[CTAP_LIMIT], const ctap_ui *ui)
{
    const bluekey_management_resume_result permitted = bluekey_management_confirmation_consume(ui,
        pin_vault_is_unlocked(), platform_time_us(), id, identity, token, binding, length);
    cbor_writer writer = {.data = out + 1, .capacity = CTAP_LIMIT - 1};
    const uint8_t status = permitted == BLUEKEY_OK
        ? bluekey_private_backup_request(args, binding, length, &writer, ui, true)
        : bluekey_private_resume_status_code(permitted);
    out[0] = writer.bad ? BLUEKEY_CTAP_STATUS_OTHER : status;
    return out[0] == BLUEKEY_CTAP_STATUS_OK ? 1 + writer.length : 1;
}
