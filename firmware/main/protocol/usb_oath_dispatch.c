#include "usecase/device_backup.h"
#include "protocol/steadkey_status.h"
#include "protocol/usb_oath_dispatch.h"
#include "auth/oath_presence.h"
#include "hal/random.h"
#include "hal/platform_runtime.h"
#include "common/utf8.h"
#include "protocol/oath_apdu.h"
#include "usecase/oath.h"
#include "bootstrap.h"
#include "mbedtls/platform_util.h"
#include <string.h>

static smartcard_oath_session session;

static bool mutable(void)
{
    return !steadkey_runtime_read_only() && !steadkey_device_backup_active(platform_time_us());
}

static bool granted(void)
{
    return steadkey_oath_card_granted(&session.auth) && steadkey_oath_card_epoch(&session.auth) == oath_epoch();
}

static smartcard_oath_access_result access(void *context, uint8_t id[8], uint8_t key[OATH_AUTH_KEY_BYTES])
{
    (void)context;
    oath_application_id device;
    bool protected;
    if (oath_access(&protected, &device, key) != STEADKEY_OK) return OATH_ACCESS_UNAVAILABLE;
    memcpy(id, device.bytes, sizeof(device.bytes));
    return protected ? OATH_ACCESS_SET : OATH_ACCESS_UNSET;
}

static bool unlock(void *context)
{
    (void)context;
    return oath_prepare_session() == STEADKEY_OK;
}

static uint32_t access_epoch(void *context)
{
    (void)context;
    return oath_epoch();
}

static bool set_access(void *context, const uint8_t key[OATH_AUTH_KEY_BYTES])
{
    (void)context;
    return mutable() && oath_set_access(granted(), key) == STEADKEY_OK;
}

static bool challenge(void *context, uint8_t output[OATH_CHALLENGE_BYTES])
{
    (void)context;
    return random_bytes(output, OATH_CHALLENGE_BYTES) == STEADKEY_OK;
}

static bool copy_entry(smartcard_oath_entry *entry, const totp_item_data *data)
{
    if (data->canonical_name_length > sizeof(entry->name) || data->seed_length > sizeof(entry->seed) ||
        !steadkey_valid_printable_utf8(data->canonical_name, data->canonical_name_length)) return false;
    entry->name_length = data->canonical_name_length;
    memcpy(entry->name, data->canonical_name, entry->name_length);
    entry->seed_length = data->seed_length;
    memcpy(entry->seed, data->seed, entry->seed_length);
    entry->algorithm = data->algorithm + OATH_SHA1;
    entry->digits = data->digits;
    entry->touch = data->touch_required;
    return true;
}

static smartcard_oath_read_result read_next(void *context, vault_item_cursor *cursor, smartcard_oath_entry *entry)
{
    (void)context;
    vault_entry_id id;
    totp_item_data data = {0};
    steadkey_result rc;
    for (;;) {
        const vault_item_cursor previous = *cursor;
        rc = oath_next(granted(), cursor, &id, &data);
        if (rc == STEADKEY_OK) {
            if (copy_entry(entry, &data)) break;
            rc = STEADKEY_ERR_RECORD_FORMAT_INVALID;
        }
        if (rc != STEADKEY_ERR_RECORD_FORMAT_INVALID && rc != STEADKEY_ERR_RECORD_NOT_FOUND &&
            rc != STEADKEY_ERR_VAULT_RECORD_AUTHENTICATION_FAILED && rc != STEADKEY_ERR_VAULT_ENVELOPE_FORMAT_INVALID) break;
        if (!memcmp(previous.scan.after.text, cursor->scan.after.text, sizeof(previous.scan.after.text))) break;
    }
    mbedtls_platform_zeroize(&data, sizeof(data));
    return rc == STEADKEY_OK ? OATH_ENTRY_OK : rc == STEADKEY_CURSOR_END ? OATH_ENTRY_END : OATH_ENTRY_UNAVAILABLE;
}

static bool valid_name(const uint8_t *name, size_t size)
{
    return size && size <= OATH_NAME_MAX && steadkey_valid_printable_utf8(name, size);
}

static smartcard_oath_read_result lookup(void *context, const uint8_t *name, size_t size, smartcard_oath_entry *entry)
{
    (void)context;
    if (!valid_name(name, size)) return OATH_ENTRY_END;
    totp_item_data data = {0};
    steadkey_result rc = oath_find(granted(), NULL, name, size, NULL, &data);
    if (rc == STEADKEY_OK && !copy_entry(entry, &data)) rc = STEADKEY_ERR_RECORD_FORMAT_INVALID;
    mbedtls_platform_zeroize(&data, sizeof(data));
    if (rc == STEADKEY_ERR_TOTP_FULL_NAME_NOT_UNIQUE) return OATH_ENTRY_AMBIGUOUS;
    return rc == STEADKEY_OK ? OATH_ENTRY_OK : rc == STEADKEY_ERR_RECORD_NOT_FOUND ? OATH_ENTRY_END : OATH_ENTRY_UNAVAILABLE;
}

static smartcard_oath_write_result write_result(steadkey_result rc)
{
    if (rc == STEADKEY_OK) return OATH_WRITE_OK;
    if (rc == STEADKEY_ERR_NO_SPACE) return OATH_WRITE_FULL;
    if (rc == STEADKEY_ERR_RECORD_NOT_FOUND) return OATH_WRITE_NOT_FOUND;
    if (rc == STEADKEY_ERR_ALREADY_EXISTS || rc == STEADKEY_ERR_TOTP_FULL_NAME_NOT_UNIQUE) return OATH_WRITE_EXISTS;
    if (rc == STEADKEY_ERR_INVALID_ARGUMENT) return OATH_WRITE_INVALID;
    return OATH_WRITE_UNAVAILABLE;
}

static smartcard_oath_write_result put(void *context, const smartcard_oath_entry *entry)
{
    (void)context;
    if (!mutable()) return OATH_WRITE_UNAVAILABLE;
    if (!valid_name(entry->name, entry->name_length)) return OATH_WRITE_INVALID;
    return write_result(oath_save_card_account(granted(), entry->name, entry->name_length, entry->seed,
        entry->seed_length, (totp_algorithm)(entry->algorithm - OATH_SHA1), entry->digits, entry->touch));
}

static smartcard_oath_write_result remove_entry(void *context, const uint8_t *name, size_t size)
{
    (void)context;
    if (!mutable()) return OATH_WRITE_UNAVAILABLE;
    if (!valid_name(name, size)) return OATH_WRITE_INVALID;
    return write_result(oath_remove(granted(), NULL, name, size));
}

static smartcard_oath_write_result rename_entry(void *context, const uint8_t *old, size_t old_size,
    const uint8_t *next, size_t next_size)
{
    (void)context;
    if (!mutable()) return OATH_WRITE_UNAVAILABLE;
    if (!valid_name(old, old_size) || !valid_name(next, next_size)) return OATH_WRITE_INVALID;
    return write_result(oath_rename(granted(), old, old_size, next, next_size));
}

static bool erase(void *context)
{
    (void)context;
    return mutable() && oath_reset() == STEADKEY_OK;
}

void usb_ccid_oath_reset(void)
{
    steadkey_oath_cancel_touch();
    smartcard_oath_reset(&session);
    oath_forget_key();
}

void usb_ccid_oath_expire(void)
{
    if (steadkey_oath_card_selected(&session.auth) && !steadkey_oath_usb_usable()) usb_ccid_oath_reset();
}

static bool confirm(void *context)
{
    (void)context;
    return steadkey_oath_confirm_touch();
}

size_t usb_ccid_oath_run(const smartcard_apdu *request, uint8_t *output, size_t capacity)
{
    static const smartcard_oath_storage storage = {
        .access = access, .auth_epoch = access_epoch, .unlock = unlock, .set_access = set_access,
        .challenge = challenge, .read = read_next, .lookup = lookup, .put = put,
        .remove = remove_entry, .rename = rename_entry, .erase = erase, .confirm = confirm,
    };
    if (!steadkey_oath_usb_usable()) {
        usb_ccid_oath_reset();
        if (capacity < 2) return 0;
        output[0] = (uint8_t)(STEADKEY_APDU_SW_STORAGE_UNAVAILABLE >> 8);
        output[1] = (uint8_t)STEADKEY_APDU_SW_STORAGE_UNAVAILABLE;
        return 2;
    }
    const bool selecting = request->command == OATH_WIRE_SELECT && request->p1 == 4;
    const bool was_granted = granted();
    if (selecting) steadkey_oath_cancel_touch();
    const size_t length = smartcard_oath_run(&session, &storage, request, output, capacity);
    if ((selecting || was_granted) && !granted()) oath_forget_key();
    return length;
}
