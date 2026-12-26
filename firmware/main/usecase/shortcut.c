#include "usecase/device_reset.h"
#include "usecase/shortcut.h"
#include "usecase/item_access.h"
#include "usecase/pin_vault.h"
#include "hal/board_capabilities.h"
#include "mbedtls/platform_util.h"
#include <stdatomic.h>

#ifdef STEADKEY_APP_BLE
#include "protocol/hid_keyboard.h"
#include "state_machine/keyboard_output.h"
#include <string.h>
#endif

static atomic_uint output_epoch = 1;
void steadkey_shortcut_revoke(void)
{
    if (atomic_fetch_add(&output_epoch, 1) == UINT32_MAX) atomic_fetch_add(&output_epoch, 1);
}

uint32_t steadkey_shortcut_grant(void)
{
    return pin_vault_is_unlocked() && !steadkey_device_data_erase_pending() ? output_epoch : 0;
}

bool steadkey_shortcut_valid(uint32_t grant) { return grant && grant == steadkey_shortcut_grant(); }

static bool text_valid(const uint8_t *text, size_t length)
{
    if (length > STEADKEY_MACRO_MAX || (length && !text)) return false;
    for (size_t i = 0; i < length; ++i) if (text[i] < 32 || text[i] > 126) return false;
    return true;
}

steadkey_result steadkey_shortcut_read(uint16_t binding, steadkey_macro *out)
{
    if (!out || !steadkey_shortcut_binding_supported(binding)) return STEADKEY_ERR_INVALID_ARGUMENT;
    *out = (steadkey_macro){0};
    record_banked_access access = {0};
    steadkey_result rc = steadkey_item_access_open(RECORD_BANK_SHORTCUT, &access);
    vault_entry_id id;
    shortcut_item_data data = {0};
    if (!rc) rc = shortcut_find_unique_by_binding(&access.records, binding, &id);
    if (!rc) rc = shortcut_find_unique(&access.records, &id, &data);
    if (!rc && !text_valid(data.text, data.length)) rc = STEADKEY_ERR_INVALID_ARGUMENT;
    if (!rc) {
        out->length = data.length;
        memcpy(out->text, data.text, data.length);
    }
    mbedtls_platform_zeroize(&data, sizeof(data));
    record_banked_access_close(&access);
    return rc;
}

bool steadkey_shortcut_output(uint16_t binding, uint32_t grant, steadkey_macro *out)
{
    if (!out) return false;
    *out = (steadkey_macro){0};
    if (steadkey_shortcut_valid(grant) && !steadkey_shortcut_read(binding, out) &&
        out->length && steadkey_shortcut_valid(grant)) return true;
    mbedtls_platform_zeroize(out, sizeof(*out));
    return false;
}

steadkey_result steadkey_shortcut_save(uint16_t binding, const uint8_t *text, size_t length)
{
    if (!steadkey_shortcut_binding_supported(binding) || !text_valid(text, length)) return STEADKEY_ERR_INVALID_ARGUMENT;
    record_banked_access access = {0};
    steadkey_result rc = steadkey_item_access_open(RECORD_BANK_SHORTCUT, &access);
    vault_entry_id id, saved;
    shortcut_item_data data = {.binding = binding, .length = length};
    if (length) memcpy(data.text, text, length);
    if (!rc) {
        rc = shortcut_find_unique_by_binding(&access.records, binding, &id);
        if (!length) {
            if (!rc) rc = shortcut_delete(&access.records, &id);
            else if (rc == STEADKEY_ERR_RECORD_NOT_FOUND) rc = STEADKEY_OK;
        } else if (rc == STEADKEY_ERR_RECORD_NOT_FOUND) {
            rc = shortcut_create(&access.records, NULL, &data, &saved);
        } else if (!rc) {
            rc = shortcut_update(&access.records, &id, &data, &saved);
        }
    }
    if (!rc) steadkey_shortcut_revoke();
    record_banked_access_close(&access);
    mbedtls_platform_zeroize(&data, sizeof(data));
    return rc;
}

steadkey_result steadkey_shortcut_clear_all(void)
{
    steadkey_shortcut_revoke();
    for (char area = 'a'; area <= 'b'; ++area) {
        steadkey_result rc;
        do { rc = record_banked_delete_first(RECORD_BANK_SHORTCUT, area); } while (!rc);
        if (rc != STEADKEY_CURSOR_END) return rc;
    }
    return STEADKEY_OK;
}

steadkey_result steadkey_shortcut_count(uint32_t *count)
{
    vault_item_area area;
    steadkey_result rc = pin_check_find_active_area(&area);
    if (!count) return STEADKEY_ERR_INVALID_ARGUMENT;
    if (rc == STEADKEY_ERR_PIN_CHECK_RECORD_NOT_FOUND) { *count = 0; return STEADKEY_OK; }
    return rc ? rc : record_banked_count(RECORD_BANK_SHORTCUT, area == VAULT_AREA_PRIMARY ? 'a' : 'b', count);
}

steadkey_result steadkey_shortcut_export(vault_item_cursor *cursor, vault_entry_id *id, shortcut_item_data *out)
{
    record_banked_access access = {0};
    steadkey_result rc = steadkey_item_access_open(RECORD_BANK_SHORTCUT, &access);
    if (!rc) rc = shortcut_find_many(&access.records, cursor, id);
    if (!rc) rc = shortcut_find_unique(&access.records, id, out);
    record_banked_access_close(&access);
    return rc;
}

steadkey_result steadkey_shortcut_import(const vault_entry_id *id, const shortcut_item_data *data)
{
    if (!id || !data || data->binding > STEADKEY_SHORTCUT_LONG || !text_valid(data->text, data->length))
        return STEADKEY_ERR_INVALID_ARGUMENT;
    record_banked_access access = {0};
    steadkey_result rc = steadkey_item_access_open(RECORD_BANK_SHORTCUT, &access);
    vault_entry_id saved;
    if (!rc) rc = shortcut_create(&access.records, id, data, &saved);
    if (!rc) steadkey_shortcut_revoke();
    record_banked_access_close(&access);
    return rc;
}

steadkey_result steadkey_shortcut_bind_keyboard(bool enabled, const uint8_t peer[7])
{
    if (enabled && !peer) return STEADKEY_ERR_INVALID_ARGUMENT;
    steadkey_settings next = steadkey_config;
    next.keyboard_bound = enabled;
    memset(next.keyboard_peer, 0, sizeof(next.keyboard_peer));
    if (enabled) memcpy(next.keyboard_peer, peer, sizeof(next.keyboard_peer));
    if (!steadkey_save_settings(&next)) return STEADKEY_ERR_IO_FAILURE;
    steadkey_shortcut_revoke();
    return STEADKEY_OK;
}

#ifdef STEADKEY_APP_BLE
/* Only the BLE application worker owns this output queue. */
static steadkey_macro queued;
static steadkey_keyboard_output output_state;
static uint32_t shortcut_grant;

void steadkey_ble_shortcut_forget(void)
{
    mbedtls_platform_zeroize(&queued, sizeof(queued));
    shortcut_grant = 0;
}

void steadkey_ble_shortcut_cancel(void)
{
    steadkey_ble_shortcut_forget();
    output_state = (steadkey_keyboard_output){0};
}

void steadkey_ble_shortcut_begin(uint16_t binding)
{
    if (queued.length || output_state.key_down) return;
    const uint32_t grant = steadkey_shortcut_grant();
    if (steadkey_shortcut_output(binding, grant, &queued)) shortcut_grant = grant;
}

static bool keycode(uint8_t character, uint8_t report[8])
{
    uint8_t scancode = 0;
    if (!steadkey_ascii_scancode(character, &scancode)) return false;
    report[0] = (scancode & 0x80u) ? 2 : 0;
    report[2] = scancode & 0x7fu;
    return true;
}

bool steadkey_ble_shortcut_report(int64_t now, uint8_t report[8])
{
    memset(report, 0, 8);
    if ((queued.length && !steadkey_shortcut_valid(shortcut_grant)) || (!queued.length && output_state.key_down)) {
        const bool release = output_state.key_down;
        steadkey_ble_shortcut_cancel();
        return release;
    }
    if (!queued.length || now < output_state.next_at) return false;
    if (!output_state.key_down && !keycode(queued.text[output_state.index], report)) {
        steadkey_ble_shortcut_cancel();
        return false;
    }
    return true;
}

void steadkey_ble_shortcut_report_sent(int64_t now, bool sent)
{
    if (!queued.length) return; /* Release after revocation doesn't advance the old shortcut. */
    if (!sent || steadkey_keyboard_output_sent(&output_state, queued.length, now,
                                              (int64_t)steadkey_config.key_ms * 1000))
        steadkey_ble_shortcut_cancel();
}
#endif
