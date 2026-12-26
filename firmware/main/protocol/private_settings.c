#include <stdlib.h>
#include "usecase/device_backup.h"
#include "protocol/steadkey_status.h"
#include "protocol/private_settings.h"
#include "protocol/steadkey_private_protocol.generated.h"
#include "protocol/private_items.h"
#include "auth/credential_sessions.h"
#include "auth/private_management.h"
#include "hal/platform_runtime.h"
#include "usecase/device.h"
#include "usecase/settings.h"
#include "usecase/shortcut.h"
#include "usecase/device_reset.h"
#include "bootstrap.h"
#include "mbedtls/platform_util.h"

enum { MNG_OK = 0, INVALID = STEADKEY_CTAP_STATUS_INVALID_PARAMETER, OTHER = STEADKEY_CTAP_STATUS_OTHER,
    PIN_CACHE_SETTINGS_KEY = 17 };

static void write_light_timings(cbor_writer *reply, const steadkey_light_sequence *lights)
{
    uint8_t timings[STEADKEY_LIGHT_EVENTS * (2 + STEADKEY_LIGHT_STEPS * 5)];
    size_t cursor = 0;
    for (size_t event = 0; event < STEADKEY_LIGHT_EVENTS; event++) {
        const steadkey_light_sequence *sequence = &lights[event];
        timings[cursor++] = sequence->count;
        timings[cursor++] = sequence->repeats;
        for (size_t step = 0; step < STEADKEY_LIGHT_STEPS; step++) {
            const steadkey_light_step *effect = step < sequence->count ? &sequence->steps[step] : NULL;
            timings[cursor++] = effect ? effect->color : 0;
            timings[cursor++] = effect ? effect->on_ms >> 8 : 0;
            timings[cursor++] = effect ? effect->on_ms & 255 : 0;
            timings[cursor++] = effect ? effect->off_ms >> 8 : 0;
            timings[cursor++] = effect ? effect->off_ms & 255 : 0;
        }
    }
    cbor_bytes(reply, timings, sizeof(timings));
}

static void show_settings(cbor_writer *reply)
{
    cbor_head(reply, 5, 8);
    cbor_int(reply, 1); cbor_text(reply, steadkey_config.name);
    cbor_int(reply, 6); cbor_int(reply, steadkey_config.click_ms);
    cbor_int(reply, 7); cbor_int(reply, steadkey_config.key_ms);
    cbor_int(reply, 8); cbor_bool(reply, steadkey_config.keyboard_bound);
    cbor_int(reply, 16); cbor_int(reply, steadkey_config.confirm_pin);
    cbor_int(reply, PIN_CACHE_SETTINGS_KEY); cbor_int(reply, steadkey_config.pin_cache_seconds);
    cbor_int(reply, 9); write_light_timings(reply, steadkey_config.lights);

    const steadkey_settings_capabilities caps = steadkey_settings_get_capabilities();
    cbor_int(reply, 18); cbor_head(reply, 5, 5);
    cbor_int(reply, 1); cbor_int(reply, caps.colors);
    cbor_int(reply, 2); cbor_head(reply, 4, caps.confirm_count);
    for (size_t i = 0; i < caps.confirm_count; i++) cbor_int(reply, caps.confirm_pins[i]);
    cbor_int(reply, 3); cbor_head(reply, 4, 4);
    /* Retired wire field: old web clients must not display GPIO shortcut slots. */
    for (size_t i = 0; i < 4; i++) cbor_int(reply, UINT8_MAX);
    cbor_int(reply, 5);
#ifdef STEADKEY_APP_BLE
    cbor_head(reply, 4, STEADKEY_SHORTCUT_SLOT_COUNT);
    cbor_int(reply, 0); cbor_int(reply, 1); cbor_int(reply, 2); cbor_int(reply, STEADKEY_SHORTCUT_LONG);
#else
    cbor_head(reply, 4, 0);
#endif
    cbor_int(reply, 4); write_light_timings(reply, caps.default_lights);
}

static void write_device_info(cbor_writer *reply)
{
    const steadkey_device_info device = steadkey_device_read_info();
    cbor_head(reply, 5, 35);
    cbor_int(reply, 1); cbor_text(reply, device.version);
    cbor_int(reply, 2); cbor_text(reply, device.date);
    cbor_int(reply, 3); cbor_text(reply, device.time);
    cbor_int(reply, 4); cbor_text(reply, device.sdk);
    cbor_int(reply, 5); cbor_text(reply, device.model);
    cbor_int(reply, 6); cbor_int(reply, device.revision);
    cbor_int(reply, 7); cbor_int(reply, device.cores);
    cbor_int(reply, 8); cbor_int(reply, (int)(device.flash_bytes / 1024));
    cbor_int(reply, 9); cbor_bytes(reply, device.radio_id, sizeof(device.radio_id));
    cbor_int(reply, 10); cbor_bool(reply, device.secure_boot);
    cbor_int(reply, 11); cbor_bool(reply, device.flash_encrypted);
    cbor_int(reply, 12); cbor_bool(reply, device.storage_encrypted);
    cbor_int(reply, 13); cbor_bool(reply, device.software_root);
    cbor_int(reply, 14); cbor_int(reply, (int)(device.free_heap / 1024));
    cbor_int(reply, 15); cbor_int(reply, (int)(device.minimum_heap / 1024));
    cbor_int(reply, 16); cbor_int(reply, (int)(device.uptime_seconds));
    cbor_int(reply, 17); cbor_text(reply, device.reset_reason);
    cbor_int(reply, 18);
    if (device.resident_known) cbor_head(reply, 0, device.resident);
    else cbor_head(reply, 7, 22);
    cbor_int(reply, 19);
    if (device.totp_known) cbor_head(reply, 0, device.totp);
    else cbor_head(reply, 7, 22);
    cbor_int(reply, 20);
    if (device.shortcuts_known) cbor_head(reply, 0, device.shortcuts);
    else cbor_head(reply, 7, 22);
    cbor_int(reply, 21); cbor_int(reply, device.bond_count);
    cbor_int(reply, 22); cbor_int(reply, device.format_version);
    cbor_int(reply, 23); cbor_int(reply, device.credential_capacity);
    cbor_int(reply, 24); cbor_head(reply, 7, 22); /* Uses the shared data partition, no per-type cap. */
    cbor_int(reply, 25); cbor_int(reply, device.shortcut_capacity);
    cbor_int(reply, 26); cbor_int(reply, device.bond_capacity);
    cbor_int(reply, 27); cbor_int(reply, device.partition_bytes);
    cbor_int(reply, 28); cbor_int(reply, device.used_bytes);
    cbor_int(reply, 29); cbor_int(reply, device.partition_bytes);
    cbor_int(reply, 30); cbor_int(reply, device.writable_bytes);
    cbor_int(reply, 31); cbor_int(reply, device.phase);
    cbor_int(reply, 32); cbor_head(reply, 4, 3);
    cbor_int(reply, 0); cbor_int(reply, 0); cbor_int(reply, 0);
    cbor_int(reply, 33); cbor_bool(reply, device.image_confirmed);
    cbor_int(reply, 34); cbor_bytes(reply, device.image_hash, sizeof(device.image_hash));
    cbor_int(reply, 35); cbor_head(reply, 5, 5);
    cbor_int(reply, 1); cbor_text(reply, device.storage_backend ? device.storage_backend : "unknown");
    cbor_int(reply, 2); cbor_int(reply, device.partition_bytes);
    cbor_int(reply, 3);
    if (device.capacity_known) cbor_int(reply, device.used_bytes); else cbor_head(reply, 7, 22);
    cbor_int(reply, 4);
    cbor_head(reply, 7, 22);
    cbor_int(reply, 5);
    if (device.capacity_known) cbor_int(reply, device.writable_bytes); else cbor_head(reply, 7, 22);
}

static uint8_t list_device_bonds(cbor_writer *reply)
{
    steadkey_device_bonds bonds;
    if (steadkey_device_list_bonds(&bonds) != STEADKEY_OK) return STEADKEY_PRIVATE_STATUS_OTHER;
    cbor_head(reply, 5, 1);
    cbor_int(reply, 1); cbor_head(reply, 4, bonds.count);
    for (size_t i = 0; i < bonds.count; ++i) cbor_bytes(reply, bonds.ids[i], sizeof(*bonds.ids));
    free(bonds.ids);
    return STEADKEY_PRIVATE_STATUS_OK;
}

static uint8_t delete_device_bond(cbor_item value)
{
    if (value.type != 2 || value.length != STEADKEY_DEVICE_BOND_ID_BYTES)
        return STEADKEY_PRIVATE_STATUS_NOTFOUND;
    const steadkey_result result = steadkey_device_delete_bond(value.data);
    if (result == STEADKEY_ERR_ACCESS_DENIED) return STEADKEY_PRIVATE_STATUS_STORAGEREADONLY;
    return result == STEADKEY_OK ? STEADKEY_PRIVATE_STATUS_OK : STEADKEY_PRIVATE_STATUS_NOTFOUND;
}

static bool parse_pin_cache_seconds(cbor_item item, int32_t *seconds)
{
    if (cbor_int_is(item, -1)) {
        *seconds = -1;
        return true;
    }
    if (!item.data || item.type != 0 || item.value > INT32_MAX) return false;
    *seconds = (int32_t)item.value;
    return true;
}

static uint8_t save_settings(cbor_item args)
{
    cbor_item name = cbor_key(args, 2);
    cbor_item click = cbor_key(args, 7), key = cbor_key(args, 8);
    cbor_item timings = cbor_key(args, 9);
    cbor_item confirm = cbor_key(args, 16);
    cbor_item pin_cache = cbor_key(args, PIN_CACHE_SETTINGS_KEY);
    if (name.type != 3 || !name.length || name.length > STEADKEY_NAME_MAX || memchr(name.data, 0, name.length) ||
        (confirm.data && (confirm.type != 0 || confirm.value > UINT8_MAX ||
                         (confirm.value != UINT8_MAX && !steadkey_board_supports_confirm((uint8_t)confirm.value)))) ||
        click.type != 0 || click.value < 200 || click.value > 500 ||
        key.type != 0 || key.value < 8 || key.value > 60) return INVALID;
    steadkey_settings next = steadkey_config;
    if (pin_cache.data && !parse_pin_cache_seconds(pin_cache, &next.pin_cache_seconds)) return INVALID;
    if (confirm.data) next.confirm_pin = (uint8_t)confirm.value;
    next.click_ms = click.value;
    next.key_ms = key.value;
    memset(next.name, 0, sizeof(next.name));
    memcpy(next.name, name.data, name.length);
    if (timings.data) {
        if (timings.type != 2 ||
            timings.length != STEADKEY_LIGHT_EVENTS * (2 + STEADKEY_LIGHT_STEPS * 5)) return INVALID;
        size_t cursor = 0;
        for (size_t event = 0; event < STEADKEY_LIGHT_EVENTS; event++) {
            const uint8_t count = timings.data[cursor], repeats = timings.data[cursor + 1];
            cursor += 2;
            if (count > STEADKEY_LIGHT_STEPS || repeats > 99 ||
                (steadkey_light_is_one_shot(event) && count && !repeats)) return INVALID;
            next.lights[event].count = count;
            next.lights[event].repeats = repeats;
            for (size_t step = 0; step < STEADKEY_LIGHT_STEPS; step++, cursor += 5) {
                const uint8_t *data = timings.data + cursor;
                if (step >= count) continue;
                const uint16_t on = (uint16_t)(data[1] << 8 | data[2]);
                const uint16_t off = (uint16_t)(data[3] << 8 | data[4]);
                if (data[0] >= STEADKEY_LIGHT_COLORS ||
                    on < 10 || on > 5000 || off > 5000) return INVALID;
                next.lights[event].steps[step] = (steadkey_light_step){
                    .color = data[0], .on_ms = on, .off_ms = off};
            }
        }
    }
    const int32_t old_cache_seconds = steadkey_config.pin_cache_seconds;
    const steadkey_result rc = steadkey_settings_apply(&next);
    if (old_cache_seconds && !steadkey_config.pin_cache_seconds) steadkey_revoke_fido_grants();
    return steadkey_item_status(rc);
}

static uint8_t shortcut_request(bool write, cbor_item slot, cbor_item value, cbor_writer *reply)
{
    if (!slot.encoded || slot.type != 0 || slot.value > UINT16_MAX || !steadkey_shortcut_binding_supported(slot.value)) return INVALID;
    if (write) {
        if (value.type != 3 || !value.encoded) return INVALID;
        return steadkey_item_status(steadkey_shortcut_save(slot.value, value.data, value.length));
    }
    steadkey_macro macro = {0};
    const steadkey_result rc = steadkey_shortcut_read(slot.value, &macro);
    if (rc == STEADKEY_OK) {
        cbor_head(reply, 5, 1);
        cbor_int(reply, 1); cbor_text_bytes(reply, macro.text, macro.length);
    }
    mbedtls_platform_zeroize(&macro, sizeof(macro));
    return steadkey_item_status(rc);
}

uint8_t steadkey_private_settings_request(cbor_item args, cbor_writer *reply, const ctap_ui *ui)
{
    if (!steadkey_credential_sessions_ready()) return OTHER;
    if (!steadkey_private_management_admitted(args, ui)) return STEADKEY_CTAP_STATUS_PIN_REQUIRED;
    if (ui->cancelled && ui->cancelled(ui->context)) return STEADKEY_CTAP_STATUS_CANCELLED;
    if (steadkey_device_reset_pending() || steadkey_device_reset_restarting() || steadkey_reset_confirmation_armed() ||
        steadkey_device_backup_active(platform_time_us())) return STEADKEY_PRIVATE_STATUS_MANAGEMENTBUSY;

    const cbor_item op = cbor_key(args, 1), slot = cbor_key(args, 2);
    if (!op.encoded || op.type != 0) return INVALID;
    if (steadkey_runtime_read_only() && op.value != STEADKEY_PRIVATE_BUSINESS_SETTINGS_READ &&
        op.value != STEADKEY_PRIVATE_BUSINESS_SHORTCUT_READ && op.value != STEADKEY_PRIVATE_BUSINESS_DEVICE_INFO &&
        op.value != STEADKEY_PRIVATE_BUSINESS_DEVICE_BONDS_LIST) return STEADKEY_PRIVATE_STATUS_STORAGEREADONLY;
    switch (op.value) {
    case STEADKEY_PRIVATE_BUSINESS_SETTINGS_READ: show_settings(reply); return MNG_OK;
    case STEADKEY_PRIVATE_BUSINESS_SETTINGS_WRITE: return save_settings(args);
    case STEADKEY_PRIVATE_BUSINESS_SETTINGS_PINCACHE_WRITE: {
        steadkey_settings next = steadkey_config;
        const int32_t previous = next.pin_cache_seconds;
        if (!parse_pin_cache_seconds(slot, &next.pin_cache_seconds)) return INVALID;
        const bool saved = steadkey_save_settings(&next);
        if (previous && !steadkey_config.pin_cache_seconds) steadkey_revoke_fido_grants();
        return saved ? MNG_OK : OTHER;
    }
    case STEADKEY_PRIVATE_BUSINESS_DEVICE_SHORTCUT_BIND:
        if (slot.type != 7 || (slot.value != 20 && slot.value != 21)) return INVALID;
        return steadkey_item_status(steadkey_shortcut_bind_keyboard(slot.value == 21, ui->mac_peer_id));
    case STEADKEY_PRIVATE_BUSINESS_SHORTCUT_READ:
    case STEADKEY_PRIVATE_BUSINESS_SHORTCUT_WRITE:
        return shortcut_request(op.value == STEADKEY_PRIVATE_BUSINESS_SHORTCUT_WRITE, slot, cbor_key(args, 3), reply);
    case STEADKEY_PRIVATE_BUSINESS_DEVICE_LIGHT_RESET:
        return steadkey_reset_lights_default() ? MNG_OK : OTHER;
    case STEADKEY_PRIVATE_BUSINESS_DEVICE_LIGHT_TEST:
        if (!slot.encoded || slot.type != 0 || slot.value >= STEADKEY_LIGHT_EVENTS) return INVALID;
        steadkey_settings_preview_light(slot.value);
        return MNG_OK;
    case STEADKEY_PRIVATE_BUSINESS_DEVICE_LIGHT_STOP:
        steadkey_settings_stop_preview();
        return MNG_OK;
    case STEADKEY_PRIVATE_BUSINESS_DEVICE_INFO:
        write_device_info(reply);
        return STEADKEY_PRIVATE_STATUS_OK;
    case STEADKEY_PRIVATE_BUSINESS_DEVICE_BONDS_LIST:
        return list_device_bonds(reply);
    case STEADKEY_PRIVATE_BUSINESS_DEVICE_BONDS_DELETE:
        return delete_device_bond(slot);
    default:
        return STEADKEY_CTAP_STATUS_INVALID_COMMAND;
    }
}

uint8_t steadkey_private_device_hello(cbor_writer *reply, const ctap_ui *ui)
{
    if (!ui || !ui->mac_peer_id) return STEADKEY_CTAP_STATUS_INVALID_COMMAND;
    if (!steadkey_credential_sessions_ready()) return OTHER;
    const steadkey_device_hello hello = steadkey_device_read_hello();
    cbor_head(reply, 5, 3);
    cbor_int(reply, 1); cbor_text(reply, hello.name);
    cbor_int(reply, 2); cbor_int(reply, ui->max_frame);
    cbor_int(reply, 3); cbor_int(reply, hello.phase);
    return STEADKEY_PRIVATE_STATUS_OK;
}
