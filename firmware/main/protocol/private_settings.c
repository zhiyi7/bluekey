#include <stdlib.h>
#include "usecase/device_backup.h"
#include "protocol/bluekey_status.h"
#include "protocol/private_settings.h"
#include "protocol/bluekey_private_protocol.generated.h"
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

enum { MNG_OK = 0, INVALID = BLUEKEY_CTAP_STATUS_INVALID_PARAMETER, OTHER = BLUEKEY_CTAP_STATUS_OTHER,
    PIN_CACHE_SETTINGS_KEY = 17 };

static void write_light_timings(cbor_writer *reply, const bluekey_light_sequence *lights)
{
    uint8_t timings[BLUEKEY_LIGHT_EVENTS * (2 + BLUEKEY_LIGHT_STEPS * 5)];
    size_t cursor = 0;
    for (size_t event = 0; event < BLUEKEY_LIGHT_EVENTS; event++) {
        const bluekey_light_sequence *sequence = &lights[event];
        timings[cursor++] = sequence->count;
        timings[cursor++] = sequence->repeats;
        for (size_t step = 0; step < BLUEKEY_LIGHT_STEPS; step++) {
            const bluekey_light_step *effect = step < sequence->count ? &sequence->steps[step] : NULL;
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
    cbor_int(reply, 1); cbor_text(reply, bluekey_config.name);
    cbor_int(reply, 6); cbor_int(reply, bluekey_config.click_ms);
    cbor_int(reply, 7); cbor_int(reply, bluekey_config.key_ms);
    cbor_int(reply, 8); cbor_bool(reply, bluekey_config.keyboard_bound);
    cbor_int(reply, 16); cbor_int(reply, bluekey_config.confirm_pin);
    cbor_int(reply, PIN_CACHE_SETTINGS_KEY); cbor_int(reply, bluekey_config.pin_cache_seconds);
    cbor_int(reply, 9); write_light_timings(reply, bluekey_config.lights);

    const bluekey_settings_capabilities caps = bluekey_settings_get_capabilities();
    cbor_int(reply, 18); cbor_head(reply, 5, 5);
    cbor_int(reply, 1); cbor_int(reply, caps.colors);
    cbor_int(reply, 2); cbor_head(reply, 4, caps.confirm_count);
    for (size_t i = 0; i < caps.confirm_count; i++) cbor_int(reply, caps.confirm_pins[i]);
    cbor_int(reply, 3); cbor_head(reply, 4, 4);
    /* Retired wire field: old web clients must not display GPIO shortcut slots. */
    for (size_t i = 0; i < 4; i++) cbor_int(reply, UINT8_MAX);
    cbor_int(reply, 5);
#ifdef BLUEKEY_APP_BLE
    cbor_head(reply, 4, BLUEKEY_SHORTCUT_SLOT_COUNT);
    cbor_int(reply, 0); cbor_int(reply, 1); cbor_int(reply, 2); cbor_int(reply, BLUEKEY_SHORTCUT_LONG);
#else
    cbor_head(reply, 4, 0);
#endif
    cbor_int(reply, 4); write_light_timings(reply, caps.default_lights);
}

static void write_device_info(cbor_writer *reply)
{
    const bluekey_device_info device = bluekey_device_read_info();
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
    bluekey_device_bonds bonds;
    if (bluekey_device_list_bonds(&bonds) != BLUEKEY_OK) return BLUEKEY_PRIVATE_STATUS_OTHER;
    cbor_head(reply, 5, 1);
    cbor_int(reply, 1); cbor_head(reply, 4, bonds.count);
    for (size_t i = 0; i < bonds.count; ++i) cbor_bytes(reply, bonds.ids[i], sizeof(*bonds.ids));
    free(bonds.ids);
    return BLUEKEY_PRIVATE_STATUS_OK;
}

static uint8_t delete_device_bond(cbor_item value)
{
    if (value.type != 2 || value.length != BLUEKEY_DEVICE_BOND_ID_BYTES)
        return BLUEKEY_PRIVATE_STATUS_NOTFOUND;
    const bluekey_result result = bluekey_device_delete_bond(value.data);
    if (result == BLUEKEY_ERR_ACCESS_DENIED) return BLUEKEY_PRIVATE_STATUS_STORAGEREADONLY;
    return result == BLUEKEY_OK ? BLUEKEY_PRIVATE_STATUS_OK : BLUEKEY_PRIVATE_STATUS_NOTFOUND;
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
    if (name.type != 3 || !name.length || name.length > BLUEKEY_NAME_MAX || memchr(name.data, 0, name.length) ||
        (confirm.data && (confirm.type != 0 || confirm.value > UINT8_MAX ||
                         (confirm.value != UINT8_MAX && !bluekey_board_supports_confirm((uint8_t)confirm.value)))) ||
        click.type != 0 || click.value < 200 || click.value > 500 ||
        key.type != 0 || key.value < 8 || key.value > 60) return INVALID;
    bluekey_settings next = bluekey_config;
    if (pin_cache.data && !parse_pin_cache_seconds(pin_cache, &next.pin_cache_seconds)) return INVALID;
    if (confirm.data) next.confirm_pin = (uint8_t)confirm.value;
    next.click_ms = click.value;
    next.key_ms = key.value;
    memset(next.name, 0, sizeof(next.name));
    memcpy(next.name, name.data, name.length);
    if (timings.data) {
        if (timings.type != 2 ||
            timings.length != BLUEKEY_LIGHT_EVENTS * (2 + BLUEKEY_LIGHT_STEPS * 5)) return INVALID;
        size_t cursor = 0;
        for (size_t event = 0; event < BLUEKEY_LIGHT_EVENTS; event++) {
            const uint8_t count = timings.data[cursor], repeats = timings.data[cursor + 1];
            cursor += 2;
            if (count > BLUEKEY_LIGHT_STEPS || repeats > 99 ||
                (bluekey_light_is_one_shot(event) && count && !repeats)) return INVALID;
            next.lights[event].count = count;
            next.lights[event].repeats = repeats;
            for (size_t step = 0; step < BLUEKEY_LIGHT_STEPS; step++, cursor += 5) {
                const uint8_t *data = timings.data + cursor;
                if (step >= count) continue;
                const uint16_t on = (uint16_t)(data[1] << 8 | data[2]);
                const uint16_t off = (uint16_t)(data[3] << 8 | data[4]);
                if (data[0] >= BLUEKEY_LIGHT_COLORS ||
                    on < 10 || on > 5000 || off > 5000) return INVALID;
                next.lights[event].steps[step] = (bluekey_light_step){
                    .color = data[0], .on_ms = on, .off_ms = off};
            }
        }
    }
    const int32_t old_cache_seconds = bluekey_config.pin_cache_seconds;
    const bluekey_result rc = bluekey_settings_apply(&next);
    if (old_cache_seconds && !bluekey_config.pin_cache_seconds) bluekey_revoke_fido_grants();
    return bluekey_item_status(rc);
}

static uint8_t shortcut_request(bool write, cbor_item slot, cbor_item value, cbor_writer *reply)
{
    if (!slot.encoded || slot.type != 0 || slot.value > UINT16_MAX || !bluekey_shortcut_binding_supported(slot.value)) return INVALID;
    if (write) {
        if (value.type != 3 || !value.encoded) return INVALID;
        return bluekey_item_status(bluekey_shortcut_save(slot.value, value.data, value.length));
    }
    bluekey_macro macro = {0};
    const bluekey_result rc = bluekey_shortcut_read(slot.value, &macro);
    if (rc == BLUEKEY_OK) {
        cbor_head(reply, 5, 1);
        cbor_int(reply, 1); cbor_text_bytes(reply, macro.text, macro.length);
    }
    mbedtls_platform_zeroize(&macro, sizeof(macro));
    return bluekey_item_status(rc);
}

uint8_t bluekey_private_settings_request(cbor_item args, cbor_writer *reply, const ctap_ui *ui)
{
    if (!bluekey_credential_sessions_ready()) return OTHER;
    if (!bluekey_private_management_admitted(args, ui)) return BLUEKEY_CTAP_STATUS_PIN_REQUIRED;
    if (ui->cancelled && ui->cancelled(ui->context)) return BLUEKEY_CTAP_STATUS_CANCELLED;
    if (bluekey_device_reset_pending() || bluekey_device_reset_restarting() || bluekey_reset_confirmation_armed() ||
        bluekey_device_backup_active(platform_time_us())) return BLUEKEY_PRIVATE_STATUS_MANAGEMENTBUSY;

    const cbor_item op = cbor_key(args, 1), slot = cbor_key(args, 2);
    if (!op.encoded || op.type != 0) return INVALID;
    if (bluekey_runtime_read_only() && op.value != BLUEKEY_PRIVATE_BUSINESS_SETTINGS_READ &&
        op.value != BLUEKEY_PRIVATE_BUSINESS_SHORTCUT_READ && op.value != BLUEKEY_PRIVATE_BUSINESS_DEVICE_INFO &&
        op.value != BLUEKEY_PRIVATE_BUSINESS_DEVICE_BONDS_LIST) return BLUEKEY_PRIVATE_STATUS_STORAGEREADONLY;
    switch (op.value) {
    case BLUEKEY_PRIVATE_BUSINESS_SETTINGS_READ: show_settings(reply); return MNG_OK;
    case BLUEKEY_PRIVATE_BUSINESS_SETTINGS_WRITE: return save_settings(args);
    case BLUEKEY_PRIVATE_BUSINESS_SETTINGS_PINCACHE_WRITE: {
        bluekey_settings next = bluekey_config;
        const int32_t previous = next.pin_cache_seconds;
        if (!parse_pin_cache_seconds(slot, &next.pin_cache_seconds)) return INVALID;
        const bool saved = bluekey_save_settings(&next);
        if (previous && !bluekey_config.pin_cache_seconds) bluekey_revoke_fido_grants();
        return saved ? MNG_OK : OTHER;
    }
    case BLUEKEY_PRIVATE_BUSINESS_DEVICE_SHORTCUT_BIND:
        if (slot.type != 7 || (slot.value != 20 && slot.value != 21)) return INVALID;
        return bluekey_item_status(bluekey_shortcut_bind_keyboard(slot.value == 21, ui->mac_peer_id));
    case BLUEKEY_PRIVATE_BUSINESS_SHORTCUT_READ:
    case BLUEKEY_PRIVATE_BUSINESS_SHORTCUT_WRITE:
        return shortcut_request(op.value == BLUEKEY_PRIVATE_BUSINESS_SHORTCUT_WRITE, slot, cbor_key(args, 3), reply);
    case BLUEKEY_PRIVATE_BUSINESS_DEVICE_LIGHT_RESET:
        return bluekey_reset_lights_default() ? MNG_OK : OTHER;
    case BLUEKEY_PRIVATE_BUSINESS_DEVICE_LIGHT_TEST:
        if (!slot.encoded || slot.type != 0 || slot.value >= BLUEKEY_LIGHT_EVENTS) return INVALID;
        bluekey_settings_preview_light(slot.value);
        return MNG_OK;
    case BLUEKEY_PRIVATE_BUSINESS_DEVICE_LIGHT_STOP:
        bluekey_settings_stop_preview();
        return MNG_OK;
    case BLUEKEY_PRIVATE_BUSINESS_DEVICE_INFO:
        write_device_info(reply);
        return BLUEKEY_PRIVATE_STATUS_OK;
    case BLUEKEY_PRIVATE_BUSINESS_DEVICE_BONDS_LIST:
        return list_device_bonds(reply);
    case BLUEKEY_PRIVATE_BUSINESS_DEVICE_BONDS_DELETE:
        return delete_device_bond(slot);
    default:
        return BLUEKEY_CTAP_STATUS_INVALID_COMMAND;
    }
}

uint8_t bluekey_private_device_hello(cbor_writer *reply, const ctap_ui *ui)
{
    if (!ui || !ui->mac_peer_id) return BLUEKEY_CTAP_STATUS_INVALID_COMMAND;
    if (!bluekey_credential_sessions_ready()) return OTHER;
    const bluekey_device_hello hello = bluekey_device_read_hello();
    cbor_head(reply, 5, 3);
    cbor_int(reply, 1); cbor_text(reply, hello.name);
    cbor_int(reply, 2); cbor_int(reply, ui->max_frame);
    cbor_int(reply, 3); cbor_int(reply, hello.phase);
    return BLUEKEY_PRIVATE_STATUS_OK;
}
