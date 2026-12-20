#include "root_key/root_service.h"
#include "usecase/device.h"
#include "usecase/oath.h"
#include "usecase/fido.h"
#include "usecase/pin_vault.h"
#include "usecase/settings.h"
#include "usecase/shortcut.h"
#include "bootstrap.h"
#include "hal/vault_storage.h"
#include "hal/protection_bonds.h"
#include "hal/platform_runtime.h"
#include <stdlib.h>

enum { DEVICE_REPORTED_VAULT_FORMAT = 7 };

static uint8_t native_phase(void)
{
    pin_vault_status pin;
    return pin_vault_get_status(&pin) == BLUEKEY_OK && pin.change_pending ? 1 : 0;
}

bluekey_device_hello bluekey_device_read_hello(void)
{
    return (bluekey_device_hello){.name = bluekey_config.name, .phase = native_phase()};
}

bluekey_device_info bluekey_device_read_info(void)
{
    platform_device_info platform;
    platform_read_device_info(&platform);
    bluekey_device_info out = {
        .version = platform.version, .date = platform.date, .time = platform.time, .sdk = platform.sdk,
        .model = platform.model, .reset_reason = platform.reset_reason, .storage_backend = platform.storage_backend,
        .revision = platform.revision, .cores = platform.cores, .flash_bytes = platform.flash_bytes,
        .free_heap = platform.free_heap, .minimum_heap = platform.minimum_heap,
        .secure_boot = platform.secure_boot, .flash_encrypted = platform.flash_encrypted,
        .storage_encrypted = platform.storage_encrypted, .image_confirmed = platform.image_confirmed,
    };
    memcpy(out.radio_id, platform.radio_id, sizeof(out.radio_id));
    memcpy(out.image_hash, platform.image_hash, sizeof(out.image_hash));
    out.shortcuts_known = bluekey_shortcut_count(&out.shortcuts) == BLUEKEY_OK;
    out.software_root = root_service_is_software();
    out.uptime_seconds = platform_time_us() / 1000000;
    uint32_t estimate;
    out.resident_known = fido_inventory(&out.resident, &estimate) == BLUEKEY_OK;
    out.totp_known = oath_count(&out.totp) == BLUEKEY_OK;
    out.bond_count = protection_bonds_count();
    out.format_version = DEVICE_REPORTED_VAULT_FORMAT;
    out.credential_capacity = platform_credential_capacity();
    out.shortcut_capacity = BLUEKEY_SHORTCUT_SLOT_COUNT;
    out.bond_capacity = protection_bonds_capacity();
    vault_storage_info capacity = {0};
    out.capacity_known = vault_read_capacity(&capacity) == BLUEKEY_OK;
    out.partition_bytes = capacity.partition_bytes;
    out.used_bytes = capacity.used_bytes;
    out.writable_bytes = capacity.writable_estimate_bytes;
    out.phase = native_phase();
    return out;
}

bluekey_result bluekey_device_list_bonds(bluekey_device_bonds *out)
{
    if (!out) return BLUEKEY_ERR_INVALID_ARGUMENT;
    *out = (bluekey_device_bonds){0};
    const int capacity = protection_bonds_capacity();
    if (capacity < 0 || (size_t)capacity > SIZE_MAX / sizeof(*out->ids))
        return BLUEKEY_ERR_BACKEND_ENUMERATION_RESULT_INVALID;
    if (capacity == 0) return BLUEKEY_OK;
    out->ids = malloc((size_t)capacity * sizeof(*out->ids));
    if (!out->ids) return BLUEKEY_ERR_NO_MEMORY;
    const int count = protection_bonds_list(&out->ids[0][0], capacity);
    if (count < 0 || count > capacity) {
        free(out->ids);
        *out = (bluekey_device_bonds){0};
        return BLUEKEY_ERR_BACKEND_ENUMERATION_RESULT_INVALID;
    }
    out->count = (size_t)count;
    return BLUEKEY_OK;
}

bluekey_result bluekey_device_delete_bond(const uint8_t id[BLUEKEY_DEVICE_BOND_ID_BYTES])
{
    if (bluekey_runtime_read_only()) return BLUEKEY_ERR_ACCESS_DENIED;
    return protection_bonds_delete(id) ? BLUEKEY_OK : BLUEKEY_ERR_RECORD_NOT_FOUND;
}

#if defined(BLUEKEY_USB_DEVICE) && BLUEKEY_USB_DEVICE
#include "hal/board_capabilities.h"
#include "state_machine/light_state.h"

bluekey_usb_device_info bluekey_device_read_usb_info(void)
{
    const uint16_t supported = platform_usb_supported_apps();
    const uint16_t enabled = bluekey_settings_usb_enabled_apps();
    return (bluekey_usb_device_info){.supported = supported, .enabled = enabled, .serial = platform_usb_serial()};
}

void bluekey_device_wink(void) { board_success(); }
void bluekey_device_usb_bootloader_schedule(void) { platform_schedule_bootloader(); }
#endif
