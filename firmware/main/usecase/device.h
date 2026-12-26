#pragma once

#include "steadkey_errors.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    const char *name;
    uint8_t phase;
} steadkey_device_hello;

typedef struct {
    const char *version, *date, *time, *sdk, *model, *reset_reason, *storage_backend;
    uint8_t radio_id[6], image_hash[32];
    unsigned revision, cores;
    uint32_t free_heap, minimum_heap, flash_bytes, partition_bytes, used_bytes, writable_bytes;
    int64_t uptime_seconds;
    bool secure_boot, flash_encrypted, storage_encrypted, software_root, image_confirmed, capacity_known;
    uint32_t resident, totp, shortcuts;
    bool resident_known, totp_known, shortcuts_known;
    int bond_count, bond_capacity;
    unsigned format_version, credential_capacity, shortcut_capacity;
    uint8_t phase;
} steadkey_device_info;

enum { STEADKEY_DEVICE_BOND_ID_BYTES = 7 };
typedef struct {
    size_t count;
    uint8_t (*ids)[STEADKEY_DEVICE_BOND_ID_BYTES];
} steadkey_device_bonds;

steadkey_device_hello steadkey_device_read_hello(void);
steadkey_device_info steadkey_device_read_info(void);
/* On success the caller owns the snapshot, released with free(out->ids). */
steadkey_result steadkey_device_list_bonds(steadkey_device_bonds *out);
steadkey_result steadkey_device_delete_bond(const uint8_t id[STEADKEY_DEVICE_BOND_ID_BYTES]);

typedef struct {
    uint16_t supported, enabled;
    uint32_t serial;
} steadkey_usb_device_info;
steadkey_usb_device_info steadkey_device_read_usb_info(void);
void steadkey_device_wink(void);
/* Schedule after the transport has replied to an admitted command. */
void steadkey_device_usb_bootloader_schedule(void);
