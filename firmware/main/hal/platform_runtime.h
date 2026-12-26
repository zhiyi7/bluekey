#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "steadkey_errors.h"

/* Stable board identifier used in management capabilities, not the chip model. */
const char *platform_board_name(void);
int64_t platform_time_us(void);
void platform_restart(void);
bool platform_random_lock_init(void);
bool platform_random_lock_take(void);
void platform_random_lock_release(void);
void platform_private_link_lock(void);
void platform_private_link_unlock(void);

typedef struct {
    const char *version, *date, *time, *sdk, *model, *reset_reason, *storage_backend;
    uint8_t radio_id[6], image_hash[32];
    unsigned revision, cores;
    uint32_t free_heap, minimum_heap, flash_bytes;
    bool secure_boot, flash_encrypted, storage_encrypted, image_confirmed;
} platform_device_info;

void platform_read_device_info(platform_device_info *info);

typedef enum {
    STEADKEY_STARTUP_CRYPTO_FAILED,
    STEADKEY_STARTUP_ENTROPY_REQUIRED,
    STEADKEY_STARTUP_ENTROPY_DEGRADED,
    STEADKEY_STARTUP_ROOT_FAILED,
    STEADKEY_STARTUP_RESET_STATE_FAILED,
    STEADKEY_STARTUP_PIN_MIGRATION_PENDING,
    STEADKEY_STARTUP_OATH_MIGRATION_PENDING,
    STEADKEY_STARTUP_BONDS_FAILED
} steadkey_startup_event;

void platform_report_startup(steadkey_startup_event event, long detail);

void platform_report_reset_failure(uint8_t stage, steadkey_result result);
bool platform_secure_notes_supported(void);
unsigned platform_credential_capacity(void);
