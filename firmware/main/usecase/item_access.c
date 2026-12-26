#include "usecase/item_access.h"
#include "usecase/pin_vault.h"
#include "usecase/login.h"
#include "usecase/card.h"
#include "usecase/note.h"
#include "hal/platform_runtime.h"
#include "mbedtls/platform_util.h"

static uint32_t catalog = 1;

steadkey_result steadkey_item_access_open(record_banked_group group, record_banked_access *access)
{
    vault_item_key pin = {0};
    vault_item_area area;
    steadkey_result rc = pin_vault_copy_key(&pin, &area);
    if (rc == STEADKEY_OK)
        rc = record_banked_access_open(group, area == VAULT_AREA_PRIMARY ? 'a' : 'b', &pin, access);
    mbedtls_platform_zeroize(&pin, sizeof(pin));
    return rc;
}

uint32_t steadkey_item_catalog(void) { return catalog; }
void steadkey_item_catalog_changed(void) { if (++catalog == 0) ++catalog; }

bool steadkey_item_notes_supported(void) { return platform_secure_notes_supported(); }

steadkey_result steadkey_item_read_inventory(steadkey_item_inventory *out)
{
    if (!out) return STEADKEY_ERR_INVALID_ARGUMENT;
    vault_storage_info capacity = {0};
    steadkey_result rc = vault_read_capacity(&capacity);
    if (rc != STEADKEY_OK) return rc;
    steadkey_item_inventory result = {
        .board = platform_board_name(),
        .partition_bytes = capacity.partition_bytes,
        .writable_bytes = capacity.writable_estimate_bytes,
        .notes_supported = steadkey_item_notes_supported(),
    };
    rc = steadkey_login_count(&result.login_count);
    if (rc == STEADKEY_OK) rc = steadkey_card_count(&result.card_count);
    if (rc == STEADKEY_OK && result.notes_supported) rc = steadkey_note_count(&result.note_count);
    if (rc == STEADKEY_OK) *out = result;
    return rc;
}
