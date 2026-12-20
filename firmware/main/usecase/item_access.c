#include "usecase/item_access.h"
#include "usecase/pin_vault.h"
#include "usecase/login.h"
#include "usecase/card.h"
#include "usecase/note.h"
#include "hal/platform_runtime.h"
#include "mbedtls/platform_util.h"

static uint32_t catalog = 1;

bluekey_result bluekey_item_access_open(record_banked_group group, record_banked_access *access)
{
    vault_item_key pin = {0};
    vault_item_area area;
    bluekey_result rc = pin_vault_copy_key(&pin, &area);
    if (rc == BLUEKEY_OK)
        rc = record_banked_access_open(group, area == VAULT_AREA_PRIMARY ? 'a' : 'b', &pin, access);
    mbedtls_platform_zeroize(&pin, sizeof(pin));
    return rc;
}

uint32_t bluekey_item_catalog(void) { return catalog; }
void bluekey_item_catalog_changed(void) { if (++catalog == 0) ++catalog; }

bool bluekey_item_notes_supported(void) { return platform_secure_notes_supported(); }

bluekey_result bluekey_item_read_inventory(bluekey_item_inventory *out)
{
    if (!out) return BLUEKEY_ERR_INVALID_ARGUMENT;
    vault_storage_info capacity = {0};
    bluekey_result rc = vault_read_capacity(&capacity);
    if (rc != BLUEKEY_OK) return rc;
    bluekey_item_inventory result = {
        .board = platform_board_name(),
        .partition_bytes = capacity.partition_bytes,
        .writable_bytes = capacity.writable_estimate_bytes,
        .notes_supported = bluekey_item_notes_supported(),
    };
    rc = bluekey_login_count(&result.login_count);
    if (rc == BLUEKEY_OK) rc = bluekey_card_count(&result.card_count);
    if (rc == BLUEKEY_OK && result.notes_supported) rc = bluekey_note_count(&result.note_count);
    if (rc == BLUEKEY_OK) *out = result;
    return rc;
}
