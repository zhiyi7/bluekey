#include "root_key/root_service.h"
#include "hal/ble_platform.h"
#include "nvs_flash.h"
#include "hal/protection_bonds.h"

/* USB-only still runs shared CTAP/reset logic. No NimBLE host is started. */
bool relay_is_ready(void) { return true; }
int protection_bonds_count(void) { return 0; }
int protection_bonds_capacity(void) { return 0; }
int protection_bonds_list(uint8_t *out, int max) { (void)out; (void)max; return 0; }
bool protection_bonds_delete(const uint8_t *id) { (void)id; return false; }

steadkey_result protection_bonds_reset(bool erase_root, bool preserve_bonds)
{
    /* If this board previously ran both transports, an explicitly authorized
     * reset must still clear its dormant, dedicated NimBLE NVS partition.
     * The shared helper already erases it when replacing a software root. */
    if (!preserve_bonds && !(erase_root && root_service_is_software()) &&
        nvs_flash_erase() != ESP_OK) return STEADKEY_ERR_IO_FAILURE;
    return protection_bonds_prepare_reset(preserve_bonds, erase_root);
}
