#include "hal/ble_platform.h"
#include "hal/crypto_platform.h"
#include "hal/protection_bonds.h"

bool relay_is_ready(void) { return true; } // No asynchronous radio initialization on this target.
int protection_bonds_count(void) { return 0; }
int protection_bonds_capacity(void) { return 0; }
int protection_bonds_list(uint8_t *out, int max) { (void)out; (void)max; return 0; }
bool protection_bonds_delete(const uint8_t *id) { (void)id; return false; }
bluekey_result protection_bonds_reset(bool erase_root, bool preserve)
{
    (void)erase_root; (void)preserve;
    return BLUEKEY_OK;
}
bluekey_result protection_bonds_initialize(void)
{
    return BLUEKEY_ERR_PLATFORM_FEATURE_UNAVAILABLE;
}
bluekey_result protection_bonds_prepare_reset(bool preserve, bool erase_root)
{
    return protection_bonds_reset(erase_root, preserve);
}
