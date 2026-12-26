#include "hal/protection_bonds.h"
#include "root_key/root_service.h"

#include "nvs_flash.h"
#include "mbedtls/platform_util.h"

steadkey_result protection_bonds_initialize(void)
{
    nvs_sec_cfg_t config = {0};
    esp_err_t rc = root_service_bond_keys(config.eky, config.tky) ? nvs_flash_secure_init(&config) : ESP_FAIL;
    mbedtls_platform_zeroize(&config, sizeof(config));
    return rc == ESP_OK ? STEADKEY_OK : STEADKEY_ERR_IO_FAILURE;
}

steadkey_result protection_bonds_prepare_reset(bool preserve, bool erase_root)
{
    /* Normal full erase replaces the binding, invalidating old XTS keys.
     * The explicit reset fixture preserves the same binding instead of
     * persisting its derived keys in plaintext. */
    return !preserve && erase_root && root_service_is_software() && nvs_flash_erase() != ESP_OK
        ? STEADKEY_ERR_IO_FAILURE : STEADKEY_OK;
}
