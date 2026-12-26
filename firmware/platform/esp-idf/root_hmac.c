#include "hal/crypto_platform.h"
#include "esp_hmac.h"

steadkey_result platform_root_hmac(uint8_t index, const void *input, size_t length, uint8_t output[32])
{
    if (!platform_root_available(index)) return STEADKEY_ERR_STATE_CONFLICT;
    return esp_hmac_calculate((hmac_key_id_t)index, input, length, output) == ESP_OK ? STEADKEY_OK : STEADKEY_ERR_CRYPTO_OPERATION_FAILED;
}
