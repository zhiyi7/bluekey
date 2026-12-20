#include "hal/crypto_platform.h"
#include "esp_hmac.h"

bluekey_result platform_root_hmac(uint8_t index, const void *input, size_t length, uint8_t output[32])
{
    if (!platform_root_available(index)) return BLUEKEY_ERR_STATE_CONFLICT;
    return esp_hmac_calculate((hmac_key_id_t)index, input, length, output) == ESP_OK ? BLUEKEY_OK : BLUEKEY_ERR_CRYPTO_OPERATION_FAILED;
}
