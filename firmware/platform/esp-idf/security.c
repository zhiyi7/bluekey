#include "hal/crypto_platform.h"
#include "hal/crypto.h"
#include "hal/random.h"

#include "esp_efuse.h"
#include "esp_efuse_table.h"
#include "esp_mac.h"
#include "mbedtls/platform_util.h"

steadkey_result platform_device_id(uint8_t mac[6])
{
    return esp_efuse_mac_get_default(mac) == ESP_OK ? STEADKEY_OK : STEADKEY_ERR_IO_FAILURE;
}

static const esp_efuse_desc_t **const read_protect[] = {
    ESP_EFUSE_RD_DIS_KEY0, ESP_EFUSE_RD_DIS_KEY1, ESP_EFUSE_RD_DIS_KEY2,
    ESP_EFUSE_RD_DIS_KEY3, ESP_EFUSE_RD_DIS_KEY4, ESP_EFUSE_RD_DIS_KEY5,
};

bool platform_root_available(uint8_t index)
{
    if (index >= sizeof(read_protect) / sizeof(read_protect[0])) return false;
    esp_efuse_block_t block = EFUSE_BLK_KEY0 + index;
    return esp_efuse_get_key_purpose(block) == ESP_EFUSE_KEY_PURPOSE_HMAC_UP &&
           esp_efuse_get_key_dis_write(block) && esp_efuse_get_keypurpose_dis_write(block) &&
           esp_efuse_read_field_bit(read_protect[index]);
}

static steadkey_result root_probe(uint8_t block)
{
    static const uint8_t label[] = "SteadKey vault root probe v1";
    uint8_t actual[32];
    steadkey_result rc = platform_root_hmac(block, label, sizeof(label) - 1, actual);
    mbedtls_platform_zeroize(actual, sizeof(actual));
    return rc;
}

bool platform_root_usable(uint8_t block)
{
    return root_probe(block) == STEADKEY_OK;
}

steadkey_result platform_root_candidates(platform_root_candidate *list, size_t capacity, size_t *count)
{
    if (!list || !count) return STEADKEY_ERR_INVALID_ARGUMENT;
    *count = 0;
    for (uint8_t i = 0; i < sizeof(read_protect) / sizeof(read_protect[0]); ++i) {
        if (!platform_root_available(i)) continue;
        steadkey_result rc = root_probe(i);
        if (rc != STEADKEY_OK) return rc;
        if (*count == capacity) return STEADKEY_ERR_BUFFER_TOO_SMALL;
        list[(*count)++].slot = i;
    }
    return STEADKEY_OK;
}
