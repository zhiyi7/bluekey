#include "hal/crypto_platform.h"
#include "hal/crypto.h"
#include "hal/platform_runtime.h"
#include <stdlib.h>
#include <string.h>

bluekey_result platform_device_id(uint8_t mac[6])
{
    const uint8_t test_mac[] = {0xa0, 0xb1, 0xc2, 0xd3, 0xe4, 0xf5};
    memcpy(mac, test_mac, sizeof(test_mac));
    return BLUEKEY_OK;
}

bool platform_root_usable(uint8_t block)
{
    return block == 2 && getenv("BLUEKEY_TEST_EXISTING_HARDWARE_ROOT") &&
           !getenv("BLUEKEY_TEST_ROOT_UNAVAILABLE");
}

bluekey_result platform_root_candidates(platform_root_candidate *list, size_t capacity, size_t *count)
{
    *count = 0;
#if defined(BLUEKEY_USB_OATH)
    if (!getenv("BLUEKEY_TEST_SECURE_BOOT") || !getenv("BLUEKEY_TEST_ROOT_LOCKED")) return BLUEKEY_OK;
#endif
    if (!getenv("BLUEKEY_TEST_EXISTING_HARDWARE_ROOT")) return BLUEKEY_OK;
    if (!platform_root_usable(2)) return BLUEKEY_ERR_STATE_CONFLICT;
    if (!capacity) return BLUEKEY_ERR_BUFFER_TOO_SMALL;
    list[(*count)++].slot = 2;
    return BLUEKEY_OK;
}

bluekey_result platform_root_hmac(uint8_t block, const void *input, size_t length, uint8_t output[32])
{
    static const uint8_t simulated_key[32] = {0xb1, 0x9d, 0x64, 0x91, 0x42};
    if (block != 2 || getenv("BLUEKEY_TEST_ROOT_UNAVAILABLE")) return BLUEKEY_ERR_ACCESS_DENIED;
    return bluekey_hmac(BK_HASH_SHA256, simulated_key, sizeof(simulated_key), input, length, output) ? BLUEKEY_ERR_IO_FAILURE : BLUEKEY_OK;
}

const char *platform_board_name(void) { return "esp32-s3-supermini"; }
int64_t platform_time_us(void) { return 5000; }

void platform_report_startup(bluekey_startup_event event, long detail)
{
    (void)event;
    (void)detail;
}

void platform_report_reset_failure(uint8_t stage, bluekey_result result) { (void)stage; (void)result; }
bool platform_secure_notes_supported(void) { return false; }
unsigned platform_credential_capacity(void) { return 512; }
