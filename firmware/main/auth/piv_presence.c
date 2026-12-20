#include "auth/piv_presence.h"
#include "auth/card_pin_sessions.h"
#include "hal/platform_wait.h"
#include "auth/usb_card_presence.h"
#include "hal/platform_runtime.h"
#include "usecase/piv.h"
#include "mbedtls/platform_util.h"

static bool touch_valid(uint32_t epoch)
{
    return epoch == bluekey_piv_session_epoch() && usb_ccid_card_active();
}

static bool confirm_touch(void)
{
    return usb_card_confirm_touch(INT64_C(15000000), touch_valid, bluekey_piv_session_epoch());
}

bool bluekey_piv_authorize_key_use(uint8_t pin_policy, uint8_t touch_policy)
{
    bool admitted = true;
    if ((pin_policy == BLUEKEY_PIV_PIN_ONCE && !bluekey_piv_pin_granted(false)) ||
        (pin_policy == BLUEKEY_PIV_PIN_ALWAYS && !bluekey_piv_pin_granted(true))) {
        admitted = false;
    } else if (touch_policy == BLUEKEY_PIV_TOUCH_ALWAYS) {
        admitted = confirm_touch();
    } else if (touch_policy == BLUEKEY_PIV_TOUCH_CACHED && !bluekey_piv_touch_cached(platform_time_us())) {
        admitted = confirm_touch();
        if (admitted) bluekey_piv_cache_touch(platform_time_us());
    }
    bluekey_piv_consume_fresh_pin();
    return admitted;
}

bluekey_result bluekey_piv_authenticate_management(uint8_t algorithm, bool begin, const uint8_t *proof,
    const uint8_t *challenge, uint8_t response[16])
{
    uint8_t key[32] = {0};
    size_t length = 0;
    bluekey_result rc = bluekey_piv_read_management_key(algorithm, key, &length);
    if (rc == BLUEKEY_OK) {
        bluekey_piv_admin_revoke();
        if (begin) {
            if (!bluekey_piv_issue_witness(key, length, response))
                rc = BLUEKEY_ERR_PIV_WITNESS_COMPUTATION_FAILED;
        } else {
            rc = bluekey_piv_finish_witness(proof, challenge, key, length, response);
        }
    }
    mbedtls_platform_zeroize(key, sizeof(key));
    return rc;
}
