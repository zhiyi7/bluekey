#include "auth/openpgp_presence.h"
#include "auth/card_pin_sessions.h"
#include "auth/usb_card_presence.h"
#include "hal/platform_runtime.h"
#include "hal/platform_wait.h"

static bool session_active(uint32_t epoch)
{
    return epoch == steadkey_openpgp_session_epoch() && usb_ccid_card_active();
}

bool steadkey_openpgp_authorize_key_use(uint8_t uif, uint32_t epoch)
{
    if (uif > 4 || !session_active(epoch)) return false;
    if (!uif) return true;
    const bool cached = uif == 3 || uif == 4;
    if (cached && steadkey_openpgp_touch_cached(platform_time_us())) return true;
    if (!usb_card_confirm_touch(INT64_C(15000000), session_active, epoch) || !session_active(epoch))
        return false;
    if (cached) steadkey_openpgp_cache_touch(platform_time_us());
    return true;
}
