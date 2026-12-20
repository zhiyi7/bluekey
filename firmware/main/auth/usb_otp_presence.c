#include "usb_otp_presence.h"
#include "input/local_buttons.h"
#include "hal/platform_runtime.h"
#include "mbedtls/platform_util.h"
#include <string.h>

/* Access is serialized by the existing USB application worker. */
static bool waiting;
static int64_t started, deadline;
static bluekey_usb_otp_challenge pending;

bool bluekey_usb_otp_presence_begin(int64_t now, unsigned slot, const uint8_t *bytes, size_t length)
{
    if (slot >= 2 || !bytes || length > sizeof(pending.bytes)) return false;
    bluekey_usb_otp_presence_cancel();
    const int64_t until = now + INT64_C(15000000);
    if (!request_confirmation(LOCAL_BUTTONS_USB_PRESENCE, now, until)) return false;
    started = now;
    deadline = until;
    pending.slot = slot;
    pending.length = length;
    memcpy(pending.bytes, bytes, length);
    waiting = true;
    return true;
}

void bluekey_usb_otp_presence_cancel(void)
{
    if (waiting) {
        const int64_t now = platform_time_us();
        local_buttons_post_end(LOCAL_BUTTONS_USB_PRESENCE, started, deadline < now ? deadline : now);
    }
    waiting = false;
    mbedtls_platform_zeroize(&pending, sizeof(pending));
}

bool bluekey_usb_otp_presence_waiting(int64_t now)
{
    if (waiting && now >= deadline) bluekey_usb_otp_presence_cancel();
    return waiting;
}

int64_t bluekey_usb_otp_presence_started(int64_t now)
{
    return bluekey_usb_otp_presence_waiting(now) ? started : 0;
}

bool bluekey_usb_otp_presence_take(int64_t now, int64_t press_started, bluekey_usb_otp_challenge *out)
{
    if (!out || !bluekey_usb_otp_presence_waiting(now) || press_started <= started) return false;
    *out = pending;
    bluekey_usb_otp_presence_cancel();
    return true;
}

#if defined(BLUEKEY_USB_DEVICE) && BLUEKEY_USB_DEVICE
#include "usecase/device_reset.h"
#include "usecase/settings.h"

static bluekey_otp_status_access bluekey_usb_otp_authorize_status(bool attached, bool erasing,
    bool apps_known, bool enabled, bool resetting)
{
    if (!attached || erasing || (apps_known && !enabled)) return BLUEKEY_OTP_STATUS_DENIED;
    if (!apps_known || resetting) return BLUEKEY_OTP_STATUS_WAIT;
    return BLUEKEY_OTP_STATUS_ALLOWED;
}

bluekey_otp_status_access bluekey_usb_otp_status_access(bool attached, bool reset_pending,
    bool deferred, bool can_load)
{
    const bool erasing = bluekey_device_data_erase_pending();
    const bool resetting = deferred && reset_pending;
    const bool consult_settings = attached && !erasing && !resetting;
    const bool known = consult_settings && (can_load || bluekey_settings_usb_apps_loaded());
    const uint16_t apps = !known ? 0 : can_load ? bluekey_settings_usb_enabled_apps() : bluekey_settings_usb_enabled_apps_cached();
    return bluekey_usb_otp_authorize_status(attached, erasing, known, apps & 0x0001, resetting);
}
#endif
