#include "auth/oath_presence.h"
#include "auth/usb_card_presence.h"
#include "hal/platform_wait.h"
#include "usecase/device_reset.h"
#include "bootstrap.h"

static uint32_t presence_epoch;

void steadkey_oath_cancel_touch(void)
{
    ++presence_epoch;
}

bool steadkey_oath_usb_usable(void)
{
    return usb_ccid_card_active() && steadkey_runtime_available() &&
           !steadkey_device_data_erase_pending() && !steadkey_device_reset_restarting();
}

static bool touch_valid(uint32_t epoch)
{
    return epoch == presence_epoch && steadkey_oath_usb_usable();
}

bool steadkey_oath_confirm_touch(void)
{
    return usb_card_confirm_touch(INT64_C(10000000), touch_valid, presence_epoch);
}
