#include "auth/oath_presence.h"
#include "auth/usb_card_presence.h"
#include "hal/platform_wait.h"
#include "usecase/device_reset.h"
#include "bootstrap.h"

static uint32_t presence_epoch;

void bluekey_oath_cancel_touch(void)
{
    ++presence_epoch;
}

bool bluekey_oath_usb_usable(void)
{
    return usb_ccid_card_active() && bluekey_runtime_available() &&
           !bluekey_device_data_erase_pending() && !bluekey_device_reset_restarting();
}

static bool touch_valid(uint32_t epoch)
{
    return epoch == presence_epoch && bluekey_oath_usb_usable();
}

bool bluekey_oath_confirm_touch(void)
{
    return usb_card_confirm_touch(INT64_C(10000000), touch_valid, presence_epoch);
}
