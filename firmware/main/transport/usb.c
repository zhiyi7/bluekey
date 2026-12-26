#include "transport/usb.h"
#include "hal/platform_runtime.h"
#include "hal/usb_platform.h"
#include <stdatomic.h>

static atomic_uint reset_epoch;
static atomic_uint handled_epoch;
static atomic_bool attached;

bool usb_platform_attached(void) { return atomic_load(&attached); }
void usb_platform_set_attached(bool value) { atomic_store(&attached, value); }
unsigned usb_platform_handled_epoch(void) { return atomic_load(&handled_epoch); }
void usb_platform_set_handled_epoch(unsigned epoch) { atomic_store(&handled_epoch, epoch); }
unsigned usb_platform_reset_epoch(void) { return atomic_load(&reset_epoch); }
void usb_platform_bump_reset_epoch(void) { atomic_fetch_add(&reset_epoch, 1); }

static bool steadkey_usb_reset_pending(void)
{
    return usb_platform_reset_epoch() != usb_platform_handled_epoch();
}

bool usb_hid_try_send(uint8_t interface, uint8_t report_id, const uint8_t *data, uint16_t length)
{
    return usb_platform_hid_try_send(interface, report_id, data, length);
}

bool usb_hid_send(uint8_t interface, uint8_t report_id, const uint8_t *data, uint16_t length, int64_t timeout_us)
{
    const int64_t until = platform_time_us() + timeout_us;
    do {
        if (!usb_platform_attached() || steadkey_usb_reset_pending()) return false;
        if (usb_hid_try_send(interface, report_id, data, length)) return true;
        usb_platform_pump();
        usb_platform_report_retry();
    } while (platform_time_us() < until);
    return false;
}
