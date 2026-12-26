#include "protocol/usb_keyboard.h"
#include "transport/usb.h"

bool steadkey_usb_keyboard_send(uint8_t key, bool shift)
{
    const uint8_t report[8] = {[0] = shift ? 0x02 : 0, [2] = key};
    return usb_hid_try_send(STEADKEY_USB_KEYBOARD_HID_INTERFACE, 0, report, sizeof(report));
}
