#include "transport/usb.h"
#include "tusb.h"
#include "hal/usb_platform.h"
#include "device/dcd.h"
#include "device/usbd_pvt.h"
#ifdef STEADKEY_USB_CCID
#include "usb_ccid.h"
#endif

bool usb_bus_mounted(void) { return tud_mounted(); }

bool usb_platform_hid_try_send(uint8_t interface, uint8_t report_id, const uint8_t *data, uint16_t length)
{
    return tud_mounted() && tud_hid_n_ready(interface) &&
           tud_hid_n_report(interface, report_id, data, length);
}

bool usb_endpoint_open(uint8_t port, const uint8_t *descriptor)
{
    return usbd_edpt_open(port, (const tusb_desc_endpoint_t *)descriptor);
}

bool usb_endpoint_ready(uint8_t port, uint8_t endpoint)
{
    return usbd_edpt_ready(port, endpoint);
}

bool usb_endpoint_transfer(uint8_t port, uint8_t endpoint, uint8_t *data, uint16_t length)
{
    return usbd_edpt_xfer(port, endpoint, data, length);
}

void tud_event_hook_cb(uint8_t port, uint32_t event, bool in_isr)
{
    (void)port;
    const bool reset = event == DCD_EVENT_BUS_RESET;
    usb_platform_bus_event(reset, event == DCD_EVENT_UNPLUGGED || event == DCD_EVENT_SUSPEND, in_isr);
}

void tud_mount_cb(void) { steadkey_usb_on_mount(); }
void tud_umount_cb(void) { steadkey_usb_on_umount(); }

void tud_suspend_cb(bool remote_wakeup)
{
    (void)remote_wakeup;
    steadkey_usb_on_suspend();
#ifdef STEADKEY_USB_CCID
    usb_ccid_suspend();
#endif
}

void tud_resume_cb(void)
{
    steadkey_usb_on_resume();
#ifdef STEADKEY_USB_CCID
    usb_ccid_resume();
#endif
}

uint16_t tud_hid_get_report_cb(uint8_t instance, uint8_t report_id, hid_report_type_t type,
                               uint8_t *buffer, uint16_t capacity)
{
    return steadkey_usb_on_hid_get_report(instance, report_id, type == HID_REPORT_TYPE_FEATURE,
                                         buffer, capacity);
}

void tud_hid_set_report_cb(uint8_t instance, uint8_t report_id, hid_report_type_t type,
                           const uint8_t *buffer, uint16_t length)
{
    steadkey_usb_on_hid_set_report(instance, report_id, type == HID_REPORT_TYPE_FEATURE,
                                  type == HID_REPORT_TYPE_OUTPUT || type == HID_REPORT_TYPE_INVALID,
                                  buffer, length);
}
