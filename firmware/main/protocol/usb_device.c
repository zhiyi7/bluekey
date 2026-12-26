#include "steadkey_errors.h"
#include "protocol/steadkey_status.h"
#include "protocol/usb_device.h"
#include "usecase/device.h"
#include "usecase/settings.h"
#include "protocol/usb_otp.h"
#include "protocol/ccid_dispatch.h"

uint16_t usb_device_write_config(const uint8_t *data, size_t length)
{
    if (!usb_mgmt_config_envelope_valid(data, length)) return STEADKEY_APDU_SW_WRONG_DATA;
    uint16_t next = steadkey_settings_usb_enabled_apps();
    if (!steadkey_settings_usb_apps_loaded()) return STEADKEY_APDU_SW_STORAGE_UNAVAILABLE;
    bool saw_usb;
    if (!usb_mgmt_decode_app_config(data, length, &saw_usb, &next)) return STEADKEY_APDU_SW_WRONG_DATA;
    if (saw_usb) {
        const steadkey_result result = steadkey_settings_usb_apply_apps(next, &next);
        if (result == STEADKEY_ERR_INVALID_ARGUMENT) return STEADKEY_APDU_SW_WRONG_DATA;
        if (result != STEADKEY_OK) return STEADKEY_APDU_SW_STORAGE_UNAVAILABLE;
        usb_ccid_apps_changed(next);
#ifdef STEADKEY_USB_OTP
        if (!(next & 0x0001)) usb_otp_reset_session();
#endif
    }
    return STEADKEY_APDU_SW_OK;
}

size_t usb_device_get_info(uint8_t output[USB_DEVICE_INFO_BYTES])
{
    const steadkey_usb_device_info info = steadkey_device_read_usb_info();
    return usb_mgmt_encode_device_info(output, info.supported, info.enabled, info.serial);
}
