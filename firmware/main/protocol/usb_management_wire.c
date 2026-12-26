#include "common/card_identity.h"
#include "usb_management_wire.h"

#include <string.h>

usb_mgmt_wire_result usb_mgmt_decode_device_info(const uint8_t *data, size_t length)
{
    if (!length) return STEADKEY_OK;
    if (length != 1) return STEADKEY_ERR_USB_MGMT_PAYLOAD_LENGTH;
    return data[0] == 0 ? STEADKEY_OK : STEADKEY_ERR_USB_MGMT_PAYLOAD_COMMAND;
}

usb_mgmt_wire_result usb_mgmt_decode_bootloader(const char *expected, const uint8_t *data, size_t length)
{
    if (!expected) return STEADKEY_ERR_USB_MGMT_PAYLOAD_COMMAND;
    if (length != strlen(expected)) return STEADKEY_ERR_USB_MGMT_PAYLOAD_LENGTH;
    return memcmp(data, expected, length) ? STEADKEY_ERR_USB_MGMT_PAYLOAD_COMMAND : STEADKEY_OK;
}

bool usb_mgmt_config_envelope_valid(const uint8_t *data, size_t length)
{
    return length && data[0] == length - 1;
}

bool usb_mgmt_decode_app_config(const uint8_t *data, size_t length, bool *present, uint16_t *enabled)
{
    *present = false;
    size_t i = 1;
    while (i + 2 <= length) {
        uint8_t tag = data[i], len = data[i + 1];
        if (i + 2 + len > length) return false;
        if (tag == 0x03 && !*present) {
            if (len == 1) *enabled = data[i + 2];
            else if (len == 2) *enabled = (uint16_t)(((uint16_t)data[i + 2] << 8) | data[i + 3]);
            else return false;
            *present = true;
        } else {
            return false;
        }
        i += 2 + len;
    }
    return *present && i == length;
}

size_t usb_mgmt_encode_device_info(uint8_t output[USB_DEVICE_INFO_BYTES],
                                  uint16_t supported, uint16_t enabled, uint32_t serial)
{
    const uint8_t info[] = {
        0,
        1, 2, (uint8_t)(supported >> 8), (uint8_t)supported,
        2, 4, (uint8_t)(serial >> 24), (uint8_t)(serial >> 16), (uint8_t)(serial >> 8), (uint8_t)serial,
        3, 2, (uint8_t)(enabled >> 8), (uint8_t)enabled,
        4, 1, STEADKEY_CARD_FORM_FACTOR,
        5, 3, STEADKEY_CARD_VERSION_BYTES
    };
    _Static_assert(sizeof(info) == USB_DEVICE_INFO_BYTES, "USB DeviceInfo length");
    memcpy(output, info, sizeof(info));
    output[0] = sizeof(info) - 1;
    return sizeof(info);
}
