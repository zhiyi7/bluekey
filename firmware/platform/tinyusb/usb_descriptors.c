#include "hal/usb_platform.h"
#include "steadkey_usb_identity.generated.h"
#include "tusb.h"
#ifdef STEADKEY_USB_CCID
#include "usb_ccid.h"
#endif

#include <string.h>

enum { OUT = 0x01, IN = 0x81, OTP_IN = 0x84 };

// Card-enabled builds switch to the CCID USB profile from the active identity config.
#if defined(STEADKEY_USB_OATH) || defined(STEADKEY_USB_PIV) || defined(STEADKEY_USB_OPENPGP) || \
    defined(STEADKEY_OATH_FIXTURE) || defined(STEADKEY_PIV_FIXTURE) || defined(STEADKEY_OPENPGP_FIXTURE)
#define STEADKEY_USB_CCID_PROFILE 1
#endif

// The USB profile does not change the board serial or the CTAP AAGUID.
static const tusb_desc_device_t device = {
    .bLength = sizeof(device), .bDescriptorType = TUSB_DESC_DEVICE, .bcdUSB = 0x0200,
    .bMaxPacketSize0 = CFG_TUD_ENDPOINT0_SIZE, .idVendor = STEADKEY_USB_VID,
#ifdef STEADKEY_USB_CCID_PROFILE
#ifdef STEADKEY_USB_OTP
    .idProduct = STEADKEY_USB_PID_OTP_FIDO_CCID, // OTP + FIDO + CCID
#else
    .idProduct = STEADKEY_USB_PID_FIDO_CCID, // FIDO + CCID
#endif
#else
    .idProduct = STEADKEY_USB_PID_FIDO, // FIDO-only identity used by non-card builds
#endif
    .bcdDevice = STEADKEY_USB_BCD_DEVICE, .iManufacturer = 1, .iProduct = 2, .iSerialNumber = 3,
    .bNumConfigurations = 1
};
static const uint8_t reports[] = {
    0x06, 0xd0, 0xf1,   // FIDO Alliance usage page
    0x09, 0x01,         // U2F Authenticator Device usage (also used by CTAP2)
    0xa1, 0x01,
    0x15, 0x00, 0x26, 0xff, 0x00, 0x75, 0x08, 0x95, 0x40,
    0x09, 0x20, 0x81, 0x02,
    0x09, 0x21, 0x91, 0x02,
    0xc0
};
#ifdef STEADKEY_USB_OTP
static const uint8_t otp_reports[] = {
    0x05, 0x01,         // Usage Page (Generic Desktop)
    0x09, 0x06,         // Usage (Keyboard)
    0xa1, 0x01,         // Collection (Application)
    0x05, 0x07,         //   Usage Page (Key Codes)
    0x19, 0xe0, 0x29, 0xe7, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x08, 0x81, 0x02, // Modifiers
    0x95, 0x01, 0x75, 0x08, 0x81, 0x01,                                                 // Reserved
    0x95, 0x05, 0x75, 0x01, 0x05, 0x08, 0x19, 0x01, 0x29, 0x05, 0x91, 0x02,             // LEDs
    0x95, 0x01, 0x75, 0x03, 0x91, 0x01,                                                 // LED pad
    0x95, 0x06, 0x75, 0x08, 0x15, 0x00, 0x25, 0x65, 0x05, 0x07, 0x19, 0x00, 0x29, 0x65, 0x81, 0x00, // Keys
    0x15, 0x00, 0x26, 0xff, 0x00, 0x09, 0x03, 0x75, 0x08, 0x95, 0x08, 0xb1, 0x02,       // 8-byte Feature Report
    0xc0
};
#endif
#ifdef STEADKEY_USB_WEB
// A separate product keeps host driver and descriptor caches independent.
static bool web_mode;
static const tusb_desc_device_t web_device = {
    .bLength = sizeof(web_device), .bDescriptorType = TUSB_DESC_DEVICE, .bcdUSB = 0x0200,
    .bMaxPacketSize0 = CFG_TUD_ENDPOINT0_SIZE, .idVendor = 0x1209, .idProduct = 0x0004,
    .bcdDevice = 0x0100, .iManufacturer = 1, .iProduct = 2, .iSerialNumber = 3,
    .bNumConfigurations = 1
};
static const uint8_t web_reports[] = {
    0x06, 0x42, 0xff, 0x09, 0x01, 0xa1, 0x01,
    0x15, 0x00, 0x26, 0xff, 0x00, 0x75, 0x08, 0x95, 0x40,
    0x09, 0x02, 0x81, 0x02, 0x09, 0x03, 0x91, 0x02, 0xc0
};
static const uint8_t web_configuration[] = {
    TUD_CONFIG_DESCRIPTOR(1, 1, 0, TUD_CONFIG_DESC_LEN + TUD_HID_INOUT_DESC_LEN, 0, 100),
    TUD_HID_INOUT_DESCRIPTOR(0, 0, HID_ITF_PROTOCOL_NONE, sizeof(web_reports), OUT, IN, 64, 1)
};

bool usb_platform_web_mode(void) { return web_mode; }
void usb_platform_detach(void) { tud_disconnect(); }
void usb_platform_reconnect(bool web)
{
    web_mode = web;
    tud_connect();
}
#endif

static const uint8_t configuration[] = {
#if defined(STEADKEY_USB_CCID) && defined(STEADKEY_USB_OTP)
    TUD_CONFIG_DESCRIPTOR(1, 3, 0, TUD_CONFIG_DESC_LEN + TUD_HID_INOUT_DESC_LEN + CCID_DESCRIPTOR_BYTES + TUD_HID_DESC_LEN, 0, 100),
    TUD_HID_INOUT_DESCRIPTOR(0, 0, HID_ITF_PROTOCOL_NONE, sizeof(reports), OUT, IN, 64, 1),
    STEADKEY_CCID_DESCRIPTOR,
    TUD_HID_DESCRIPTOR(2, 0, HID_ITF_PROTOCOL_KEYBOARD, sizeof(otp_reports), OTP_IN, 8, 10)
#elif defined(STEADKEY_USB_CCID)
    TUD_CONFIG_DESCRIPTOR(1, 2, 0, TUD_CONFIG_DESC_LEN + TUD_HID_INOUT_DESC_LEN + CCID_DESCRIPTOR_BYTES, 0, 100),
    TUD_HID_INOUT_DESCRIPTOR(0, 0, HID_ITF_PROTOCOL_NONE, sizeof(reports), OUT, IN, 64, 1),
    STEADKEY_CCID_DESCRIPTOR
#elif defined(STEADKEY_USB_OTP)
    TUD_CONFIG_DESCRIPTOR(1, 2, 0, TUD_CONFIG_DESC_LEN + TUD_HID_INOUT_DESC_LEN + TUD_HID_DESC_LEN, 0, 100),
    TUD_HID_INOUT_DESCRIPTOR(0, 0, HID_ITF_PROTOCOL_NONE, sizeof(reports), OUT, IN, 64, 1),
    TUD_HID_DESCRIPTOR(1, 0, HID_ITF_PROTOCOL_KEYBOARD, sizeof(otp_reports), OTP_IN, 8, 10)
#else
    TUD_CONFIG_DESCRIPTOR(1, 1, 0, TUD_CONFIG_DESC_LEN + TUD_HID_INOUT_DESC_LEN, 0, 100),
    TUD_HID_INOUT_DESCRIPTOR(0, 0, HID_ITF_PROTOCOL_NONE, sizeof(reports), OUT, IN, 64, 1)
#endif
};

const uint8_t *tud_descriptor_device_cb(void)
{
#ifdef STEADKEY_USB_WEB
    if (web_mode) return (const uint8_t *)&web_device;
#endif
    return (const uint8_t *)&device;
}
const uint8_t *tud_descriptor_configuration_cb(uint8_t index)
{
    if (index) return NULL;
#ifdef STEADKEY_USB_WEB
    if (web_mode) return web_configuration;
#endif
    return configuration;
}
const uint8_t *tud_hid_descriptor_report_cb(uint8_t instance)
{
#ifdef STEADKEY_USB_WEB
    if (web_mode) return instance == 0 ? web_reports : NULL;
#endif
    if (instance == 0) return reports;
#ifdef STEADKEY_USB_OTP
    if (instance == 1) return otp_reports;
#endif
    return NULL;
}

const uint16_t *tud_descriptor_string_cb(uint8_t index, uint16_t langid)
{
    (void)langid;
    static uint16_t descriptor[32];
    if (index == 0) {
        descriptor[0] = (TUSB_DESC_STRING << 8) | 4;
        descriptor[1] = 0x0409;
        return descriptor;
    }
    const char *value;
    char serial[9];
#ifdef STEADKEY_USB_WEB
    if (web_mode && index != 3) {
        if (index != 1 && index != 2) return NULL;
        value = index == 1 ? "SteadKey" : "SteadKey Management";
    } else
#endif
    switch (index) {
#ifdef STEADKEY_USB_CCID_PROFILE
        case 1: value = STEADKEY_USB_MANUFACTURER; break;
#ifdef STEADKEY_USB_OTP
        case 2: value = STEADKEY_USB_PRODUCT_OTP_FIDO_CCID; break;
        case 4: value = STEADKEY_USB_PRODUCT_OTP_FIDO_CCID; break;
#else
        case 2: value = STEADKEY_USB_PRODUCT_FIDO_CCID; break;
        case 4: value = STEADKEY_USB_PRODUCT_FIDO_CCID; break;
#endif
#else
        case 1: value = "SteadKey"; break;
        case 2: value = STEADKEY_USB_PRODUCT_FIDO; break;
#ifdef STEADKEY_USB_CCID
        case 4: value = STEADKEY_USB_CCID_FIXTURE_NAME; break;
#endif
#endif
        case 3: {
            uint32_t number = usb_device_serial();
            serial[8] = '\0';
            for (unsigned i = 8; i > 0; i--) {
                serial[i - 1] = '0' + number % 10;
                number /= 10;
            }
            value = serial;
            break;
        }
        default: return NULL;
    }
    size_t count = strlen(value);
    const size_t max_chars = (sizeof(descriptor) / sizeof(descriptor[0])) - 1;
    if (count > max_chars) count = max_chars;
    descriptor[0] = (TUSB_DESC_STRING << 8) | (2 + 2 * count);
    for (size_t i = 0; i < count; i++) descriptor[i + 1] = (uint8_t)value[i];
    return descriptor;
}
