#include "hal/board_capabilities.h"

/* Linked USB applications, not the user's enabled mask. */
uint16_t platform_usb_supported_apps(void)
{
#if defined(BLUEKEY_USB_DEVICE) && BLUEKEY_USB_DEVICE
    uint16_t apps = 0x0200; // USB FIDO2
#ifdef BLUEKEY_USB_OTP
    apps |= 0x0001; // Yubico OTP (Static Password + Challenge-Response)
#endif
#ifdef BLUEKEY_USB_U2F
    apps |= 0x0002; // FIDO U2F
#endif
#if defined(BLUEKEY_OATH_FIXTURE) || defined(BLUEKEY_USB_OATH)
    apps |= 0x0020; // OATH
#endif
#if defined(BLUEKEY_PIV_FIXTURE) || defined(BLUEKEY_USB_PIV)
    apps |= 0x0010; // PIV
#endif
#if defined(BLUEKEY_OPENPGP_FIXTURE) || defined(BLUEKEY_USB_OPENPGP)
    apps |= 0x0008; // OpenPGP
#endif
    return apps;
#else
    return 0;
#endif
}
