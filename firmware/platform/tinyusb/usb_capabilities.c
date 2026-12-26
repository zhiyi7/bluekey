#include "hal/board_capabilities.h"

/* Linked USB applications, not the user's enabled mask. */
uint16_t platform_usb_supported_apps(void)
{
#if defined(STEADKEY_USB_DEVICE) && STEADKEY_USB_DEVICE
    uint16_t apps = 0x0200; // USB FIDO2
#ifdef STEADKEY_USB_OTP
    apps |= 0x0001; // Yubico OTP (Static Password + Challenge-Response)
#endif
#ifdef STEADKEY_USB_U2F
    apps |= 0x0002; // FIDO U2F
#endif
#if defined(STEADKEY_OATH_FIXTURE) || defined(STEADKEY_USB_OATH)
    apps |= 0x0020; // OATH
#endif
#if defined(STEADKEY_PIV_FIXTURE) || defined(STEADKEY_USB_PIV)
    apps |= 0x0010; // PIV
#endif
#if defined(STEADKEY_OPENPGP_FIXTURE) || defined(STEADKEY_USB_OPENPGP)
    apps |= 0x0008; // OpenPGP
#endif
    return apps;
#else
    return 0;
#endif
}
