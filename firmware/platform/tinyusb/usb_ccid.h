#pragma once

#include <stdint.h>
#include "tusb.h"
#include "hal/usb_platform.h"

enum {
    CCID_INTERFACE = 1, CCID_OUT = 0x02, CCID_IN = 0x82, CCID_INTERRUPT = 0x83,
    CCID_PACKET_BYTES = 64, CCID_USB_HEADER_BYTES = 10,
#if defined(STEADKEY_PIV_FIXTURE) || defined(STEADKEY_USB_PIV)
    // USB PIV clients send a single extended APDU, including for 2560-byte objects.
    CCID_APDU_BYTES = 3062,
#elif defined(STEADKEY_OPENPGP_FIXTURE) || defined(STEADKEY_USB_OPENPGP)
    CCID_APDU_BYTES = 1600,
#else
    CCID_APDU_BYTES = 261,
#endif
    CCID_MESSAGE_BYTES = CCID_USB_HEADER_BYTES + CCID_APDU_BYTES,
    CCID_FUNCTIONAL_DESCRIPTOR_BYTES = 54,
    CCID_DESCRIPTOR_BYTES = 9 + CCID_FUNCTIONAL_DESCRIPTOR_BYTES + 3 * 7
};

#if defined(STEADKEY_USB_OATH) || defined(STEADKEY_OATH_FIXTURE) || defined(STEADKEY_PIV_FIXTURE) || defined(STEADKEY_OPENPGP_FIXTURE) || defined(STEADKEY_USB_PIV) || defined(STEADKEY_USB_OPENPGP)
#define CCID_APDU_FEATURES 0x00040042
#else
#define CCID_APDU_FEATURES 0x00020042
#endif

#define STEADKEY_CCID_DESCRIPTOR \
    9, TUSB_DESC_INTERFACE, CCID_INTERFACE, 0, 3, TUSB_CLASS_SMART_CARD, 0, 0, 4, \
    CCID_FUNCTIONAL_DESCRIPTOR_BYTES, 0x21, U16_TO_U8S_LE(0x0110), 0, 0x02, \
    U32_TO_U8S_LE(2), U32_TO_U8S_LE(4000), U32_TO_U8S_LE(4000), 0, \
    U32_TO_U8S_LE(10752), U32_TO_U8S_LE(10752), 0, U32_TO_U8S_LE(254), \
    U32_TO_U8S_LE(0), U32_TO_U8S_LE(0), U32_TO_U8S_LE(CCID_APDU_FEATURES), \
    U32_TO_U8S_LE(CCID_MESSAGE_BYTES), 0xff, 0xff, U16_TO_U8S_LE(0), 0, 1, \
    7, TUSB_DESC_ENDPOINT, CCID_OUT, TUSB_XFER_BULK, U16_TO_U8S_LE(CCID_PACKET_BYTES), 0, \
    7, TUSB_DESC_ENDPOINT, CCID_IN, TUSB_XFER_BULK, U16_TO_U8S_LE(CCID_PACKET_BYTES), 0, \
    7, TUSB_DESC_ENDPOINT, CCID_INTERRUPT, TUSB_XFER_INTERRUPT, U16_TO_U8S_LE(2), 16

bool usb_ccid_pending(void);
typedef struct {
    const uint8_t *input;
    uint8_t *output;
    bool *powered;
    bool malformed;
    int *abort_sequence;
    unsigned epoch;
} usb_ccid_frame;
bool usb_ccid_take(usb_ccid_frame *frame);
void usb_ccid_complete(const usb_ccid_frame *frame, size_t length);
void usb_ccid_service_time_extension(int64_t now);
bool usb_ccid_take_link_loss(void);
void usb_ccid_suspend(void);
void usb_ccid_resume(void);
