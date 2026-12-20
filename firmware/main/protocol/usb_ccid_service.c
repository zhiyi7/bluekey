#include "protocol/usb_ccid_service.h"
#include "usb_ccid.h"
#include "protocol/ccid_wire.h"
#include "protocol/ccid_dispatch.h"

_Static_assert((int)CCID_HEADER_BYTES == (int)CCID_USB_HEADER_BYTES, "CCID frame header length");

void usb_ccid_poll(void)
{
    if (usb_ccid_take_link_loss()) bluekey_ccid_link_lost();
    usb_ccid_frame frame;
    if (usb_ccid_take(&frame)) {
        const size_t length = bluekey_ccid_wire_reply(frame.input, frame.malformed, frame.powered,
                                                    frame.output, CCID_MESSAGE_BYTES);
        usb_ccid_complete(&frame, length);
    }
    if (usb_ccid_take_link_loss()) bluekey_ccid_link_lost();
}
