#include "protocol/usb_ccid_service.h"
#include "usb_ccid.h"
#include "protocol/ccid_wire.h"
#include "protocol/ccid_dispatch.h"

_Static_assert((int)CCID_HEADER_BYTES == (int)CCID_USB_HEADER_BYTES, "CCID frame header length");

void usb_ccid_poll(void)
{
    if (usb_ccid_take_link_loss()) steadkey_ccid_link_lost();
    usb_ccid_frame frame;
    if (usb_ccid_take(&frame)) {
        size_t length = 0;
        if (*frame.abort_sequence < 0 && frame.input[0] != 0x72)
            length = steadkey_ccid_wire_reply(frame.input, frame.malformed, frame.powered,
                                             frame.output, CCID_MESSAGE_BYTES);
        /* A control request can also arrive during a nested touch wait. */
        if (*frame.abort_sequence >= 0 || frame.input[0] == 0x72)
            length = steadkey_ccid_abort_reply(frame.input, frame.malformed, *frame.powered,
                                               frame.abort_sequence, frame.output, CCID_MESSAGE_BYTES);
        usb_ccid_complete(&frame, length);
    }
    if (usb_ccid_take_link_loss()) steadkey_ccid_link_lost();
}
