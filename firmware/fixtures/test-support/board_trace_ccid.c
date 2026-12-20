#include "board_trace_scope.h"
#include "usb_ccid.h"

extern void __real_usb_ccid_poll(void);
void __wrap_usb_ccid_poll(void)
{
    bool owner = usb_ccid_pending() && board_trace_enter("usb.ccid", 0);
    __real_usb_ccid_poll();
    board_trace_leave(owner, 0);
}
