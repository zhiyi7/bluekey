#include "business_trace.h"
#include "protocol/fido_cbor.h"
#include "board_trace_scope.h"
#include "auth/private_session.h"
#include <string.h>

extern bool __real_steadkey_private_session_binding(const steadkey_private_link *, uint8_t [16]);
bool __wrap_steadkey_private_session_binding(const steadkey_private_link *link, uint8_t session[16])
{
    bool ok = __real_steadkey_private_session_binding(link, session);
    if (business_trace_active()) {
        business_value_event event = {.kind = BUSINESS_VALUE_SESSION_GATE, .input_value = link ? link->generation : 0,
            .output_value = link ? link->connection : 0, .success = ok};
        if (link) {
            event.input_length = sizeof(link->peer) + 1;
            event.input[0] = link->carrier;
            memcpy(event.input + 1, link->peer, sizeof(link->peer));
        }
        if (ok) {
            event.output_length = 16;
            memcpy(event.output, session, 16);
        }
        business_trace_record_value(&event);
    }
    return ok;
}

extern size_t __real_steadkey_fido_cbor_request(const uint8_t *, size_t, uint8_t [CTAP_LIMIT], const ctap_ui *);
size_t __wrap_steadkey_fido_cbor_request(const uint8_t *request, size_t length, uint8_t response[CTAP_LIMIT], const ctap_ui *ui)
{
    const bool owner = board_trace_enter(ui && ui->usb_fido ? "usb.ctap" : "ble.ctap", length);
    size_t result = __real_steadkey_fido_cbor_request(request, length, response, ui);
    if (business_trace_active()) {
        business_value_event event = {.kind = BUSINESS_VALUE_CTAP, .input_length = length,
            .output_length = result, .success = result != 0};
        if (length) memcpy(event.input, request, length < sizeof(event.input) ? length : sizeof(event.input));
        if (result) memcpy(event.output, response, result < sizeof(event.output) ? result : sizeof(event.output));
        business_trace_record_value(&event);
    }
    board_trace_leave(owner, result);
    return result;
}
