#include "usb_ccid.h"
#include "protocol/usb_ccid_service.h"
#include "protocol/ccid_wire.h"
#include "device/usbd_pvt.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static const uint8_t descriptors[] = { STEADKEY_CCID_DESCRIPTOR };
static const usbd_class_driver_t *driver;
static uint8_t *receive;
static uint8_t reply[CCID_MESSAGE_BYTES];
static uint16_t reply_length;
static unsigned interrupt_count;
static bool fail_next_ccid_in, fail_next_out;

#ifdef STEADKEY_USB_PIV
#include "protocol/piv_apdu.h"
#include "protocol/usb_device.h"
#include "usecase/settings.h"

uint16_t steadkey_settings_usb_enabled_apps(void) { return 0x0010; }
size_t usb_device_get_info(uint8_t output[USB_DEVICE_INFO_BYTES]) { return 0; }
uint16_t usb_device_write_config(const uint8_t *data, size_t length) { return 0x6a80; }
void usb_ccid_piv_reset(void) {}
bool usb_ccid_piv_matches(const uint8_t *data, size_t length) { return length == 1 && data[0] == 1; }
size_t usb_ccid_piv_apdu(const smartcard_apdu *req, uint8_t *out, size_t capacity)
{
    assert(capacity >= 2);
    if (req->command != 0xa4) {
        assert(req->command == 0xdb && req->p1 == 0x3f && req->p2 == 0xff);
        assert(req->length == 2565 || req->length == 2566);
        assert(!memcmp(req->data, "\x5c\x03\x5f\xc1\x01\x53", 6));
        assert(req->data[req->length - 1] == 0xab);
    }
    out[0] = 0x90;
    out[1] = 0;
    return 2;
}
#endif

bool tud_control_status(uint8_t rhport, const tusb_control_request_t *request)
{
    assert(!rhport && request->bRequest == 1);
    return true;
}

void mbedtls_platform_zeroize(void *data, size_t size) { memset(data, 0, size); }

bool usb_endpoint_open(uint8_t port, const uint8_t *descriptor)
{
    const tusb_desc_endpoint_t *endpoint = (const tusb_desc_endpoint_t *)descriptor;
    return port == 0 && (endpoint->bEndpointAddress == CCID_OUT || endpoint->bEndpointAddress == CCID_IN ||
                         endpoint->bEndpointAddress == CCID_INTERRUPT);
}

bool usbd_edpt_busy(uint8_t port, uint8_t endpoint) { (void)port; (void)endpoint; return false; }
bool usbd_edpt_stalled(uint8_t port, uint8_t endpoint) { (void)port; (void)endpoint; return false; }

bool usb_endpoint_transfer(uint8_t port, uint8_t endpoint, uint8_t *data, uint16_t length)
{
    assert(port == 0);
    switch (endpoint) {
        case CCID_OUT:
            assert(length == CCID_PACKET_BYTES && !receive);
            if (fail_next_out) { fail_next_out = false; return false; }
            receive = data;
            return true;
        case CCID_IN:
            if (fail_next_ccid_in) {
                fail_next_ccid_in = false;
                return false;
            }
            assert(length <= sizeof(reply));
            if (length) memcpy(reply, data, length);
            reply_length = length;
            return true;
        case CCID_INTERRUPT:
            assert(length == 2 && data[0] == 0x50 && data[1] == 3);
            interrupt_count++;
            return true;
        default: return false;
    }
}

bool usb_endpoint_ready(uint8_t port, uint8_t endpoint)
{ return !usbd_edpt_busy(port, endpoint) && !usbd_edpt_stalled(port, endpoint); }

static void deliver(const uint8_t *message, size_t length)
{
    reply_length = 0;
    while (length) {
        const size_t size = length > CCID_PACKET_BYTES ? CCID_PACKET_BYTES : length;
        assert(receive);
        memcpy(receive, message, size);
        receive = NULL;
        assert(driver->xfer_cb(0, CCID_OUT, XFER_RESULT_SUCCESS, size));
        length -= size;
        message += size;
    }
    assert(reply_length == 0);
}

static void send(const uint8_t *message, size_t length)
{
    deliver(message, length);
    usb_ccid_poll();
}

static void expect(uint8_t type, uint8_t sequence, uint8_t status, uint8_t error, const uint8_t *payload, size_t size)
{
    assert(!usb_ccid_pending() && !receive);
    if (reply_length != CCID_USB_HEADER_BYTES + size)
        fprintf(stderr, "CCID seq %u expected %zu bytes, got %u (status %02x error %02x)\n",
                sequence, CCID_USB_HEADER_BYTES + size, reply_length, reply[7], reply[8]);
    assert(reply_length == CCID_USB_HEADER_BYTES + size && reply[0] == type && reply[1] == size);
    assert(reply[6] == sequence && reply[7] == status && reply[8] == error);
    assert(size == 0 || !memcmp(reply + CCID_USB_HEADER_BYTES, payload, size));
    assert(driver->xfer_cb(0, CCID_IN, XFER_RESULT_SUCCESS, reply_length));
}

int main(void)
{
    uint8_t count = 0;
    driver = usbd_app_driver_get_cb(&count);
    assert(count == 1 && sizeof(descriptors) == CCID_DESCRIPTOR_BYTES);
    driver->init();
    assert(driver->open(0, (const tusb_desc_interface_t *)descriptors, sizeof(descriptors)) == sizeof(descriptors));
    assert(interrupt_count == 1);
    uint8_t status[10] = {0x65, 0, 0, 0, 0, 0, 1};
    send(status, sizeof(status));
    expect(0x81, 1, 1, 0, NULL, 0);
    status[5] = 1;
    send(status, sizeof(status));
    expect(0x81, 1, 0x42, 5, NULL, 0);
    uint8_t power[10] = {0x62, 0, 0, 0, 0, 0, 2};
#ifdef STEADKEY_USB_PIV
    const uint8_t atr[] = {0x3b, 0xf0, 0x11, 0, 0, 0x01, 0xe0};
#else
    const uint8_t atr[] = {0x3b, 0x80, 0x01, 0x81};
#endif
    send(power, sizeof(power));
    expect(0x80, 2, 0, 0, atr, sizeof(atr));
#ifdef STEADKEY_USB_PIV
    // dwMaxCCIDMessageLength includes the ten-byte CCID header.
    const uint8_t *limit = descriptors + 9 + 44;
    assert((limit[0] | limit[1] << 8) == CCID_MESSAGE_BYTES && !limit[2] && !limit[3]);
    const uint8_t select[] = {0x6f, 6, 0, 0, 0, 0, 7, 0, 0, 0, 0, 0xa4, 4, 0, 1, 1};
    const uint8_t ok[] = {0x90, 0};
    send(select, sizeof(select));
    expect(0x80, 7, 0, 0, ok, sizeof(ok));
    // Both object sizes must reach the applet. PIV enforces the object limit.
    uint8_t put[10 + 7 + 2566] = {0x6f, 0x0c, 0x0a, 0, 0, 0, 8, 0, 0, 0,
        0, 0xdb, 0x3f, 0xff, 0, 0x0a, 5, 0x5c, 3, 0x5f, 0xc1, 1, 0x53};
    put[sizeof(put) - 2] = 0xab;
    send(put, sizeof(put) - 1);
    expect(0x80, 8, 0, 0, ok, sizeof(ok));
    put[1]++;
    put[16]++;
    put[sizeof(put) - 1] = 0xab;
    send(put, sizeof(put));
    expect(0x80, 8, 0, 0, ok, sizeof(ok));
#endif
    uint8_t params[] = {0x61, 7, 0, 0, 0, 0, 9, 1, 0, 0, 0x11, 0x10, 0, 0x4d, 0, 0x20, 0};
    send(params, sizeof(params));
    expect(0x82, 9, 0, 0, params + 10, 7);
    params[7] = 0;
    send(params, sizeof(params));
    expect(0x82, 9, 0x40, 7, NULL, 0);
    params[1] = 0;
    send(params, 10);
    expect(0x82, 9, 0x40, 1, NULL, 0);
    const tusb_control_request_t abort_req = {.bmRequestType = 0x21, .bRequest = 1,
        .wIndex = CCID_INTERFACE, .wValue = 0x3400};
    deliver(power, sizeof(power));
    assert(driver->control_xfer_cb(0, CONTROL_STAGE_SETUP, &abort_req));
    usb_ccid_poll();
    expect(0x80, 2, 0x40, 0xff, NULL, 0);
    uint8_t cancel[10] = {0x72, 0, 0, 0, 0, 0, 0x33};
    send(cancel, sizeof(cancel));
    expect(0x81, 0x33, 0x40, 0xff, NULL, 0);
    cancel[6]++;
    send(cancel, sizeof(cancel));
    fail_next_out = true;
    expect(0x81, 0x34, 0, 0, NULL, 0);
    assert(usb_ccid_pending() && !receive);
    usb_ccid_poll();
    assert(receive && !usb_ccid_pending());
    uint8_t selection[79] = {0x6f, 69, 0, 0, 0, 0, 3, 0, 0, 0, 0, 0xa4, 4, 0, 64};
    const uint8_t unknown[] = {0x6a, 0x82};
    send(selection, sizeof(selection));
    expect(0x80, 3, 0, 0, unknown, sizeof(unknown));
    fail_next_ccid_in = true;
    selection[6] = 4;
    send(selection, sizeof(selection));
    assert(!fail_next_ccid_in && receive != NULL);
    selection[6] = 5;
    send(selection, sizeof(selection));
    expect(0x80, 5, 0, 0, unknown, sizeof(unknown));
    selection[6] = 3;
    selection[1] = 6;
    selection[2] = 1;
    send(selection, sizeof(selection));
    expect(0x80, 3, 0x40, 1, NULL, 0);
    usb_ccid_suspend();
    usb_ccid_resume();
    assert(interrupt_count == 2);
    selection[1] = 69;
    selection[2] = 0;
    send(selection, sizeof(selection));
    expect(0x80, 3, 0x41, 0xfe, NULL, 0);
    deliver(status, sizeof(status)); /* Complete frame is queued, but not interpreted. */
    assert(usb_ccid_pending());
    receive = NULL;
    driver->reset(0);
    usb_ccid_poll();
    assert(!reply_length && !usb_ccid_pending());
    assert(driver->open(0, (const tusb_desc_interface_t *)descriptors, sizeof(descriptors)) == sizeof(descriptors));
    status[5] = 0;
    send(status, sizeof(status));
    expect(0x81, 1, 1, 0, NULL, 0);

    /* TIME_EXTENSION during a slow XFR_BLOCK touch wait, including deferred completion and ABORT. */
    send(power, sizeof(power));
    expect(0x80, 2, 0, 0, atr, sizeof(atr));
    uint8_t slow_xfr[14] = {0x6f, 4, 0, 0, 0, 0, 0x0b, 0, 0, 0, 0, 0x87, 0, 0};
    deliver(slow_xfr, sizeof(slow_xfr));
    usb_ccid_frame frame;
    assert(usb_ccid_take(&frame));
    reply_length = 0;
    usb_ccid_service_time_extension(1000);
    assert(reply_length == 0);
    usb_ccid_service_time_extension(500999);
    assert(reply_length == 0);
    usb_ccid_service_time_extension(501000);
    assert(reply_length == CCID_USB_HEADER_BYTES && reply[0] == 0x80 && reply[1] == 0 &&
           reply[5] == 0 && reply[6] == 0x0b && reply[7] == 0x80 && reply[8] == 0x01);
    /* A second tick while extension is still on the wire must not double-submit. */
    reply_length = 0;
    usb_ccid_service_time_extension(1200000);
    assert(reply_length == 0);
    /* Finishing the extension during an active command must NOT re-arm CCID_OUT yet. */
    assert(driver->xfer_cb(0, CCID_IN, XFER_RESULT_SUCCESS, CCID_USB_HEADER_BYTES));
    assert(!receive);
    /* Second extension fires after interval, and completion during flight is deferred cleanly. */
    usb_ccid_service_time_extension(1200000);
    assert(reply_length == CCID_USB_HEADER_BYTES && reply[7] == 0x80 && reply[8] == 0x01);
    frame.output[0] = 0x80; frame.output[1] = 2; frame.output[6] = 0x0b;
    frame.output[10] = 0x69; frame.output[11] = 0x82;
    usb_ccid_complete(&frame, 12);
    assert(reply_length == CCID_USB_HEADER_BYTES); /* Still waiting on extension IN completion. */
    reply_length = 0;
    assert(driver->xfer_cb(0, CCID_IN, XFER_RESULT_SUCCESS, CCID_USB_HEADER_BYTES));
    assert(reply_length == 12 && reply[10] == 0x69 && reply[11] == 0x82 && !receive);
    assert(driver->xfer_cb(0, CCID_IN, XFER_RESULT_SUCCESS, 12));
    assert(receive != NULL);

    /* Non-XFR_BLOCK commands must never emit TIME_EXTENSION. */
    deliver(status, sizeof(status));
    assert(usb_ccid_take(&frame));
    reply_length = 0;
    usb_ccid_service_time_extension(1000);
    usb_ccid_service_time_extension(2000000);
    assert(reply_length == 0);
    usb_ccid_complete(&frame, 0);

    /* ABORT during an in-flight TIME_EXTENSION still completes cleanly and recovers on 0x72. */
    slow_xfr[6] = 0x0c;
    deliver(slow_xfr, sizeof(slow_xfr));
    assert(usb_ccid_take(&frame));
    reply_length = 0;
    usb_ccid_service_time_extension(3000000);
    usb_ccid_service_time_extension(3500000);
    assert(reply_length == CCID_USB_HEADER_BYTES && reply[6] == 0x0c && reply[7] == 0x80);
    const tusb_control_request_t abort_wtx = {.bmRequestType = 0x21, .bRequest = 1,
        .wIndex = CCID_INTERFACE, .wValue = 0x4500};
    assert(driver->control_xfer_cb(0, CONTROL_STAGE_SETUP, &abort_wtx));
    assert(!usb_ccid_card_active());
    usb_ccid_complete(&frame, steadkey_ccid_abort_reply(frame.input, false, *frame.powered,
                                                       frame.abort_sequence, frame.output, CCID_MESSAGE_BYTES));
    reply_length = 0;
    assert(driver->xfer_cb(0, CCID_IN, XFER_RESULT_SUCCESS, CCID_USB_HEADER_BYTES));
    assert(usb_ccid_take_link_loss());
    expect(0x80, 0x0c, 0x40, 0xff, NULL, 0);
    cancel[6] = 0x45;
    send(cancel, sizeof(cancel));
    expect(0x81, 0x45, 0x00, 0x00, NULL, 0);

    puts("PASS CCID descriptor, slot, power, fragmented APDU, malformed length, TIME_EXTENSION, abort and suspend/reset host fixture");
}
