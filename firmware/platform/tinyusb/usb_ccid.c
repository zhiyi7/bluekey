#include "usb_ccid.h"
#include "protocol/ccid_wire.h"
#include "device/usbd_pvt.h"
#include "transport/usb.h"
#include "mbedtls/platform_util.h"

#include <string.h>

static uint8_t receive_packet[CCID_PACKET_BYTES], input[CCID_MESSAGE_BYTES], output[CCID_MESSAGE_BYTES];
static uint8_t notification[] = {0x50, 0x03};
static uint8_t port;
static bool configured, powered, send_zlp, retry_out;
static int abort_sequence = -1;
static bluekey_ccid_ingress rx;
static bool frame_pending, pending_malformed, link_loss_pending;
static unsigned link_epoch;

bool usb_ccid_card_active(void)
{
    return configured && powered && abort_sequence < 0;
}

bool usb_ccid_pending(void)
{
    return frame_pending || link_loss_pending || retry_out;
}

static void power_off(void)
{
    powered = false;
    link_loss_pending = true;
}

static bool arm_out(void)
{
    retry_out = !usb_endpoint_transfer(port, CCID_OUT, receive_packet, sizeof(receive_packet));
    return true; /* A failed submission will be retried by the worker. */
}

static void reset(uint8_t rhport)
{
    (void)rhport;
    configured = send_zlp = retry_out = false;
    abort_sequence = -1;
    frame_pending = false;
    ++link_epoch;
    power_off();
    rx = (bluekey_ccid_ingress){0};
    mbedtls_platform_zeroize(input, sizeof(input));
    mbedtls_platform_zeroize(output, sizeof(output));
    mbedtls_platform_zeroize(receive_packet, sizeof(receive_packet));
}

static void init(void) { reset(0); }

static void notify_slot(void)
{
    if (configured && usb_endpoint_ready(port, CCID_INTERRUPT))
        usb_endpoint_transfer(port, CCID_INTERRUPT, notification, sizeof(notification));
}

void usb_ccid_suspend(void) { abort_sequence = -1; power_off(); }
void usb_ccid_resume(void) { notify_slot(); }

static uint16_t open_interface(uint8_t rhport, const tusb_desc_interface_t *interface, uint16_t available)
{
    if (available < CCID_DESCRIPTOR_BYTES || interface->bInterfaceClass != TUSB_CLASS_SMART_CARD ||
        interface->bInterfaceNumber != CCID_INTERFACE || interface->bNumEndpoints != 3) return 0;
    const uint8_t *descriptor = (const uint8_t *)interface + sizeof(*interface);
    if (descriptor[0] != CCID_FUNCTIONAL_DESCRIPTOR_BYTES || descriptor[1] != 0x21) return 0;
    descriptor += CCID_FUNCTIONAL_DESCRIPTOR_BYTES;
    const uint8_t endpoints[] = {CCID_OUT, CCID_IN, CCID_INTERRUPT};
    for (size_t i = 0; i < sizeof(endpoints); i++, descriptor += 7) {
        if (descriptor[0] != 7 || descriptor[1] != TUSB_DESC_ENDPOINT || descriptor[2] != endpoints[i] ||
            !usb_endpoint_open(rhport, descriptor)) return 0;
    }
    port = rhport;
    configured = true;
    notify_slot();
    return arm_out() ? CCID_DESCRIPTOR_BYTES : 0;
}

static bool control(uint8_t rhport, uint8_t stage, const tusb_control_request_t *request)
{
    /* USB CCID 1.1 §5.3.1: ABORT (bRequest = 0x01) */
    if (request->bmRequestType_bit.type == TUSB_REQ_TYPE_CLASS &&
        request->bmRequestType_bit.recipient == TUSB_REQ_RCPT_INTERFACE &&
        request->bRequest == 0x01) {
        if (stage == CONTROL_STAGE_SETUP) {
            if (request->bmRequestType != 0x21 || request->wIndex != CCID_INTERFACE ||
                request->wLength || (request->wValue & 0xffu)) return false;
            if (!tud_control_status(rhport, request)) return false;
            abort_sequence = request->wValue >> 8;
            link_loss_pending = true; /* Revoke grants and discard APDU continuations under the gate. */
            return true;
        }
        return true;
    }
    return false;
}

static bool queue_frame(bool malformed)
{
    /* TinyUSB callbacks only assemble; the composition loop owns dispatch. */
    frame_pending = true;
    pending_malformed = malformed;
    return true;
}

bool usb_ccid_take_link_loss(void)
{
    const bool pending = link_loss_pending;
    link_loss_pending = false;
    return pending;
}

bool usb_ccid_take(usb_ccid_frame *frame)
{
    if (configured && retry_out && usb_endpoint_ready(port, CCID_OUT)) arm_out();
    if (!frame_pending) return false;
    frame_pending = false;
    rx.discard = false;
    *frame = (usb_ccid_frame){.input = input, .output = output, .powered = &powered,
        .malformed = pending_malformed, .abort_sequence = &abort_sequence, .epoch = link_epoch};
    return true;
}

void usb_ccid_complete(const usb_ccid_frame *frame, size_t length)
{
    if (!configured || frame->epoch != link_epoch) {
        if (!configured || !frame_pending) mbedtls_platform_zeroize(output, sizeof(output));
        return;
    }
    mbedtls_platform_zeroize(input, rx.used);
    rx = (bluekey_ccid_ingress){0};
    if (length && length <= sizeof(output)) {
        send_zlp = length % CCID_PACKET_BYTES == 0;
        if (usb_endpoint_transfer(port, CCID_IN, output, length)) return;
    }
    send_zlp = false;
    mbedtls_platform_zeroize(output, sizeof(output));
    (void)arm_out();
}

static bool transfer(uint8_t rhport, uint8_t endpoint, xfer_result_t result, uint32_t size)
{
    (void)rhport;
    if (endpoint == CCID_INTERRUPT) return true;
    if (endpoint == CCID_IN) {
        if (result == XFER_RESULT_SUCCESS && send_zlp) {
            send_zlp = false;
            if (usb_endpoint_transfer(port, CCID_IN, NULL, 0)) return true;
        }
        send_zlp = false;
        mbedtls_platform_zeroize(output, sizeof(output));
        return arm_out();
    }
    if (endpoint != CCID_OUT) return false;
    const bluekey_ccid_frame_result frame = bluekey_ccid_accept_packet(&rx, input, sizeof(input),
        receive_packet, size, sizeof(receive_packet), result == XFER_RESULT_SUCCESS);
    mbedtls_platform_zeroize(receive_packet, sizeof(receive_packet));
    return frame == BLUEKEY_CCID_MORE ? arm_out() : queue_frame(frame == BLUEKEY_CCID_MALFORMED);
}

usbd_class_driver_t const *usbd_app_driver_get_cb(uint8_t *count)
{
    static const usbd_class_driver_t driver = {
        .name = "CCID", .init = init, .reset = reset,
        .open = open_interface, .control_xfer_cb = control, .xfer_cb = transfer
    };
    *count = 1;
    return &driver;
}
