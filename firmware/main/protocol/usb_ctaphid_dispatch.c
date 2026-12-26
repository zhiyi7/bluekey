#include "protocol/usb_ctaphid_dispatch.h"
#include "auth/usb_fido_access.h"
#include "steadkey_errors.h"
#include "protocol/steadkey_status.h"
#include "hal/platform_runtime.h"
#include "protocol/fido_cbor.h"
#include "protocol/usb_device.h"
#ifdef STEADKEY_USB_U2F
#include "protocol/u2f_dispatch.h"
#endif
#include <string.h>

enum { DEVICE_INFO = 0xc2, WRITE_CONFIG = 0xc3, ENTER_BOOTSEL = 0xd0 };
static uint8_t response[CTAP_LIMIT];

static void device_info(uint32_t cid, const uint8_t *payload, size_t length)
{
    const usb_mgmt_wire_result wire = usb_mgmt_decode_device_info(payload, length);
    if (wire != STEADKEY_OK)
        return usb_hid_link_send_error(cid, wire == STEADKEY_ERR_USB_MGMT_PAYLOAD_LENGTH ? STEADKEY_FIDO_TRANSPORT_ERR_INVALID_LENGTH : STEADKEY_FIDO_TRANSPORT_ERR_INVALID_COMMAND);
    uint8_t info[USB_DEVICE_INFO_BYTES];
    size_t n = usb_device_get_info(info);
    usb_hid_link_send(cid, DEVICE_INFO, info, n);
}

void steadkey_usb_ctaphid_send_init(const usb_hid_link_event *event)
{
    uint8_t reply[USB_HID_INIT_REPLY_BYTES] = {[12] = 2, [13] = 5, [14] = 8};
    memcpy(reply, event->init_nonce, sizeof(event->init_nonce));
    usb_ctaphid_encode_channel(reply + 8, event->allocated_cid);
    uint8_t caps = 0x01; /* WINK */
    const uint16_t apps = usb_fido_advertised_apps();
    if (apps & 0x0200) caps |= 0x04; /* CBOR */
    if (!(apps & 0x0002)) caps |= 0x08; /* NMSG */
    reply[16] = caps;
    usb_hid_link_send(event->cid, USB_HID_INIT, reply, sizeof(reply));
}

bool steadkey_usb_ctaphid_device_info_ready(void)
{
    return usb_fido_device_info_ready();
}

bool steadkey_usb_ctaphid_can_run_early(const usb_hid_message *message)
{
    return message->command == USB_HID_PING || message->command == USB_HID_WINK ||
           (message->command == DEVICE_INFO && steadkey_usb_ctaphid_device_info_ready()) || message->command == ENTER_BOOTSEL;
}

void steadkey_usb_ctaphid_dispatch(const usb_hid_message *message, bool have_gate, const char *bootloader_request)
{
    const uint32_t cid = message->cid;
    const uint8_t command = message->command;
    const size_t length = message->length;
    const uint8_t *payload = message->payload;
    switch (command) {
        case USB_HID_PING: usb_hid_link_reply_ping(message); break;
        case USB_HID_LOCK:
            if (length != 1) { usb_hid_link_send_error(cid, STEADKEY_FIDO_TRANSPORT_ERR_INVALID_LENGTH); break; }
            if (payload[0] > 10) { usb_hid_link_send_error(cid, STEADKEY_FIDO_TRANSPORT_ERR_INVALID_PARAMETER); break; }
            if (!usb_hid_link_lock(cid, payload[0], platform_time_us())) {
                usb_hid_link_send_error(cid, STEADKEY_FIDO_TRANSPORT_ERR_CHANNEL_BUSY);
                break;
            }
            usb_hid_link_send(cid, USB_HID_LOCK, NULL, 0);
            break;
        case USB_HID_MSG:
#ifdef STEADKEY_USB_U2F
            if (!have_gate) { usb_hid_link_send_error(cid, STEADKEY_FIDO_TRANSPORT_ERR_CHANNEL_BUSY); break; }
            if (!usb_fido_u2f_request_admitted())
                return usb_hid_link_send_error(cid, STEADKEY_FIDO_TRANSPORT_ERR_INVALID_COMMAND);
            if (usb_hid_link_slot(cid) < 0) return usb_hid_link_send_error(cid, STEADKEY_FIDO_TRANSPORT_ERR_INVALID_CHANNEL);
            {
                size_t size = usb_u2f_apdu(cid, payload, length, response, sizeof(response));
                const bool reset_pending = steadkey_usb_fido_link_reset_pending();
                if (size && !reset_pending) usb_hid_link_send(cid, USB_HID_MSG, response, size);
                else if (!reset_pending) usb_hid_link_send_error(cid, STEADKEY_FIDO_TRANSPORT_ERR_OTHER);
                memset(response, 0, sizeof(response));
            }
#else
            usb_hid_link_send_error(cid, STEADKEY_FIDO_TRANSPORT_ERR_INVALID_COMMAND);
#endif
            break;
        case USB_HID_WINK:
            if (!usb_hid_link_accept_wink(message)) break;
            if (have_gate) steadkey_usb_fido_wink();
            usb_hid_link_send(cid, USB_HID_WINK, NULL, 0);
            break;
        case DEVICE_INFO:
            if (!have_gate && !steadkey_usb_ctaphid_device_info_ready()) { usb_hid_link_send_error(cid, STEADKEY_FIDO_TRANSPORT_ERR_CHANNEL_BUSY); break; }
            device_info(cid, payload, length);
            break;
        case WRITE_CONFIG:
#ifdef STEADKEY_USB_CCID
            if (!have_gate) { usb_hid_link_send_error(cid, STEADKEY_FIDO_TRANSPORT_ERR_CHANNEL_BUSY); break; }
            {
                const uint16_t sw = usb_device_write_config(payload, length);
                if (sw == STEADKEY_APDU_SW_OK) usb_hid_link_send(cid, WRITE_CONFIG, NULL, 0);
                else if (sw == STEADKEY_APDU_SW_STORAGE_UNAVAILABLE)
                    usb_hid_link_send_error(cid, STEADKEY_FIDO_TRANSPORT_ERR_OTHER);
                else usb_hid_link_send_error(cid, STEADKEY_FIDO_TRANSPORT_ERR_INVALID_LENGTH);
            }
#else
            usb_hid_link_send_error(cid, STEADKEY_FIDO_TRANSPORT_ERR_INVALID_COMMAND);
#endif
            break;
        case ENTER_BOOTSEL: {
            const usb_mgmt_wire_result wire = usb_mgmt_decode_bootloader(
                bootloader_request, payload, length);
            if (wire != STEADKEY_OK)
                return usb_hid_link_send_error(cid, wire == STEADKEY_ERR_USB_MGMT_PAYLOAD_LENGTH ? STEADKEY_FIDO_TRANSPORT_ERR_INVALID_LENGTH : STEADKEY_FIDO_TRANSPORT_ERR_INVALID_COMMAND);
            if (!usb_management_enter_bootloader()) return usb_hid_link_send_error(cid, STEADKEY_FIDO_TRANSPORT_ERR_CHANNEL_BUSY);
            usb_hid_link_send(cid, ENTER_BOOTSEL, NULL, 0);
            break;
        }
        case USB_HID_CBOR: {
            if (!have_gate) { usb_hid_link_send_error(cid, STEADKEY_FIDO_TRANSPORT_ERR_CHANNEL_BUSY); break; }
            if (steadkey_usb_interaction_busy()) return usb_hid_link_send_error(cid, STEADKEY_FIDO_TRANSPORT_ERR_CHANNEL_BUSY);
            if (!usb_fido_cbor_admitted()) return usb_hid_link_send_error(cid, STEADKEY_FIDO_TRANSPORT_ERR_INVALID_COMMAND);
            const int slot = usb_hid_link_slot(cid);
            if (slot < 0) return usb_hid_link_send_error(cid, STEADKEY_FIDO_TRANSPORT_ERR_INVALID_CHANNEL);
            usb_hid_link_begin(cid, platform_time_us());
            const ctap_ui ui = steadkey_usb_fido_context(slot, CTAP_LIMIT);
            size_t size = steadkey_fido_cbor_request(payload, length, response, &ui);
            if (!steadkey_usb_fido_link_reset_pending() && !usb_hid_link_resynchronized()) usb_hid_link_send(cid, USB_HID_CBOR, response, size);
            memset(response, 0, sizeof(response));
            usb_hid_link_end();
            break;
        }
        default: usb_hid_link_send_error(cid, STEADKEY_FIDO_TRANSPORT_ERR_INVALID_COMMAND); break;
    }
}
