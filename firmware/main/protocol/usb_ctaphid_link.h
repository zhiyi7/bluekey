#pragma once
#include "protocol/usb_ctaphid.h"

enum {
    USB_HID_PING = 0x81, USB_HID_MSG = 0x83, USB_HID_LOCK = 0x84, USB_HID_INIT = 0x86, USB_HID_WINK = 0x88,
    USB_HID_CBOR = 0x90, USB_HID_CANCEL = 0x91, USB_HID_KEEPALIVE = 0xbb, USB_HID_ERROR = 0xbf,
    USB_HID_CHANNEL_COUNT = 8, USB_HID_INIT_REPLY_BYTES = 17
};
typedef enum {
    USB_HID_REPORT_CONSUMED, USB_HID_CHANNEL_OPENED, USB_HID_CHANNEL_CANCELLED
} usb_hid_link_event_kind;
typedef struct {
    usb_hid_link_event_kind kind;
    uint32_t cid, replaced_cid;
    int slot;
    uint8_t cancelled_command;
    uint32_t allocated_cid;
    uint8_t init_nonce[8];
} usb_hid_link_event;

typedef struct {
    uint32_t cid;
    uint8_t command;
    size_t length;
    const uint8_t *payload;
} usb_hid_message;

/* One serialized USB worker owns the queue, assembler and operation state.
 * The application holds per-slot authorization separately. */
void usb_hid_link_enqueue(const uint8_t report[USB_CTAPHID_REPORT_BYTES], unsigned epoch);
bool usb_hid_link_next(int64_t now, uint8_t bounded_command, size_t command_limit, usb_hid_link_event *event);
void usb_hid_link_reset(unsigned epoch);
int usb_hid_link_slot(uint32_t cid);

bool usb_hid_link_peek(usb_hid_message *message);
bool usb_hid_link_take(usb_hid_message *message);
void usb_hid_link_release(const usb_hid_message *message);
bool usb_hid_link_idle(void);

void usb_hid_link_begin(uint32_t cid, int64_t now);
void usb_hid_link_end(void);
void usb_hid_link_touch_wait(bool waiting);
bool usb_hid_link_cancelled(void);
bool usb_hid_link_resynchronized(void);
void usb_hid_link_expire_input(int64_t now);
bool usb_hid_link_keepalive_due(int64_t now);
void usb_hid_link_active_keepalive(int64_t now);
void usb_hid_link_pending_keepalive(int64_t now, uint8_t keepalive_command);
bool usb_hid_link_lock(uint32_t cid, uint8_t seconds, int64_t now);

void usb_hid_link_send(uint32_t cid, uint8_t command, const uint8_t *data, size_t size);
void usb_hid_link_send_error(uint32_t cid, uint8_t error);
void usb_hid_link_reply_ping(const usb_hid_message *message);
bool usb_hid_link_accept_wink(const usb_hid_message *message);
