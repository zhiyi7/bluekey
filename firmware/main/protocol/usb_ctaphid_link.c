#include "protocol/usb_ctaphid_link.h"
#include "transport/usb.h"
#include "protocol/steadkey_status.h"
#include <string.h>

enum { REPORT_QUEUE = 48, KEEP_PROCESSING = 1, KEEP_TOUCH = 2 };
#define BROADCAST UINT32_MAX

static struct { uint32_t id; int64_t used; } slots[USB_HID_CHANNEL_COUNT];
static uint32_t next_cid;
static uint8_t reports[REPORT_QUEUE][USB_CTAPHID_REPORT_BYTES];
static unsigned report_epochs[REPORT_QUEUE], head, tail;
static usb_ctaphid_rx input;
static struct {
    uint32_t cid;
    bool cancelled, resynchronized, waiting;
    int64_t keepalive_at;
} operation;
static int64_t pending_keepalive_at;
static uint32_t lock_cid;
static int64_t lock_until;

void usb_hid_link_send(uint32_t cid, uint8_t command, const uint8_t *data, size_t size)
{
    if (size > USB_CTAPHID_MAX_BYTES) return;
    usb_ctaphid_tx tx = {0};
    do {
        uint8_t report[USB_CTAPHID_REPORT_BYTES];
        usb_ctaphid_encode(&tx, cid, command, data, size, report);
        if (command == USB_HID_KEEPALIVE) {
            /* A busy endpoint can skip one periodic update without delaying touch sampling. */
            usb_hid_try_send(0, 0, report, sizeof(report));
            return;
        }
        if (!usb_hid_send(0, 0, report, sizeof(report), 150000)) return;
    } while (tx.offset < size);
}

void usb_hid_link_send_error(uint32_t cid, uint8_t error) { usb_hid_link_send(cid, USB_HID_ERROR, &error, 1); }

void usb_hid_link_reply_ping(const usb_hid_message *message)
{
    usb_hid_link_send(message->cid, USB_HID_PING, message->payload, message->length);
}

bool usb_hid_link_accept_wink(const usb_hid_message *message)
{
    if (!message->length) return true;
    usb_hid_link_send_error(message->cid, STEADKEY_FIDO_TRANSPORT_ERR_INVALID_LENGTH);
    return false;
}

int usb_hid_link_slot(uint32_t cid)
{
    if (!cid || cid == BROADCAST) return -1;
    for (unsigned i = 0; i < USB_HID_CHANNEL_COUNT; i++)
        if (slots[i].id == cid) return (int)i;
    return -1;
}

static int choose_slot(void)
{
    int selected = -1;
    for (unsigned i = 0; i < USB_HID_CHANNEL_COUNT; ++i) {
        if (slots[i].id && (slots[i].id == input.cid || slots[i].id == operation.cid || slots[i].id == lock_cid)) continue;
        if (!slots[i].id) return (int)i;
        if (selected < 0 || slots[selected].used > slots[i].used) selected = (int)i;
    }
    return selected;
}

static void initialize(const usb_ctaphid_frame *frame, int slot, int64_t now, usb_hid_link_event *event)
{
    const uint32_t cid = frame->cid;
    if (cid != BROADCAST && slot < 0) return usb_hid_link_send_error(cid, STEADKEY_FIDO_TRANSPORT_ERR_INVALID_CHANNEL);
    if (frame->length != 8) return usb_hid_link_send_error(cid, STEADKEY_FIDO_TRANSPORT_ERR_INVALID_LENGTH);
    if (slot < 0) {
        slot = choose_slot();
        if (slot < 0) return usb_hid_link_send_error(cid, STEADKEY_FIDO_TRANSPORT_ERR_OTHER);
        event->replaced_cid = slots[slot].id;
        // CIDs are public routing identifiers and do not draw from the cryptographic RNG.
        do {
            if (++next_cid == BROADCAST) next_cid = 1;
        } while (usb_hid_link_slot(next_cid) >= 0);
        slots[slot].id = next_cid;
    } else {
        event->replaced_cid = cid;
    }
    if (input.cid == cid) {
        memset(input.data, 0, input.used);
        input.cid = 0;
        pending_keepalive_at = 0;
    }
    if (operation.cid == cid) operation.resynchronized = true;
    slots[slot].used = now;
    event->kind = USB_HID_CHANNEL_OPENED;
    event->cid = cid;
    event->slot = slot;
    event->allocated_cid = slots[slot].id;
    memcpy(event->init_nonce, frame->payload, sizeof(event->init_nonce));
}

static bool input_ready(void) { return input.cid && input.used == input.length; }

static void receive_report(const uint8_t report[USB_CTAPHID_REPORT_BYTES], int64_t now,
                           uint8_t bounded_command, size_t command_limit, usb_hid_link_event *event)
{
    const usb_ctaphid_frame frame = usb_ctaphid_decode(report);
    const uint32_t cid = frame.cid;
    const int slot = usb_hid_link_slot(cid);
    const uint8_t command = frame.command;
    if (command == USB_HID_INIT) {
        initialize(&frame, slot, now, event);
        return;
    }
    if (slot < 0) return usb_hid_link_send_error(cid, STEADKEY_FIDO_TRANSPORT_ERR_INVALID_CHANNEL);
    slots[slot].used = now;
    if (command == USB_HID_CANCEL) {
        if (frame.length) return usb_hid_link_send_error(cid, STEADKEY_FIDO_TRANSPORT_ERR_INVALID_LENGTH);
        if (operation.cid == cid) operation.cancelled = true;
        else if (input.cid == cid) {
            if (input_ready()) event->cancelled_command = input.command;
            memset(input.data, 0, input.used);
            input.cid = 0;
            pending_keepalive_at = 0;
        }
        event->kind = USB_HID_CHANNEL_CANCELLED;
        event->cid = cid;
        return;
    }
    if (lock_cid && now >= lock_until) lock_cid = 0;
    if (lock_cid && lock_cid != cid)
        return usb_hid_link_send_error(cid, STEADKEY_FIDO_TRANSPORT_ERR_CHANNEL_BUSY);
    if (operation.cid || (input.cid && input.cid != cid))
        return usb_hid_link_send_error(cid, STEADKEY_FIDO_TRANSPORT_ERR_CHANNEL_BUSY);
    if (frame.initial) {
        if (input.cid) return usb_hid_link_send_error(cid, STEADKEY_FIDO_TRANSPORT_ERR_CHANNEL_BUSY);
        if ((command == bounded_command && (!frame.length || frame.length > command_limit)) ||
            !usb_ctaphid_rx_begin(&input, &frame, now))
            return usb_hid_link_send_error(cid, STEADKEY_FIDO_TRANSPORT_ERR_INVALID_LENGTH);
    } else if (input.cid && !usb_ctaphid_rx_continue(&input, &frame, now)) {
        return usb_hid_link_send_error(cid, STEADKEY_FIDO_TRANSPORT_ERR_INVALID_SEQUENCE);
    }
}

void usb_hid_link_enqueue(const uint8_t report[USB_CTAPHID_REPORT_BYTES], unsigned epoch)
{
    const unsigned next = (head + 1) % REPORT_QUEUE;
    if (next == tail) return;
    memcpy(reports[head], report, USB_CTAPHID_REPORT_BYTES);
    report_epochs[head] = epoch;
    head = next;
}

bool usb_hid_link_next(int64_t now, uint8_t bounded_command, size_t command_limit, usb_hid_link_event *event)
{
    if (tail == head) return false;
    unsigned pick = tail;
    if (input_ready()) {
        /* A request waiting for the application gate can still be cancelled or resynced
         * even if another channel enqueued a report ahead of it. */
        bool found = false;
        for (unsigned idx = tail; idx != head; idx = (idx + 1) % REPORT_QUEUE) {
            const usb_ctaphid_frame next = usb_ctaphid_decode(reports[idx]);
            if (next.cid == input.cid && (next.command == USB_HID_CANCEL || next.command == USB_HID_INIT)) {
                pick = idx;
                found = true;
                break;
            }
        }
        if (!found) return false;
    }
    uint8_t report[USB_CTAPHID_REPORT_BYTES];
    memcpy(report, reports[pick], sizeof(report));
    if (pick == tail) {
        tail = (tail + 1) % REPORT_QUEUE;
    } else {
        /* Shift earlier queued entries forward by one slot to preserve order. */
        unsigned cur = pick;
        while (cur != tail) {
            const unsigned prev = (cur + REPORT_QUEUE - 1) % REPORT_QUEUE;
            memcpy(reports[cur], reports[prev], USB_CTAPHID_REPORT_BYTES);
            report_epochs[cur] = report_epochs[prev];
            cur = prev;
        }
        tail = (tail + 1) % REPORT_QUEUE;
    }
    *event = (usb_hid_link_event){0};
    usb_hid_link_expire_input(now);
    receive_report(report, now, bounded_command, command_limit, event);
    return true;
}

void usb_hid_link_reset(unsigned epoch)
{
    memset(slots, 0, sizeof(slots));
    memset(&input, 0, sizeof(input));
    pending_keepalive_at = 0;
    lock_cid = 0;
    lock_until = 0;
    while (tail != head && report_epochs[tail] != epoch) tail = (tail + 1) % REPORT_QUEUE;
}

bool usb_hid_link_peek(usb_hid_message *message)
{
    if (!input_ready()) return false;
    if (message) *message = (usb_hid_message){.cid = input.cid, .command = input.command,
        .length = input.length, .payload = input.data};
    return true;
}

bool usb_hid_link_take(usb_hid_message *message)
{
    if (!usb_hid_link_peek(message)) return false;
    input.cid = 0;
    pending_keepalive_at = 0;
    return true;
}

void usb_hid_link_release(const usb_hid_message *message) { memset(input.data, 0, message->length); }

bool usb_hid_link_idle(void) { return head == tail && !input.cid; }

void usb_hid_link_begin(uint32_t cid, int64_t now)
{
    operation.cid = cid;
    operation.keepalive_at = now + 80000;
}

void usb_hid_link_end(void) { memset(&operation, 0, sizeof(operation)); }

void usb_hid_link_touch_wait(bool waiting)
{
    if (operation.waiting != waiting) operation.keepalive_at = 0;
    operation.waiting = waiting;
}

bool usb_hid_link_cancelled(void) { return operation.cancelled || operation.resynchronized; }
bool usb_hid_link_resynchronized(void) { return operation.resynchronized; }

void usb_hid_link_expire_input(int64_t now)
{
    if (input.cid && input.used < input.length && now >= input.deadline) {
        usb_hid_link_send_error(input.cid, STEADKEY_FIDO_TRANSPORT_ERR_MESSAGE_TIMEOUT);
        memset(input.data, 0, input.used);
        input.cid = 0;
    }
}

bool usb_hid_link_keepalive_due(int64_t now)
{
    return operation.cid && now >= operation.keepalive_at;
}

void usb_hid_link_active_keepalive(int64_t now)
{
    const uint8_t reason = operation.waiting ? KEEP_TOUCH : KEEP_PROCESSING;
    usb_hid_link_send(operation.cid, USB_HID_KEEPALIVE, &reason, 1);
    operation.keepalive_at = now + 80000;
}

void usb_hid_link_pending_keepalive(int64_t now, uint8_t keepalive_command)
{
    if (input_ready() && input.command == keepalive_command && now >= pending_keepalive_at) {
        const uint8_t processing = KEEP_PROCESSING;
        usb_hid_link_send(input.cid, USB_HID_KEEPALIVE, &processing, 1);
        pending_keepalive_at = now + 80000;
    }
}

bool usb_hid_link_lock(uint32_t cid, uint8_t seconds, int64_t now)
{
    if (seconds > 10) return false;
    if (lock_cid && now >= lock_until) lock_cid = 0;
    if (lock_cid && lock_cid != cid) return false;
    if (!seconds) {
        lock_cid = 0;
        lock_until = 0;
    } else {
        lock_cid = cid;
        lock_until = now + (int64_t)seconds * 1000000;
    }
    return true;
}
