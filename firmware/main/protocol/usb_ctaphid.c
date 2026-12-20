#include "usb_ctaphid.h"

#include <string.h>

usb_ctaphid_frame usb_ctaphid_decode(const uint8_t report[USB_CTAPHID_REPORT_BYTES])
{
    const bool initial = (report[4] & 0x80) != 0;
    return (usb_ctaphid_frame){
        .cid = ((uint32_t)report[0] << 24) | ((uint32_t)report[1] << 16) |
               ((uint32_t)report[2] << 8) | report[3],
        .command = report[4], .initial = initial,
        .length = initial ? ((size_t)report[5] << 8) | report[6] : 0,
        .payload = report + (initial ? 7 : 5),
    };
}

void usb_ctaphid_encode_channel(uint8_t bytes[4], uint32_t cid)
{
    for (unsigned i = 0; i < 4; i++) bytes[i] = cid >> (24 - 8 * i);
}

void usb_ctaphid_encode(usb_ctaphid_tx *tx, uint32_t cid, uint8_t command,
    const uint8_t *data, size_t size, uint8_t report[USB_CTAPHID_REPORT_BYTES])
{
    const bool initial = tx->offset == 0;
    const size_t offset = tx->offset;
    const size_t capacity = initial ? USB_CTAPHID_FIRST_BYTES : USB_CTAPHID_NEXT_BYTES;
    const size_t count = size - offset < capacity ? size - offset : capacity;
    memset(report, 0, USB_CTAPHID_REPORT_BYTES);
    usb_ctaphid_encode_channel(report, cid);
    report[4] = initial ? command : tx->sequence++;
    if (initial) {
        report[5] = size >> 8;
        report[6] = size;
    }
    if (count) memcpy(report + (initial ? 7 : 5), data + offset, count);
    tx->offset += count;
}

bool usb_ctaphid_rx_begin(usb_ctaphid_rx *rx, const usb_ctaphid_frame *frame, int64_t now)
{
    if (!frame->initial || frame->length > USB_CTAPHID_MAX_BYTES) return false;
    rx->cid = frame->cid;
    rx->command = frame->command;
    rx->length = frame->length;
    rx->used = frame->length < USB_CTAPHID_FIRST_BYTES ? frame->length : USB_CTAPHID_FIRST_BYTES;
    rx->sequence = 0;
    rx->deadline = now + 750000;
    memcpy(rx->data, frame->payload, rx->used);
    return true;
}

bool usb_ctaphid_rx_continue(usb_ctaphid_rx *rx, const usb_ctaphid_frame *frame, int64_t now)
{
    if (frame->initial || rx->cid != frame->cid || rx->used > rx->length ||
        frame->command != rx->sequence++) {
        rx->cid = 0;
        return false;
    }
    size_t size = rx->length - rx->used;
    if (size > USB_CTAPHID_NEXT_BYTES) size = USB_CTAPHID_NEXT_BYTES;
    memcpy(rx->data + rx->used, frame->payload, size);
    rx->used += size;
    rx->deadline = now + 750000;
    return true;
}
