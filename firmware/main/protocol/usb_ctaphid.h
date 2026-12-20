#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum {
    USB_CTAPHID_REPORT_BYTES = 64, USB_CTAPHID_FIRST_BYTES = 57, USB_CTAPHID_NEXT_BYTES = 59,
    USB_CTAPHID_MAX_BYTES = USB_CTAPHID_FIRST_BYTES + 128 * USB_CTAPHID_NEXT_BYTES
};

typedef struct {
    uint32_t cid;
    uint8_t command;
    size_t length;
    const uint8_t *payload;
    bool initial;
} usb_ctaphid_frame;

typedef struct {
    size_t offset;
    uint8_t sequence;
} usb_ctaphid_tx;

usb_ctaphid_frame usb_ctaphid_decode(const uint8_t report[USB_CTAPHID_REPORT_BYTES]);
void usb_ctaphid_encode(usb_ctaphid_tx *tx, uint32_t cid, uint8_t command,
    const uint8_t *data, size_t size, uint8_t report[USB_CTAPHID_REPORT_BYTES]);
void usb_ctaphid_encode_channel(uint8_t bytes[4], uint32_t cid);


typedef struct {
    uint32_t cid;
    uint8_t command, sequence;
    size_t length, used;
    int64_t deadline;
    uint8_t data[USB_CTAPHID_MAX_BYTES];
} usb_ctaphid_rx;

/* The caller already verified the channel and that it owns the assembly. */
bool usb_ctaphid_rx_begin(usb_ctaphid_rx *rx, const usb_ctaphid_frame *frame, int64_t now);
bool usb_ctaphid_rx_continue(usb_ctaphid_rx *rx, const usb_ctaphid_frame *frame, int64_t now);
