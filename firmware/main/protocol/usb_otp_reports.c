#include "usb_otp_reports.h"
#include "mbedtls/platform_util.h"
#include <string.h>

enum { PAYLOAD_BYTES = 64, PIECE_BYTES = 7, PIECES = 10, FLAG_WRITE = 0x80,
       FLAG_RESP_PENDING = 0x40, FLAG_TIMEOUT_WAIT = 0x20, SEQ_MASK = 0x1f };

static uint8_t rx_frame[PIECES * PIECE_BYTES];
static bool rx_active;
static uint8_t rx_last_seq;
static uint8_t tx_buf[PAYLOAD_BYTES];
static size_t tx_len;
static uint8_t tx_seq;
static bool tx_pending;

void bluekey_usb_otp_reports_release_command(void)
{
    rx_active = false;
    rx_last_seq = 0;
    mbedtls_platform_zeroize(rx_frame, sizeof(rx_frame));
}

void bluekey_usb_otp_reports_reset(void)
{
    tx_pending = false;
    tx_len = 0;
    tx_seq = 0;
    mbedtls_platform_zeroize(tx_buf, sizeof(tx_buf));
    bluekey_usb_otp_reports_release_command();
}

bluekey_usb_otp_report_result bluekey_usb_otp_reports_receive(const uint8_t *data, size_t length,
    const uint8_t **assembled)
{
    if (length != BLUEKEY_USB_OTP_REPORT_BYTES) {
        bluekey_usb_otp_reports_release_command();
        return BLUEKEY_USB_OTP_IGNORED;
    }
    const uint8_t slot_byte = data[PIECE_BYTES];
    if (slot_byte == 0x8f) {
        tx_pending = false;
        bluekey_usb_otp_reports_release_command();
        return BLUEKEY_USB_OTP_ABORT;
    }
    const uint8_t seq = slot_byte & SEQ_MASK;
    if ((slot_byte & ~SEQ_MASK) != FLAG_WRITE || seq >= PIECES ||
        (seq && (!rx_active || seq <= rx_last_seq))) {
        bluekey_usb_otp_reports_release_command();
        return BLUEKEY_USB_OTP_IGNORED;
    }
    if (!seq) bluekey_usb_otp_reports_release_command();
    rx_active = true;
    rx_last_seq = seq;
    memcpy(rx_frame + seq * PIECE_BYTES, data, PIECE_BYTES);
    if (seq != PIECES - 1) return BLUEKEY_USB_OTP_IGNORED;

    /* Only all-zero interior fragments may be omitted. Reports 0 and 9 delimit the frame. */
    rx_active = false;
    rx_last_seq = 0;
    tx_pending = false;
    *assembled = rx_frame;
    return BLUEKEY_USB_OTP_FRAME;
}

void bluekey_usb_otp_reports_reply(const uint8_t *data, size_t length)
{
    if (length > sizeof(tx_buf)) return;
    memcpy(tx_buf, data, length);
    tx_len = length;
    tx_seq = 0;
    tx_pending = true;
}

bool bluekey_usb_otp_reports_read_reply(uint8_t buffer[BLUEKEY_USB_OTP_REPORT_BYTES])
{
    if (!tx_pending) return false;
    memset(buffer, 0, BLUEKEY_USB_OTP_REPORT_BYTES);
    const size_t offset = (size_t)tx_seq * PIECE_BYTES;
    if (offset < tx_len) {
        size_t chunk = tx_len - offset;
        if (chunk > PIECE_BYTES) chunk = PIECE_BYTES;
        memcpy(buffer, tx_buf + offset, chunk);
        buffer[PIECE_BYTES] = (uint8_t)(FLAG_RESP_PENDING | (tx_seq & SEQ_MASK));
        tx_seq++;
    } else {
        buffer[PIECE_BYTES] = FLAG_RESP_PENDING;
        tx_pending = false;
        mbedtls_platform_zeroize(tx_buf, sizeof(tx_buf));
    }
    return true;
}

uint16_t bluekey_usb_otp_reports_wait(uint8_t buffer[BLUEKEY_USB_OTP_REPORT_BYTES])
{
    memset(buffer, 0, BLUEKEY_USB_OTP_REPORT_BYTES);
    buffer[PIECE_BYTES] = FLAG_TIMEOUT_WAIT;
    return BLUEKEY_USB_OTP_REPORT_BYTES;
}

uint16_t bluekey_usb_otp_reports_busy(uint8_t buffer[BLUEKEY_USB_OTP_REPORT_BYTES])
{
    /* Keep the status fields intact while the worker owns the write. */
    buffer[PIECE_BYTES] = FLAG_WRITE;
    return BLUEKEY_USB_OTP_REPORT_BYTES;
}

enum { FEATURE_QUEUE_COUNT = 32 };
static uint8_t feature_reports[FEATURE_QUEUE_COUNT][BLUEKEY_USB_OTP_REPORT_BYTES];
static unsigned feature_epochs[FEATURE_QUEUE_COUNT], feature_head, feature_tail;

void bluekey_usb_otp_feature_enqueue(const uint8_t report[BLUEKEY_USB_OTP_REPORT_BYTES], unsigned epoch)
{
    const unsigned next = (feature_head + 1) % FEATURE_QUEUE_COUNT;
    if (next == feature_tail) return;
    memcpy(feature_reports[feature_head], report, BLUEKEY_USB_OTP_REPORT_BYTES);
    feature_epochs[feature_head] = epoch;
    feature_head = next;
}

const uint8_t *bluekey_usb_otp_feature_peek(void)
{
    return feature_tail != feature_head ? feature_reports[feature_tail] : NULL;
}

void bluekey_usb_otp_feature_release(void)
{
    if (feature_tail == feature_head) return;
    mbedtls_platform_zeroize(feature_reports[feature_tail], BLUEKEY_USB_OTP_REPORT_BYTES);
    feature_tail = (feature_tail + 1) % FEATURE_QUEUE_COUNT;
}

void bluekey_usb_otp_feature_discard_before(unsigned epoch)
{
    while (feature_tail != feature_head && feature_epochs[feature_tail] != epoch)
        bluekey_usb_otp_feature_release();
}
