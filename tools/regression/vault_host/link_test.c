#include "protocol/ble_frames.h"
#include "protocol/steadkey_status.h"
#include "protocol/usb_ctaphid_link.h"
#include "transport/ble.h"
#include "transport/usb.h"
#include "hal/ble_platform.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

void usb_private_test(void);
bool web_test_report(const uint8_t *report);
static bool testing_web;
static int64_t now;
static unsigned attempts, busy, updates, errors;
void mbedtls_platform_zeroize(void *p, size_t n) { memset(p, 0, n); }
int64_t platform_time_us(void) { return now; }
void ble_platform_delay_ms(uint32_t ms) { now += ms * 1000; }
uint16_t ble_platform_attribute_handle(bool fido) { return fido ? 1 : 2; }
bool ble_platform_link_live(uint16_t conn, uint32_t generation, bool fido, bool allow_cancelled)
{
    assert(conn == 0 && generation == 1 && fido == allow_cancelled);
    return true;
}
int steadkey_ble_notify(uint16_t conn, uint16_t attr, const void *p, size_t n)
{
    assert(!conn && attr && p && n);
    return ++attempts <= busy ? STEADKEY_BLE_TX_BUSY : STEADKEY_BLE_TX_OK;
}

static void ble(void)
{
    steadkey_ble_rx rx = {0};
    const uint8_t first[] = {0x83, 0, 2, 1}, last[] = {0, 2};
    assert(!steadkey_ble_receive_fido(&rx, first, sizeof(first), false, 1));
    assert(steadkey_ble_receive_fido(&rx, last, sizeof(last), false, 3000001) ==
           STEADKEY_FIDO_TRANSPORT_ERR_MESSAGE_TIMEOUT);
    assert(!rx.incoming[0] && !steadkey_ble_message_ready(&rx));
    uint8_t private_part[] = {1,0,0,0,1,0,2,0,0,1};
    assert(steadkey_ble_receive_private(&rx, private_part, sizeof(private_part), false, 1) == STEADKEY_OK);
    private_part[8] = 1;
    assert(steadkey_ble_receive_private(&rx, private_part, sizeof(private_part), false, 3000001) ==
           STEADKEY_ERR_BLE_PRIVATE_FRAME_INVALID);
    uint8_t frame[STEADKEY_BLE_PRIVATE_VALUE_LIMIT];
    steadkey_ble_tx tx = {0};
    assert(steadkey_ble_next_frame(&tx, 23, 0x81, 3, 0, NULL, 0, frame) == 3);
    assert(!steadkey_ble_receive_fido(&rx, frame, 3, false, 1));
    assert(steadkey_ble_message_ready(&rx) && steadkey_ble_message_is_ping(&rx));
    steadkey_ble_invalidate_rx(&rx, true);
    assert(rx.cancelled);
    steadkey_ble_invalidate_rx(&rx, false);
    assert(!steadkey_ble_message_ready(&rx));
    uint8_t record[CTAP_LIMIT];
    for (size_t i = 0; i < sizeof(record); ++i) record[i] = (uint8_t)i;
    tx = (steadkey_ble_tx){0};
    while (tx.offset < sizeof(record)) {
        size_t n = steadkey_private_next_frame(&tx, 1, 42, record, sizeof(record), frame, 63);
        assert(n > 9 && n <= 63);
        assert(steadkey_ble_receive_private(&rx, frame, n, false, 1) == STEADKEY_OK);
    }
    assert(steadkey_ble_message_ready(&rx) && rx.request_id == 42 &&
           !memcmp(record, rx.incoming, sizeof(record)));
    steadkey_ble_clear_request(&rx);
    busy = 6;
    assert(!steadkey_ble_send_frame(0, 1, false, frame, 3, false, NULL));
    assert(attempts == 1 && !now);
    assert(steadkey_ble_send_frame(0, 1, true, frame, 3, true, NULL));
    assert(attempts == 7 && now == 100000);
    busy = 1000;
    assert(!steadkey_ble_send_frame(0, 1, true, frame, 3, true, NULL));
    assert(now >= 350000 && now <= 370000);
}

bool usb_hid_try_send(uint8_t iface, uint8_t id, const uint8_t *p, uint16_t n)
{
    assert(!iface && !id && n == 64 && p[4] == USB_HID_KEEPALIVE);
    updates++;
    return false;
}
bool usb_hid_send(uint8_t iface, uint8_t id, const uint8_t *p, uint16_t n, int64_t timeout)
{
    assert(!iface && !id && n == 64 && timeout > 0);
    if (testing_web) return web_test_report(p);
    assert(p[4] == USB_HID_ERROR);
    assert(p[7] == STEADKEY_FIDO_TRANSPORT_ERR_MESSAGE_TIMEOUT);
    errors++;
    return true;
}
static usb_hid_link_event consume(int64_t tick)
{
    usb_hid_link_event event;
    assert(usb_hid_link_next(tick, USB_HID_CBOR, CTAP_LIMIT, &event));
    return event;
}
static void usb(void)
{
    uint8_t report[64] = {255,255,255,255,USB_HID_INIT,0,8};
    usb_hid_link_enqueue(report, 0);
    uint32_t cid = consume(1).allocated_cid;
    assert(cid);
    usb_ctaphid_encode_channel(report, cid);
    report[4] = USB_HID_CBOR;
    report[6] = 58;
    usb_hid_link_enqueue(report, 0);
    consume(2);
    report[4] = 0;
    usb_hid_link_enqueue(report, 0);
    consume(750002);
    assert(errors == 1 && usb_hid_link_idle());
    report[4] = USB_HID_CBOR;
    report[6] = 1;
    usb_hid_link_enqueue(report, 0);
    report[4] = USB_HID_CANCEL;
    report[6] = 0;
    usb_hid_link_enqueue(report, 0);
    consume(800000);
    assert(usb_hid_link_peek(NULL));
    usb_hid_link_pending_keepalive(800001, USB_HID_CBOR);
    assert(consume(800002).cancelled_command == USB_HID_CBOR);
    assert(usb_hid_link_idle());
    usb_hid_link_begin(cid, 900000);
    usb_hid_link_touch_wait(true);
    usb_hid_link_active_keepalive(900001);
    assert(updates == 2 && !usb_hid_link_keepalive_due(900002));
    usb_hid_link_end();
    uint8_t init[64] = {255,255,255,255,USB_HID_INIT,0,8};
    usb_hid_link_enqueue(init, 0);
    const uint32_t peer = consume(910000).allocated_cid;
    assert(peer && peer != cid);
    assert(usb_hid_link_lock(cid, 1, 910001));
    assert(!usb_hid_link_lock(peer, 1, 910002));
    assert(usb_hid_link_lock(peer, 0, 1910001));
    report[4] = USB_HID_CBOR;
    report[6] = 1;
    usb_hid_link_enqueue(report, 0);
    consume(2000000);
    usb_ctaphid_encode_channel(report, peer);
    usb_hid_link_enqueue(report, 0);
    usb_ctaphid_encode_channel(report, cid);
    report[4] = USB_HID_CANCEL;
    report[6] = 0;
    usb_hid_link_enqueue(report, 0);
    assert(consume(2000001).cancelled_command == USB_HID_CBOR);
    consume(2000002);
    usb_hid_message waiting;
    assert(usb_hid_link_take(&waiting) && waiting.cid == peer);
    usb_hid_link_release(&waiting);
}
int main(void)
{
    ble();
    usb();
    testing_web = true;
    usb_private_test();
    puts("PASS BLE and CTAPHID fragment deadlines, cancellation, backpressure and keepalive");
}
