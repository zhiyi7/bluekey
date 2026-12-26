#include "usecase/settings.h"
#include "protocol/ccid_dispatch.h"
#include "auth/ccid_access.h"
#include "auth/card_pin_sessions.h"
#include "protocol/smartcard_apdu.h"
#include "hal/crypto.h"
#include "hal/random.h"
#include "protocol/usb_device.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static uint16_t apps = 0x0038;
static unsigned resets, oid_reads;

uint16_t steadkey_settings_usb_enabled_apps(void) { return apps; }
size_t usb_device_get_info(uint8_t output[USB_DEVICE_INFO_BYTES])
{
    memset(output, 0x53, USB_DEVICE_INFO_BYTES);
    return USB_DEVICE_INFO_BYTES;
}
uint16_t usb_device_write_config(const uint8_t *data, size_t length)
{
    return length == 1 && data[0] == 0 ? 0x9000 : 0x6a80;
}
void usb_ccid_oath_expire(void) { oid_reads++; }
void usb_ccid_oath_reset(void) { resets++; }
void usb_ccid_piv_reset(void) { steadkey_piv_session_reset(); }
void usb_ccid_openpgp_reset(void) { steadkey_openpgp_session_reset(); }
bool usb_ccid_piv_matches(const uint8_t *data, size_t length) { return length == 1 && data[0] == 1; }
bool usb_ccid_openpgp_matches(const uint8_t *data, size_t length) { return length == 1 && data[0] == 2; }
size_t usb_ccid_oath_run(const smartcard_apdu *req, uint8_t *out, size_t cap)
{
    if (req->command == 0x01) assert(req->length == 2 && req->data[0] == 1 && req->data[1] == 2);
    assert(cap >= 2); out[0] = 0x94; out[1] = req->command; return 2;
}
size_t usb_ccid_piv_apdu(const smartcard_apdu *req, uint8_t *out, size_t cap)
{
    assert(cap >= 2); out[0] = 0x95; out[1] = req->command; return 2;
}
size_t usb_ccid_openpgp_apdu(const smartcard_apdu *req, uint8_t *out, size_t cap)
{
    assert(cap >= 2); out[0] = 0x96; out[1] = req->command; return 2;
}
void mbedtls_platform_zeroize(void *data, size_t count) { memset(data, 0, count); }
int mbedtls_ct_memcmp(const void *a, const void *b, size_t count) { return memcmp(a, b, count); }
steadkey_result random_bytes(void *data, size_t count) { memset(data, 0x42, count); return STEADKEY_OK; }
steadkey_result steadkey_aes_block(const uint8_t *key, size_t length,
    const uint8_t in[16], uint8_t out[16])
{
    if (length != 24) return -1;
    for (size_t i = 0; i < 16; ++i) out[i] = in[i] ^ key[i];
    return STEADKEY_OK;
}

static void expect_route(const uint8_t *input, size_t length, uint8_t marker, uint8_t instruction)
{
    uint8_t out[64];
    const size_t n = steadkey_ccid_dispatch_apdu(input, length, out, sizeof(out));
    assert(n == 2 && out[0] == marker && out[1] == instruction);
}

int main(void)
{
    const uint8_t select_piv[] = {0, 0xa4, 4, 0, 1, 1};
    const uint8_t select_pgp[] = {0, 0xa4, 4, 0x0c, 1, 2};
    const uint8_t select_mgmt[] = {0, 0xa4, 4, 0, 8, 0xa0, 0, 0, 5, 0x27, 0x47, 0x11, 0x17};
    const uint8_t select_bad[] = {0, 0xa4, 4, 0x01, 1, 2};
    const uint8_t get_info[] = {0, 0x1d, 0, 0};
    const uint8_t get_data[] = {0, 0xca, 0, 0};
    uint8_t out[64];

    bool present;
    uint16_t mask;
    const uint8_t valid[] = {4, 3, 2, 2, 1}, trailing[] = {4, 3, 1, 1, 2}, unknown[] = {2, 0x09, 0};
    assert(usb_mgmt_decode_device_info(NULL, 0) == STEADKEY_OK);
    assert(usb_mgmt_decode_app_config(valid, sizeof(valid), &present, &mask) && present && mask == 0x201);
    assert(!usb_mgmt_decode_app_config(trailing, sizeof(trailing), &present, &mask));
    assert(!usb_mgmt_decode_app_config(unknown, sizeof(unknown), &present, &mask));
    steadkey_ccid_link_lost();
    assert(resets == 1);
    const uint8_t begin[] = {0x10, 1, 0, 0, 1, 1}, finish[] = {0, 1, 0, 0, 1, 2};
    expect_route(begin, sizeof(begin), 0x90, 0);
    expect_route(finish, sizeof(finish), 0x94, 1);
    expect_route(begin, sizeof(begin), 0x90, 0);
    expect_route(get_data, sizeof(get_data), 0x67, 0);
    expect_route(get_data, sizeof(get_data), 0x94, 0xca);
    expect_route(select_piv, sizeof(select_piv), 0x95, 0xa4);
    const uint32_t epoch = steadkey_piv_session_epoch();
    steadkey_piv_pin_result(true, true);
    assert(steadkey_piv_pin_granted(true));
    steadkey_piv_consume_fresh_pin();
    assert(!steadkey_piv_pin_granted(true) && steadkey_piv_pin_granted(false));
    steadkey_piv_cache_touch(100);
    assert(steadkey_piv_touch_cached(15000099) && !steadkey_piv_touch_cached(15000100));

    expect_route(select_pgp, sizeof(select_pgp), 0x96, 0xa4);
    assert(steadkey_piv_session_epoch() != epoch && !steadkey_piv_pin_granted(false));
    steadkey_openpgp_pin_set(STEADKEY_PGP_SIGN, true);
    steadkey_openpgp_pin_set(STEADKEY_PGP_USER, true);
    steadkey_openpgp_pin_set(STEADKEY_PGP_ADMIN, true);
    steadkey_openpgp_pin_failed(STEADKEY_PGP_SIGN);
    assert(!steadkey_openpgp_pin_granted(STEADKEY_PGP_USER) && steadkey_openpgp_pin_granted(STEADKEY_PGP_ADMIN));
    apps &= (uint16_t)~0x0008;
    expect_route(get_data, sizeof(get_data), 0x6a, 0x82);
    assert(!steadkey_openpgp_pin_granted(STEADKEY_PGP_ADMIN));
    expect_route(select_pgp, sizeof(select_pgp), 0x94, 0xa4);

    assert(steadkey_ccid_dispatch_apdu(select_mgmt, sizeof(select_mgmt), out, sizeof(out)) == 7);
    assert(!memcmp(out, "5.8.0\x90\x00", 7));
    assert(steadkey_ccid_dispatch_apdu(get_info, sizeof(get_info), out, sizeof(out)) == USB_DEVICE_INFO_BYTES + 2);
    assert(out[0] == 0x53 && out[USB_DEVICE_INFO_BYTES] == 0x90);
    expect_route(select_bad, sizeof(select_bad), 0x94, 0xa4);
    steadkey_ccid_maintain_session();
    assert(oid_reads == 1);

    uint8_t key[24] = {1}, proof[16], challenge[16] = {2};
    memset(proof, 0x42, sizeof(proof));
    assert(steadkey_piv_issue_witness(key, sizeof(key), out));
    assert(steadkey_piv_finish_witness(NULL, NULL, key, sizeof(key), out) == STEADKEY_ERR_PIV_WITNESS_DENIED);
    assert(steadkey_piv_finish_witness(proof, challenge, key, sizeof(key), out) == STEADKEY_ERR_PIV_WITNESS_DENIED);
    assert(steadkey_piv_issue_witness(key, sizeof(key), out));
    assert(steadkey_piv_finish_witness(proof, challenge, key, sizeof(key), out) == STEADKEY_OK);
    assert(steadkey_piv_admin_granted());
    steadkey_ccid_link_lost();
    assert(!steadkey_piv_admin_granted());

    puts("PASS CCID route, selected-app disablement, PIN grants and one-use PIV witness");
    return 0;
}
