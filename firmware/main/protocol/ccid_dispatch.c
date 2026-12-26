#include "usecase/settings.h"
#include "protocol/steadkey_status.h"
#include "protocol/ccid_dispatch.h"
#include "protocol/ccid_apdu.h"
#include "auth/ccid_access.h"
#include "mbedtls/platform_util.h"
#include <string.h>

#if defined(STEADKEY_USB_OATH) || defined(STEADKEY_OATH_FIXTURE) || defined(STEADKEY_PIV_FIXTURE) || defined(STEADKEY_OPENPGP_FIXTURE) || defined(STEADKEY_USB_PIV) || defined(STEADKEY_USB_OPENPGP)
#include "protocol/usb_device.h"
#define STEADKEY_CARD_APPS 1
#endif

#if defined(STEADKEY_OATH_FIXTURE) || defined(STEADKEY_USB_OATH)
#include "usb_oath_dispatch.h"
#include "oath_wire.h"
#endif
#if defined(STEADKEY_PIV_FIXTURE) || defined(STEADKEY_USB_PIV)
#include "protocol/piv_apdu.h"
#endif
#if defined(STEADKEY_OPENPGP_FIXTURE) || defined(STEADKEY_USB_OPENPGP)
#include "protocol/openpgp_apdu.h"
#endif

#if defined(STEADKEY_PIV_FIXTURE) || defined(STEADKEY_USB_PIV) || defined(STEADKEY_OPENPGP_FIXTURE) || defined(STEADKEY_USB_OPENPGP)
#define STEADKEY_CCID_BUFFERED_RESPONSE 1
enum { CCID_RESP_MAX = 3200 };
static uint8_t ccid_resp_buf[CCID_RESP_MAX];
static size_t ccid_resp_len, ccid_resp_offset;
#endif

#ifdef STEADKEY_CARD_APPS
enum { CCID_CHAIN_MAX = 3200 };
static uint8_t ccid_chain_buf[CCID_CHAIN_MAX];
static size_t ccid_chain_len;
static uint8_t ccid_chain_ins, ccid_chain_p1, ccid_chain_p2;
static bool ccid_chain_active;

static void clear_apdu_buffers(void)
{
    if (ccid_chain_active || ccid_chain_len) {
        mbedtls_platform_zeroize(ccid_chain_buf, sizeof(ccid_chain_buf));
        ccid_chain_len = 0;
        ccid_chain_active = false;
    }
#ifdef STEADKEY_CCID_BUFFERED_RESPONSE
    if (ccid_resp_len || ccid_resp_offset) {
        mbedtls_platform_zeroize(ccid_resp_buf, sizeof(ccid_resp_buf));
        ccid_resp_len = 0;
        ccid_resp_offset = 0;
    }
#endif
}
#endif

static void reset_card_sessions(void)
{
#ifdef STEADKEY_CARD_APPS
    clear_apdu_buffers();
#endif
    steadkey_ccid_reset_selection();
#if defined(STEADKEY_OATH_FIXTURE) || defined(STEADKEY_USB_OATH)
    usb_ccid_oath_reset();
#endif
#if defined(STEADKEY_PIV_FIXTURE) || defined(STEADKEY_USB_PIV)
    usb_ccid_piv_reset();
#endif
#if defined(STEADKEY_OPENPGP_FIXTURE) || defined(STEADKEY_USB_OPENPGP)
    usb_ccid_openpgp_reset();
#endif
}

void usb_ccid_apps_changed(uint16_t next)
{
#ifdef STEADKEY_CARD_APPS
    if (!steadkey_ccid_app_enabled(steadkey_ccid_current_app(), next)) reset_card_sessions();
#else
    (void)next;
#endif
}

size_t steadkey_ccid_dispatch_apdu(const uint8_t *input, size_t length, uint8_t *data, size_t capacity)
{
    if (capacity < 2) return 0;
#ifdef STEADKEY_CARD_APPS
    smartcard_apdu request;
    if (!smartcard_apdu_parse(input, length, &request)) {
        clear_apdu_buffers();
        return steadkey_ccid_write_status(data, 0, STEADKEY_APDU_SW_WRONG_LENGTH);
    }
    const uint16_t enabled = steadkey_settings_usb_enabled_apps();
    const steadkey_ccid_select select = steadkey_ccid_decode_select(&request);
    if (select != STEADKEY_CCID_NO_SELECT) {
        clear_apdu_buffers();
#if defined(STEADKEY_OATH_FIXTURE) || defined(STEADKEY_USB_OATH)
        /* A direct re-selection on the powered card belongs to OATH. It
         * refreshes its own selection without resetting the card session. */
        if (select == STEADKEY_CCID_SELECT_AID && !request.p2 &&
            steadkey_ccid_current_app() == STEADKEY_CCID_DEFAULT &&
            steadkey_ccid_app_enabled(STEADKEY_CCID_DEFAULT, enabled) &&
            oath_wire_match_aid((oath_wire_bytes){request.data, request.length}))
            return usb_ccid_oath_run(&request, data, capacity);
#endif
        reset_card_sessions();
        if (select == STEADKEY_CCID_SELECT_MANAGEMENT) {
            steadkey_ccid_try_select(STEADKEY_CCID_MANAGEMENT, enabled);
        } else if (select == STEADKEY_CCID_SELECT_AID) {
#if defined(STEADKEY_PIV_FIXTURE) || defined(STEADKEY_USB_PIV)
            if (steadkey_ccid_app_enabled(STEADKEY_CCID_PIV, enabled) && usb_ccid_piv_matches(request.data, request.length))
                steadkey_ccid_try_select(STEADKEY_CCID_PIV, enabled);
#endif
#if defined(STEADKEY_OPENPGP_FIXTURE) || defined(STEADKEY_USB_OPENPGP)
            if (steadkey_ccid_app_enabled(STEADKEY_CCID_OPENPGP, enabled) && usb_ccid_openpgp_matches(request.data, request.length))
                steadkey_ccid_try_select(STEADKEY_CCID_OPENPGP, enabled);
#endif
        }
    }
    const steadkey_ccid_app app = steadkey_ccid_current_app();
    if (!steadkey_ccid_app_enabled(app, enabled)) {
        if (app != STEADKEY_CCID_DEFAULT) reset_card_sessions();
        if (app == STEADKEY_CCID_DEFAULT)
            return steadkey_ccid_write_status(data, 0, request.command == 0xa4 ? STEADKEY_APDU_SW_FILE_OR_APP_NOT_FOUND : STEADKEY_APDU_SW_INSTRUCTION_NOT_SUPPORTED);
        return steadkey_ccid_write_status(data, 0, STEADKEY_APDU_SW_FILE_OR_APP_NOT_FOUND);
    }
#ifdef STEADKEY_CCID_BUFFERED_RESPONSE
    /* ISO 7816-4 GET RESPONSE (INS=0xC0) for pending chunked response. */
    if ((app == STEADKEY_CCID_PIV || app == STEADKEY_CCID_OPENPGP) &&
        !request.cla && request.command == 0xc0 && !request.p1 && !request.p2 && !request.length &&
        ccid_resp_offset < ccid_resp_len) {
        size_t chunk = ccid_resp_len - ccid_resp_offset;
        size_t limit = capacity - 2;
        if (request.le && request.le < limit) limit = request.le;
        if (limit > 256) limit = 256;
        if (chunk > limit) chunk = limit;
        memcpy(data, ccid_resp_buf + ccid_resp_offset, chunk);
        ccid_resp_offset += chunk;
        const size_t remaining = ccid_resp_len - ccid_resp_offset;
        if (!remaining) {
            mbedtls_platform_zeroize(ccid_resp_buf, sizeof(ccid_resp_buf));
            ccid_resp_len = ccid_resp_offset = 0;
            return steadkey_ccid_write_status(data, chunk, STEADKEY_APDU_SW_OK);
        }
        const uint8_t sw2 = remaining > 0xff ? 0x00 : (uint8_t)remaining;
        return steadkey_ccid_write_status(data, chunk, (uint16_t)(STEADKEY_APDU_SW_RESPONSE_MORE | sw2));
    }
    if (ccid_resp_len || ccid_resp_offset) {
        mbedtls_platform_zeroize(ccid_resp_buf, sizeof(ccid_resp_buf));
        ccid_resp_len = ccid_resp_offset = 0;
    }
#endif
    /* OATH retains its own response pagination but accepts chained input. */
    if (app != STEADKEY_CCID_MANAGEMENT && request.cla == 0x10) {
        if (!request.length || request.le || request.command == 0xc0) {
            clear_apdu_buffers();
            return steadkey_ccid_write_status(data, 0, STEADKEY_APDU_SW_WRONG_LENGTH);
        }
        if (!ccid_chain_active) {
            ccid_chain_active = true;
            ccid_chain_len = 0;
            ccid_chain_ins = request.command;
            ccid_chain_p1 = request.p1;
            ccid_chain_p2 = request.p2;
        } else if (request.command != ccid_chain_ins || request.p1 != ccid_chain_p1 || request.p2 != ccid_chain_p2) {
            clear_apdu_buffers();
            return steadkey_ccid_write_status(data, 0, STEADKEY_APDU_SW_CONDITIONS_NOT_SATISFIED);
        }
        if (request.length > sizeof(ccid_chain_buf) - ccid_chain_len) {
            clear_apdu_buffers();
            return steadkey_ccid_write_status(data, 0, STEADKEY_APDU_SW_WRONG_LENGTH);
        }
        if (request.length) {
            memcpy(ccid_chain_buf + ccid_chain_len, request.data, request.length);
            ccid_chain_len += request.length;
        }
        return steadkey_ccid_write_status(data, 0, STEADKEY_APDU_SW_OK);
    }
    if (ccid_chain_active) {
        if (request.cla || request.command != ccid_chain_ins || request.p1 != ccid_chain_p1 || request.p2 != ccid_chain_p2 ||
            request.length > sizeof(ccid_chain_buf) - ccid_chain_len) {
            clear_apdu_buffers();
            return steadkey_ccid_write_status(data, 0, STEADKEY_APDU_SW_WRONG_LENGTH);
        }
        if (request.length) {
            memcpy(ccid_chain_buf + ccid_chain_len, request.data, request.length);
            ccid_chain_len += request.length;
        }
        request.data = ccid_chain_buf;
        request.length = ccid_chain_len;
        ccid_chain_active = false;
    }
    switch (app) {
    case STEADKEY_CCID_MANAGEMENT:
        switch (steadkey_ccid_decode_management(&request)) {
        case STEADKEY_CCID_MGMT_VERSION:
            return capacity >= 7 ? steadkey_ccid_write_management_version(data) :
                                  steadkey_ccid_write_status(data, 0, STEADKEY_APDU_SW_WRONG_LENGTH);
        case STEADKEY_CCID_MGMT_INFO:
            if (capacity < USB_DEVICE_INFO_BYTES + 2) return steadkey_ccid_write_status(data, 0, STEADKEY_APDU_SW_WRONG_LENGTH);
            return steadkey_ccid_write_status(data, usb_device_get_info(data), STEADKEY_APDU_SW_OK);
        case STEADKEY_CCID_MGMT_CONFIG:
            return steadkey_ccid_write_status(data, 0, usb_device_write_config(request.data, request.length));
        default:
            return steadkey_ccid_write_status(data, 0, STEADKEY_APDU_SW_INSTRUCTION_NOT_SUPPORTED);
        }
#ifdef STEADKEY_CCID_BUFFERED_RESPONSE
    case STEADKEY_CCID_PIV:
    case STEADKEY_CCID_OPENPGP: {
        const size_t caller_limit = (request.le && request.le < capacity - 2) ? request.le : (capacity - 2);
        smartcard_apdu full_req = request;
        /* GET CHALLENGE consumes Le as an input, not just a response limit. */
        if (app != STEADKEY_CCID_OPENPGP || request.command != 0x84) full_req.le = 0;
        size_t total = 0;
#if defined(STEADKEY_PIV_FIXTURE) || defined(STEADKEY_USB_PIV)
        if (app == STEADKEY_CCID_PIV) total = usb_ccid_piv_apdu(&full_req, ccid_resp_buf, sizeof(ccid_resp_buf));
#endif
#if defined(STEADKEY_OPENPGP_FIXTURE) || defined(STEADKEY_USB_OPENPGP)
        if (app == STEADKEY_CCID_OPENPGP) total = usb_ccid_openpgp_apdu(&full_req, ccid_resp_buf, sizeof(ccid_resp_buf));
#endif
        if (ccid_chain_len) {
            mbedtls_platform_zeroize(ccid_chain_buf, sizeof(ccid_chain_buf));
            ccid_chain_len = 0;
        }
        if (total < 2) {
            mbedtls_platform_zeroize(ccid_resp_buf, sizeof(ccid_resp_buf));
            return 0;
        }
        const uint16_t sw = (uint16_t)(((uint16_t)ccid_resp_buf[total - 2] << 8) | ccid_resp_buf[total - 1]);
        const size_t payload_len = total - 2;
        if (sw == STEADKEY_APDU_SW_OK && payload_len > caller_limit) {
            memcpy(data, ccid_resp_buf, caller_limit);
            ccid_resp_len = payload_len;
            ccid_resp_offset = caller_limit;
            const size_t remaining = payload_len - caller_limit;
            const uint8_t sw2 = remaining > 0xff ? 0x00 : (uint8_t)remaining;
            return steadkey_ccid_write_status(data, caller_limit, (uint16_t)(STEADKEY_APDU_SW_RESPONSE_MORE | sw2));
        }
        if (total > capacity) {
            mbedtls_platform_zeroize(ccid_resp_buf, sizeof(ccid_resp_buf));
            return steadkey_ccid_write_status(data, 0, STEADKEY_APDU_SW_WRONG_LENGTH);
        }
        memcpy(data, ccid_resp_buf, total);
        mbedtls_platform_zeroize(ccid_resp_buf, sizeof(ccid_resp_buf));
        return total;
    }
#endif
#if defined(STEADKEY_OATH_FIXTURE) || defined(STEADKEY_USB_OATH)
    case STEADKEY_CCID_DEFAULT: {
        const size_t size = usb_ccid_oath_run(&request, data, capacity);
        clear_apdu_buffers();
        return size;
    }
#endif
    default:
        break;
    }
#endif
    return steadkey_ccid_write_status(data, 0, length >= 2 && input[1] == 0xa4 ? STEADKEY_APDU_SW_FILE_OR_APP_NOT_FOUND : STEADKEY_APDU_SW_INSTRUCTION_NOT_SUPPORTED);
}

void steadkey_ccid_link_lost(void)
{
    reset_card_sessions();
}

void steadkey_ccid_maintain_session(void)
{
#ifdef STEADKEY_USB_OATH
    usb_ccid_oath_expire();
#endif
}
