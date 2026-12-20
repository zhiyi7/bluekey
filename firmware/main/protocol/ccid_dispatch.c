#include "usecase/settings.h"
#include "protocol/bluekey_status.h"
#include "protocol/ccid_dispatch.h"
#include "protocol/ccid_apdu.h"
#include "auth/ccid_access.h"

#if defined(BLUEKEY_USB_OATH) || defined(BLUEKEY_OATH_FIXTURE) || defined(BLUEKEY_PIV_FIXTURE) || defined(BLUEKEY_OPENPGP_FIXTURE) || defined(BLUEKEY_USB_PIV) || defined(BLUEKEY_USB_OPENPGP)
#include "protocol/usb_device.h"
#define BLUEKEY_CARD_APPS 1
#endif

#if defined(BLUEKEY_OATH_FIXTURE) || defined(BLUEKEY_USB_OATH)
#include "usb_oath_dispatch.h"
#include "oath_wire.h"
#endif
#if defined(BLUEKEY_PIV_FIXTURE) || defined(BLUEKEY_USB_PIV)
#include "protocol/piv_apdu.h"
#endif
#if defined(BLUEKEY_OPENPGP_FIXTURE) || defined(BLUEKEY_USB_OPENPGP)
#include "protocol/openpgp_apdu.h"
#endif

static void reset_card_sessions(void)
{
    bluekey_ccid_reset_selection();
#if defined(BLUEKEY_OATH_FIXTURE) || defined(BLUEKEY_USB_OATH)
    usb_ccid_oath_reset();
#endif
#if defined(BLUEKEY_PIV_FIXTURE) || defined(BLUEKEY_USB_PIV)
    usb_ccid_piv_reset();
#endif
#if defined(BLUEKEY_OPENPGP_FIXTURE) || defined(BLUEKEY_USB_OPENPGP)
    usb_ccid_openpgp_reset();
#endif
}

void usb_ccid_apps_changed(uint16_t next)
{
#ifdef BLUEKEY_CARD_APPS
    if (!bluekey_ccid_app_enabled(bluekey_ccid_current_app(), next)) reset_card_sessions();
#else
    (void)next;
#endif
}

size_t bluekey_ccid_dispatch_apdu(const uint8_t *input, size_t length, uint8_t *data, size_t capacity)
{
    if (capacity < 2) return 0;
#ifdef BLUEKEY_CARD_APPS
    smartcard_apdu request;
    if (!smartcard_apdu_parse(input, length, &request)) return bluekey_ccid_write_status(data, 0, BLUEKEY_APDU_SW_WRONG_LENGTH);
    const uint16_t enabled = bluekey_settings_usb_enabled_apps();
    const bluekey_ccid_select select = bluekey_ccid_decode_select(&request);
    if (select != BLUEKEY_CCID_NO_SELECT) {
#if defined(BLUEKEY_OATH_FIXTURE) || defined(BLUEKEY_USB_OATH)
        /* A direct re-selection on the powered card belongs to OATH. It
         * refreshes its own selection without resetting the card session. */
        if (select == BLUEKEY_CCID_SELECT_AID && !request.p2 &&
            bluekey_ccid_current_app() == BLUEKEY_CCID_DEFAULT &&
            bluekey_ccid_app_enabled(BLUEKEY_CCID_DEFAULT, enabled) &&
            oath_wire_match_aid((oath_wire_bytes){request.data, request.length}))
            return usb_ccid_oath_run(&request, data, capacity);
#endif
        reset_card_sessions();
        if (select == BLUEKEY_CCID_SELECT_MANAGEMENT) {
            bluekey_ccid_try_select(BLUEKEY_CCID_MANAGEMENT, enabled);
        } else if (select == BLUEKEY_CCID_SELECT_AID) {
#if defined(BLUEKEY_PIV_FIXTURE) || defined(BLUEKEY_USB_PIV)
            if (bluekey_ccid_app_enabled(BLUEKEY_CCID_PIV, enabled) && usb_ccid_piv_matches(request.data, request.length))
                bluekey_ccid_try_select(BLUEKEY_CCID_PIV, enabled);
#endif
#if defined(BLUEKEY_OPENPGP_FIXTURE) || defined(BLUEKEY_USB_OPENPGP)
            if (bluekey_ccid_app_enabled(BLUEKEY_CCID_OPENPGP, enabled) && usb_ccid_openpgp_matches(request.data, request.length))
                bluekey_ccid_try_select(BLUEKEY_CCID_OPENPGP, enabled);
#endif
        }
    }
    const bluekey_ccid_app app = bluekey_ccid_current_app();
    if (!bluekey_ccid_app_enabled(app, enabled)) {
        if (app != BLUEKEY_CCID_DEFAULT) reset_card_sessions();
#if !defined(BLUEKEY_OATH_FIXTURE) && !defined(BLUEKEY_USB_OATH)
        if (app == BLUEKEY_CCID_DEFAULT)
            return bluekey_ccid_write_status(data, 0, request.command == 0xa4 ? BLUEKEY_APDU_SW_FILE_OR_APP_NOT_FOUND : BLUEKEY_APDU_SW_INSTRUCTION_NOT_SUPPORTED);
#endif
        return bluekey_ccid_write_status(data, 0, BLUEKEY_APDU_SW_FILE_OR_APP_NOT_FOUND);
    }
    switch (app) {
    case BLUEKEY_CCID_MANAGEMENT:
        switch (bluekey_ccid_decode_management(&request)) {
        case BLUEKEY_CCID_MGMT_VERSION:
            return capacity >= 7 ? bluekey_ccid_write_management_version(data) :
                                  bluekey_ccid_write_status(data, 0, BLUEKEY_APDU_SW_WRONG_LENGTH);
        case BLUEKEY_CCID_MGMT_INFO:
            if (capacity < USB_DEVICE_INFO_BYTES + 2) return bluekey_ccid_write_status(data, 0, BLUEKEY_APDU_SW_WRONG_LENGTH);
            return bluekey_ccid_write_status(data, usb_device_get_info(data), BLUEKEY_APDU_SW_OK);
        case BLUEKEY_CCID_MGMT_CONFIG:
            return bluekey_ccid_write_status(data, 0, usb_device_write_config(request.data, request.length));
        default:
            return bluekey_ccid_write_status(data, 0, BLUEKEY_APDU_SW_INSTRUCTION_NOT_SUPPORTED);
        }
#if defined(BLUEKEY_PIV_FIXTURE) || defined(BLUEKEY_USB_PIV)
    case BLUEKEY_CCID_PIV:
        return usb_ccid_piv_apdu(&request, data, capacity);
#endif
#if defined(BLUEKEY_OPENPGP_FIXTURE) || defined(BLUEKEY_USB_OPENPGP)
    case BLUEKEY_CCID_OPENPGP:
        return usb_ccid_openpgp_apdu(&request, data, capacity);
#endif
#if defined(BLUEKEY_OATH_FIXTURE) || defined(BLUEKEY_USB_OATH)
    case BLUEKEY_CCID_DEFAULT:
        return usb_ccid_oath_run(&request, data, capacity);
#endif
    default:
        break;
    }
#endif
    return bluekey_ccid_write_status(data, 0, length >= 2 && input[1] == 0xa4 ? BLUEKEY_APDU_SW_FILE_OR_APP_NOT_FOUND : BLUEKEY_APDU_SW_INSTRUCTION_NOT_SUPPORTED);
}

void bluekey_ccid_link_lost(void)
{
    reset_card_sessions();
}

void bluekey_ccid_maintain_session(void)
{
#ifdef BLUEKEY_USB_OATH
    usb_ccid_oath_expire();
#endif
}
