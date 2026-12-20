#pragma once
#include "protocol/smartcard_apdu.h"

typedef enum {
    BLUEKEY_CCID_NO_SELECT, BLUEKEY_CCID_SELECT_DEFAULT, BLUEKEY_CCID_SELECT_AID,
    BLUEKEY_CCID_SELECT_MANAGEMENT
} bluekey_ccid_select;

typedef enum {
    BLUEKEY_CCID_MGMT_UNSUPPORTED, BLUEKEY_CCID_MGMT_VERSION, BLUEKEY_CCID_MGMT_INFO,
    BLUEKEY_CCID_MGMT_CONFIG
} bluekey_ccid_management_command;

bluekey_ccid_select bluekey_ccid_decode_select(const smartcard_apdu *request);
bluekey_ccid_management_command bluekey_ccid_decode_management(const smartcard_apdu *request);
size_t bluekey_ccid_write_status(uint8_t *output, size_t length, uint16_t status);
size_t bluekey_ccid_write_management_version(uint8_t *output);
