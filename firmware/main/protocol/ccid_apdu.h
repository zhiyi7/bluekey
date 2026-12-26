#pragma once
#include "protocol/smartcard_apdu.h"

typedef enum {
    STEADKEY_CCID_NO_SELECT, STEADKEY_CCID_SELECT_DEFAULT, STEADKEY_CCID_SELECT_AID,
    STEADKEY_CCID_SELECT_MANAGEMENT
} steadkey_ccid_select;

typedef enum {
    STEADKEY_CCID_MGMT_UNSUPPORTED, STEADKEY_CCID_MGMT_VERSION, STEADKEY_CCID_MGMT_INFO,
    STEADKEY_CCID_MGMT_CONFIG
} steadkey_ccid_management_command;

steadkey_ccid_select steadkey_ccid_decode_select(const smartcard_apdu *request);
steadkey_ccid_management_command steadkey_ccid_decode_management(const smartcard_apdu *request);
size_t steadkey_ccid_write_status(uint8_t *output, size_t length, uint16_t status);
size_t steadkey_ccid_write_management_version(uint8_t *output);
