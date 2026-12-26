#include "protocol/steadkey_status.h"
#include "ccid_apdu.h"
#include <string.h>

steadkey_ccid_select steadkey_ccid_decode_select(const smartcard_apdu *request)
{
    static const uint8_t management_aid[] = {0xa0, 0, 0, 5, 0x27, 0x47, 0x11, 0x17};
    if (request->command != 0xa4 || request->p1 != 4) return STEADKEY_CCID_NO_SELECT;
    if (request->cla || (request->p2 != 0 && request->p2 != 0x0c)) return STEADKEY_CCID_SELECT_DEFAULT;
    if (request->length == sizeof(management_aid) && !memcmp(request->data, management_aid, sizeof(management_aid)))
        return STEADKEY_CCID_SELECT_MANAGEMENT;
    return STEADKEY_CCID_SELECT_AID;
}

steadkey_ccid_management_command steadkey_ccid_decode_management(const smartcard_apdu *request)
{
    if (request->cla) return STEADKEY_CCID_MGMT_UNSUPPORTED;
    if (request->command == 0xa4 && request->p1 == 4 && (request->p2 == 0 || request->p2 == 0x0c))
        return STEADKEY_CCID_MGMT_VERSION;
    if (request->p1 || request->p2) return STEADKEY_CCID_MGMT_UNSUPPORTED;
    if (request->command == 0x1d && !request->length) return STEADKEY_CCID_MGMT_INFO;
    if (request->command == 0x1c) return STEADKEY_CCID_MGMT_CONFIG;
    return STEADKEY_CCID_MGMT_UNSUPPORTED;
}

size_t steadkey_ccid_write_status(uint8_t *output, size_t length, uint16_t status)
{
    output[length++] = (uint8_t)(status >> 8);
    output[length++] = (uint8_t)status;
    return length;
}

size_t steadkey_ccid_write_management_version(uint8_t *output)
{
    memcpy(output, "5.8.0", 5);
    return steadkey_ccid_write_status(output, 5, STEADKEY_APDU_SW_OK);
}
