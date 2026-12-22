#include "protocol/bluekey_status.h"
#include "ccid_apdu.h"
#include <string.h>

bluekey_ccid_select bluekey_ccid_decode_select(const smartcard_apdu *request)
{
    static const uint8_t management_aid[] = {0xa0, 0, 0, 5, 0x27, 0x47, 0x11, 0x17};
    if (request->command != 0xa4 || request->p1 != 4) return BLUEKEY_CCID_NO_SELECT;
    if (request->cla || (request->p2 != 0 && request->p2 != 0x0c)) return BLUEKEY_CCID_SELECT_DEFAULT;
    if (request->length == sizeof(management_aid) && !memcmp(request->data, management_aid, sizeof(management_aid)))
        return BLUEKEY_CCID_SELECT_MANAGEMENT;
    return BLUEKEY_CCID_SELECT_AID;
}

bluekey_ccid_management_command bluekey_ccid_decode_management(const smartcard_apdu *request)
{
    if (request->cla) return BLUEKEY_CCID_MGMT_UNSUPPORTED;
    if (request->command == 0xa4 && request->p1 == 4 && (request->p2 == 0 || request->p2 == 0x0c))
        return BLUEKEY_CCID_MGMT_VERSION;
    if (request->p1 || request->p2) return BLUEKEY_CCID_MGMT_UNSUPPORTED;
    if (request->command == 0x1d && !request->length) return BLUEKEY_CCID_MGMT_INFO;
    if (request->command == 0x1c) return BLUEKEY_CCID_MGMT_CONFIG;
    return BLUEKEY_CCID_MGMT_UNSUPPORTED;
}

size_t bluekey_ccid_write_status(uint8_t *output, size_t length, uint16_t status)
{
    output[length++] = (uint8_t)(status >> 8);
    output[length++] = (uint8_t)status;
    return length;
}

size_t bluekey_ccid_write_management_version(uint8_t *output)
{
    memcpy(output, "5.8.0", 5);
    return bluekey_ccid_write_status(output, 5, BLUEKEY_APDU_SW_OK);
}
