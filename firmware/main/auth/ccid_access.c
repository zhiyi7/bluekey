#include "ccid_access.h"

static bluekey_ccid_app selected;

bool bluekey_ccid_app_enabled(bluekey_ccid_app app, uint16_t enabled)
{
    switch (app) {
    case BLUEKEY_CCID_DEFAULT: return (enabled & 0x0020) != 0;
    case BLUEKEY_CCID_PIV: return (enabled & 0x0010) != 0;
    case BLUEKEY_CCID_OPENPGP: return (enabled & 0x0008) != 0;
    case BLUEKEY_CCID_MANAGEMENT: return true;
    }
    return false;
}

void bluekey_ccid_try_select(bluekey_ccid_app app, uint16_t enabled)
{
    if (bluekey_ccid_app_enabled(app, enabled)) selected = app;
}

bluekey_ccid_app bluekey_ccid_current_app(void)
{
    return selected;
}

void bluekey_ccid_reset_selection(void)
{
    selected = BLUEKEY_CCID_DEFAULT;
}
