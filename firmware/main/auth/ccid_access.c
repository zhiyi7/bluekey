#include "ccid_access.h"

static steadkey_ccid_app selected;

bool steadkey_ccid_app_enabled(steadkey_ccid_app app, uint16_t enabled)
{
    switch (app) {
    case STEADKEY_CCID_DEFAULT: return (enabled & 0x0020) != 0;
    case STEADKEY_CCID_PIV: return (enabled & 0x0010) != 0;
    case STEADKEY_CCID_OPENPGP: return (enabled & 0x0008) != 0;
    case STEADKEY_CCID_MANAGEMENT: return true;
    }
    return false;
}

void steadkey_ccid_try_select(steadkey_ccid_app app, uint16_t enabled)
{
    if (steadkey_ccid_app_enabled(app, enabled)) selected = app;
}

steadkey_ccid_app steadkey_ccid_current_app(void)
{
    return selected;
}

void steadkey_ccid_reset_selection(void)
{
    selected = STEADKEY_CCID_DEFAULT;
}
