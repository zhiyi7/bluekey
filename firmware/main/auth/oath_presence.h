#pragma once
#include <stdbool.h>

/* Called only by USB OATH’s serialized worker, after the card grant is checked. */
bool bluekey_oath_usb_usable(void);
bool bluekey_oath_confirm_touch(void);
void bluekey_oath_cancel_touch(void);
