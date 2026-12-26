#pragma once
#include <stdbool.h>

/* Called only by USB OATH’s serialized worker, after the card grant is checked. */
bool steadkey_oath_usb_usable(void);
bool steadkey_oath_confirm_touch(void);
void steadkey_oath_cancel_touch(void);
