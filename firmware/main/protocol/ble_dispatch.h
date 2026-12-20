#pragma once

#include <stdbool.h>

/* Returns whether an executed FIDO command reported an error. */
bool bluekey_ble_dispatch_poll(void (*auth_succeeded)(void));
