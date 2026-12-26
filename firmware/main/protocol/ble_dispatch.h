#pragma once

#include <stdbool.h>

/* Returns whether an executed FIDO command reported an error. */
bool steadkey_ble_dispatch_poll(void (*auth_succeeded)(void));
