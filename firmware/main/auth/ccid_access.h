#pragma once
#include <stdbool.h>
#include <stdint.h>

typedef enum {
    STEADKEY_CCID_DEFAULT, STEADKEY_CCID_PIV, STEADKEY_CCID_OPENPGP, STEADKEY_CCID_MANAGEMENT
} steadkey_ccid_app;

/* The serialized CCID worker owns calls that select/reset its card application. */
bool steadkey_ccid_app_enabled(steadkey_ccid_app app, uint16_t enabled);
void steadkey_ccid_try_select(steadkey_ccid_app app, uint16_t enabled);
steadkey_ccid_app steadkey_ccid_current_app(void);
void steadkey_ccid_reset_selection(void);
