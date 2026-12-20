#pragma once
#include <stdbool.h>
#include <stdint.h>

typedef enum {
    BLUEKEY_CCID_DEFAULT, BLUEKEY_CCID_PIV, BLUEKEY_CCID_OPENPGP, BLUEKEY_CCID_MANAGEMENT
} bluekey_ccid_app;

/* The serialized CCID worker owns calls that select/reset its card application. */
bool bluekey_ccid_app_enabled(bluekey_ccid_app app, uint16_t enabled);
void bluekey_ccid_try_select(bluekey_ccid_app app, uint16_t enabled);
bluekey_ccid_app bluekey_ccid_current_app(void);
void bluekey_ccid_reset_selection(void);
