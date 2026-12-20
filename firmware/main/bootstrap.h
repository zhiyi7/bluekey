#pragma once

#include <stdbool.h>
#include "bluekey_errors.h"

typedef enum {
    BLUEKEY_BOOTSTRAP_READY,
    BLUEKEY_BOOTSTRAP_FAILED = 2
} bluekey_bootstrap_outcome;

bool bluekey_bootstrap_hardware(bool allow_crypto_failure);
bluekey_bootstrap_outcome bluekey_bootstrap_start(bool allow_crypto_failure, bool require_entropy, bool skip_vault);
bluekey_result bluekey_runtime_initialize(void);
bool bluekey_runtime_initialize_bonds(void);
bool bluekey_runtime_available(void);
bool bluekey_runtime_read_only(void);
/* Revoke any queued keyboard output before discarding the active PIN context. */
void bluekey_runtime_lock(void);
