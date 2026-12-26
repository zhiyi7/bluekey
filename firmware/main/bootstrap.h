#pragma once

#include <stdbool.h>
#include "steadkey_errors.h"

typedef enum {
    STEADKEY_BOOTSTRAP_READY,
    STEADKEY_BOOTSTRAP_FAILED = 2
} steadkey_bootstrap_outcome;

bool steadkey_bootstrap_hardware(bool allow_crypto_failure);
steadkey_bootstrap_outcome steadkey_bootstrap_start(bool allow_crypto_failure, bool require_entropy, bool skip_vault);
steadkey_result steadkey_runtime_initialize(void);
bool steadkey_runtime_initialize_bonds(void);
bool steadkey_runtime_available(void);
bool steadkey_runtime_read_only(void);
/* Revoke any queued keyboard output before discarding the active PIN context. */
void steadkey_runtime_lock(void);
