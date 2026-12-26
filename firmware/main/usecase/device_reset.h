#pragma once
#include "steadkey_errors.h"
#include <stdbool.h>
#include <stdint.h>

enum { STEADKEY_CLEAR_USER_DATA = 1, STEADKEY_RESET_SETTINGS, STEADKEY_ERASE_ALL, STEADKEY_RESET_FIDO };

typedef enum {
    STEADKEY_RESET_REQUEST_READY, STEADKEY_RESET_REQUEST_UNSUPPORTED,
    STEADKEY_RESET_REQUEST_READ_ONLY, STEADKEY_RESET_REQUEST_UNAVAILABLE,
    STEADKEY_RESET_REQUEST_BUSY
} steadkey_reset_request_result;

typedef struct {
    uint8_t id[16], phase, operation, progress, stage, worker_state;
    bool restarting, preserve_bonds_fixture;
} steadkey_device_reset_status;

steadkey_result steadkey_device_reset_initialize(void);
void steadkey_device_reset_recover_at_startup(void);
bool steadkey_device_reset_pending(void);
bool steadkey_device_data_erase_pending(void);
bool steadkey_device_reset_step(int64_t now);
bool steadkey_device_reset_running(void);
bool steadkey_device_reset_restarting(void);
bool steadkey_device_reset_read_status(steadkey_device_reset_status *out);
steadkey_reset_request_result steadkey_device_reset_check_request(uint64_t operation, const uint8_t *resume_id);
steadkey_result steadkey_device_fido_reset_admission(void);
steadkey_result steadkey_device_fido_reset(void);
