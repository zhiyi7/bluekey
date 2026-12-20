#pragma once
#include "bluekey_errors.h"
#include <stdbool.h>
#include <stdint.h>

enum { BLUEKEY_CLEAR_USER_DATA = 1, BLUEKEY_RESET_SETTINGS, BLUEKEY_ERASE_ALL, BLUEKEY_RESET_FIDO };

typedef enum {
    BLUEKEY_RESET_REQUEST_READY, BLUEKEY_RESET_REQUEST_UNSUPPORTED,
    BLUEKEY_RESET_REQUEST_READ_ONLY, BLUEKEY_RESET_REQUEST_UNAVAILABLE,
    BLUEKEY_RESET_REQUEST_BUSY
} bluekey_reset_request_result;

typedef struct {
    uint8_t id[16], phase, operation, progress, stage, worker_state;
    bool restarting, preserve_bonds_fixture;
} bluekey_device_reset_status;

bluekey_result bluekey_device_reset_initialize(void);
void bluekey_device_reset_recover_at_startup(void);
bool bluekey_device_reset_pending(void);
bool bluekey_device_data_erase_pending(void);
bool bluekey_device_reset_step(int64_t now);
bool bluekey_device_reset_running(void);
bool bluekey_device_reset_restarting(void);
bool bluekey_device_reset_read_status(bluekey_device_reset_status *out);
bluekey_reset_request_result bluekey_device_reset_check_request(uint64_t operation, const uint8_t *resume_id);
bluekey_result bluekey_device_fido_reset_admission(void);
bluekey_result bluekey_device_fido_reset(void);
