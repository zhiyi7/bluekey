#pragma once

#include <stdbool.h>
#include <stdint.h>

#define BLUEKEY_S3_BLE_OWNER_MASK UINT32_C(0x7fffffff)
#define BLUEKEY_S3_USB_OWNER_BIT  UINT32_C(0x80000000)

/* Transport workers share one Vault/CTAP/UI context. No callbacks or ISRs
 * may enter the gate, and transport I/O must remain available while held. */
bool bluekey_s3_application_init(void);
bool bluekey_s3_application_try_enter(void);
void bluekey_s3_application_leave(void);
void bluekey_s3_application_set_touch_waiting(bool waiting);
bool bluekey_s3_application_touch_waiting(void);
void bluekey_s3_application_cancel_touch(void);
void bluekey_s3_application_clear_cancel(void);
bool bluekey_s3_application_touch_cancelled(void);
