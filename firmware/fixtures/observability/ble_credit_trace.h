#pragma once

#include <stdint.h>

/* Development-only counters. No packet payload, raw capture, or peer identity. */
void steadkey_ble_credit_trace_begin(uint16_t handle);
void steadkey_ble_credit_trace_finish(void);
void steadkey_ble_credit_trace_poll(void);
