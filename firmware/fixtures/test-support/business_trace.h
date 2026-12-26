#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Automatic events show entry/exit. Typed hooks add value snapshots.
 * The view remains valid until the next begin. Keep captures short; saturation
 * or dropped events invalidate the trace instead of hiding dropped calls. */
enum { STEADKEY_BUSINESS_TRACE_CAPACITY = 1024 };

enum {
    BUSINESS_VALUE_CBOR_PARSE = 1, BUSINESS_VALUE_TEXT_CHECK,
    BUSINESS_VALUE_SESSION_GATE, BUSINESS_VALUE_CTAP,
    BUSINESS_VALUE_CAPACITY = 64, BUSINESS_VALUE_BYTES = 128,
};
typedef struct {
    unsigned kind;
    size_t input_length, output_length;
    uint64_t input_value, output_value;
    bool success;
    uint8_t input[BUSINESS_VALUE_BYTES];
    uint8_t output[BUSINESS_VALUE_BYTES];
} business_value_event;

typedef struct {
    const uintptr_t *functions;
    const uint8_t *entering;
    size_t count;
    bool incomplete;
    const business_value_event *values;
    size_t value_count;
} business_trace_view;

bool business_trace_begin(void);
business_trace_view business_trace_end(void);
bool business_trace_active(void);
void business_trace_record_value(const business_value_event *event);

/* Shared test witness. Calls normal application code, not a hook directly. */
bool business_trace_self_test(void);
