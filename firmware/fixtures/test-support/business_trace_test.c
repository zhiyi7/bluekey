#include "business_trace.h"
#include "protocol/cbor.h"
#include <string.h>

bool business_trace_self_test(void)
{
    static const uint8_t message[] = {0xa1, 0x01, 0x02};
    cbor_item item;
    if (!business_trace_begin()) return false;
    const bool parsed = cbor_parse(message, sizeof(message), &item);
    const business_trace_view t = business_trace_end();
    if (!parsed || t.incomplete || t.count < 6) return false;
    if (t.value_count != 1 || t.values[0].kind != BUSINESS_VALUE_CBOR_PARSE ||
        !t.values[0].success || t.values[0].input_length != sizeof(message) ||
        memcmp(t.values[0].input, message, sizeof(message)) || t.values[0].output_value != 5 ||
        t.values[0].output_length != 1) return false;
    /* The caller sees the linker wrapper; the compiler hook sees the real body. */
    if (!t.entering[0] ||
        t.functions[1] != (uintptr_t)cbor_read || !t.entering[1] ||
        t.functions[2] == (uintptr_t)cbor_read || !t.entering[2] ||
        t.functions[t.count - 2] != (uintptr_t)cbor_read || t.entering[t.count - 2] ||
        t.functions[t.count - 1] != t.functions[0] || t.entering[t.count - 1])
        return false;

    /* An overflowing recording must never pass as a complete one. */
    if (!business_trace_begin()) return false;
    for (size_t i = 0; i < STEADKEY_BUSINESS_TRACE_CAPACITY; ++i)
        if (!cbor_parse(message, sizeof(message), &item)) {
            (void)business_trace_end();
            return false;
        }
    return business_trace_end().incomplete;
}
