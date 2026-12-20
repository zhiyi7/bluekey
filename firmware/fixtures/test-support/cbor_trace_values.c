#include "business_trace.h"
#include "protocol/cbor.h"
#include <string.h>

extern bool __real_cbor_parse(const uint8_t *, size_t, cbor_item *);
bool __wrap_cbor_parse(const uint8_t *bytes, size_t length, cbor_item *out)
{
    bool ok = __real_cbor_parse(bytes, length, out);
    if (business_trace_active()) {
        business_value_event event = {.kind = BUSINESS_VALUE_CBOR_PARSE, .input_length = length, .success = ok};
        memcpy(event.input, bytes, length < sizeof(event.input) ? length : sizeof(event.input));
        if (ok) {
            event.output_value = out->type;
            event.output_length = out->value;
        }
        business_trace_record_value(&event);
    }
    return ok;
}

extern bool __real_cbor_text_is(cbor_item, const char *);
bool __wrap_cbor_text_is(cbor_item item, const char *text)
{
    bool ok = __real_cbor_text_is(item, text);
    if (business_trace_active()) {
        business_value_event event = {.kind = BUSINESS_VALUE_TEXT_CHECK, .input_value = item.type,
            .input_length = item.type == 3 ? item.length : 0, .output_length = strlen(text), .success = ok};
        if (event.input_length)
            memcpy(event.input, item.data, event.input_length < sizeof(event.input) ? event.input_length : sizeof(event.input));
        memcpy(event.output, text, event.output_length < sizeof(event.output) ? event.output_length : sizeof(event.output));
        business_trace_record_value(&event);
    }
    return ok;
}
