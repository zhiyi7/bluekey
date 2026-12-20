#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    const uint8_t *next;
    const uint8_t *end;
    bool bad;
} cbor_reader;

typedef struct {
    const uint8_t *data;
    size_t length;
    uint8_t type;
    uint64_t value;
    const uint8_t *encoded;
    size_t encoded_length;
} cbor_item;

typedef struct {
    uint8_t *data;
    size_t capacity;
    size_t length;
    bool bad;
} cbor_writer;

/* read_at must synchronously return exactly count bytes or fail; it must not retain dst. */
typedef bool (*cbor_read_at_fn)(void *context, size_t offset, uint8_t *dst, size_t count);

bool cbor_read(cbor_reader *reader, cbor_item *item);
bool cbor_parse(const uint8_t *data, size_t length, cbor_item *item);
bool cbor_valid_utf8(const uint8_t *data, size_t length);
cbor_reader cbor_children(cbor_item item);
cbor_item cbor_key(cbor_item map, int key);
cbor_item cbor_field(cbor_item map, const char *key);
bool cbor_text_is(cbor_item item, const char *text);
bool cbor_int_is(cbor_item item, int value);
static inline bool cbor_bytes_of(cbor_item item, size_t length)
{
    return item.type == 2 && item.length == length;
}
static inline const uint8_t *cbor_fixed_bytes(cbor_item item, size_t length)
{
    return cbor_bytes_of(item, length) ? item.data : NULL;
}
bool cbor_flag(cbor_item map, const char *key);
/* A writer with NULL data measures the encoded length within capacity. */
void cbor_head(cbor_writer *writer, uint8_t type, uint64_t value);
void cbor_raw(cbor_writer *writer, const void *data, size_t length);
void cbor_bytes(cbor_writer *writer, const void *data, size_t length);
void cbor_text(cbor_writer *writer, const char *text);
void cbor_text_bytes(cbor_writer *writer, const void *text, size_t length);
void cbor_int(cbor_writer *writer, int value);
void cbor_bool(cbor_writer *writer, bool value);
