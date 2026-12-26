#include "protocol/cbor.h"
#include "common/utf8.h"

#include <string.h>

enum { CBOR_MAX_MAP_KEYS = 32 };

bool cbor_valid_utf8(const uint8_t *data, size_t length)
{
    return steadkey_valid_utf8(data, length);
}

static bool read_item(cbor_reader *reader, cbor_item *item, unsigned depth);

static bool read_map(cbor_reader *reader, uint64_t count, unsigned depth)
{
    if (count > CBOR_MAX_MAP_KEYS || count > (size_t)(reader->end - reader->next) / 2) return false;
    const uint8_t *keys[CBOR_MAX_MAP_KEYS];
    for (size_t i = 0; i < count; i++) {
        cbor_item key, value;
        if (!read_item(reader, &key, depth) || (key.type != 0 && key.type != 1 && key.type != 3)) return false;
        for (size_t j = 0; j < i; j++) {
            cbor_reader previous = {.next = keys[j], .end = key.encoded};
            cbor_item candidate;
            if (!read_item(&previous, &candidate, depth)) return false;
            if (candidate.type == key.type && candidate.value == key.value &&
                (key.type != 3 || !memcmp(candidate.data, key.data, key.length))) return false;
        }
        keys[i] = key.encoded;
        if (!read_item(reader, &value, depth)) return false;
    }
    return true;
}

static bool read_item(cbor_reader *reader, cbor_item *item, unsigned depth)
{
    if (reader->next == reader->end || depth > 8) {
        return false;
    }
    const uint8_t *encoded = reader->next;
    uint8_t head = *reader->next++;
    uint8_t type = head >> 5;
    uint64_t value = head & 31;
    if (value >= 24) {
        if (value > 27) {
            return false;
        }
        size_t width = (size_t)1 << (value - 24);
        if ((size_t)(reader->end - reader->next) < width) {
            return false;
        }
        value = 0;
        while (width--) {
            value = (value << 8) | *reader->next++;
        }
    }
    const uint8_t *start = reader->next;
    if (type == 2 || type == 3) {
        if (value > (size_t)(reader->end - reader->next)) {
            return false;
        }
        if (type == 3 && !cbor_valid_utf8(start, value)) return false;
        reader->next += value;
    } else if (type == 5) {
        if (!read_map(reader, value, depth + 1)) return false;
    } else if (type == 4) {
        if (value > (size_t)(reader->end - reader->next)) {
            return false;
        }
        cbor_item child;
        for (size_t i = 0; i < value; i++) {
            if (!read_item(reader, &child, depth + 1)) {
                return false;
            }
        }
    } else if (type > 5 && (type != 7 || (head != 0xf4 && head != 0xf5 && head != 0xf6))) {
        return false;
    }
    *item = (cbor_item){ start, reader->next - start, type, value, encoded, reader->next - encoded };
    return true;
}

bool cbor_read(cbor_reader *reader, cbor_item *item)
{
    if (reader->bad || !read_item(reader, item, 0)) {
        reader->bad = true;
        return false;
    }
    return true;
}

bool cbor_parse(const uint8_t *data, size_t length, cbor_item *item)
{
    cbor_reader reader = { .next = data, .end = data + length };
    return cbor_read(&reader, item) && reader.next == reader.end;
}

cbor_reader cbor_children(cbor_item item)
{
    if (item.type == 4 || item.type == 5) {
        return (cbor_reader){ .next = item.data, .end = item.data + item.length };
    }
    return (cbor_reader){ .bad = true };
}

bool cbor_text_is(cbor_item item, const char *text)
{
    return item.type == 3 && item.length == strlen(text) && !memcmp(item.data, text, item.length);
}

bool cbor_int_is(cbor_item item, int value)
{
    return value < 0 ? item.type == 1 && item.value == (uint64_t)(-1 - value)
                     : item.type == 0 && item.value == (uint64_t)value && item.data;
}

static cbor_item lookup(cbor_item map, int number, const char *text)
{
    if (map.type != 5) {
        return (cbor_item){0};
    }
    cbor_reader reader = cbor_children(map);
    cbor_item key, value, found = {0};
    while (cbor_read(&reader, &key) && cbor_read(&reader, &value)) {
        if (text ? cbor_text_is(key, text) : cbor_int_is(key, number)) {
            if (found.data) {
                return (cbor_item){0};
            }
            found = value;
        }
    }
    return found;
}

cbor_item cbor_key(cbor_item map, int key)
{
    return lookup(map, key, NULL);
}

cbor_item cbor_field(cbor_item map, const char *key)
{
    return lookup(map, 0, key);
}

bool cbor_flag(cbor_item map, const char *key)
{
    cbor_item flag = cbor_field(map, key);
    return flag.type == 7 && flag.value == 21;
}

void cbor_raw(cbor_writer *writer, const void *data, size_t length)
{
    if (writer->bad || writer->length > writer->capacity || length > writer->capacity - writer->length) {
        writer->bad = true;
        return;
    }
    if (length) {
        if (writer->data) memcpy(writer->data + writer->length, data, length);
        writer->length += length;
    }
}

void cbor_head(cbor_writer *writer, uint8_t type, uint64_t value)
{
    uint8_t bytes[9];
    size_t width = 0;
    if (value < 24) {
        bytes[0] = (type << 5) | value;
    } else {
        width = value <= UINT8_MAX ? 1 : value <= UINT16_MAX ? 2 : value <= UINT32_MAX ? 4 : 8;
        bytes[0] = (type << 5) | (width == 1 ? 24 : width == 2 ? 25 : width == 4 ? 26 : 27);
        for (size_t i = width; i; i--) {
            bytes[i] = value;
            value >>= 8;
        }
    }
    cbor_raw(writer, bytes, width + 1);
}

void cbor_bytes(cbor_writer *writer, const void *data, size_t length)
{
    cbor_head(writer, 2, length);
    cbor_raw(writer, data, length);
}

void cbor_text(cbor_writer *writer, const char *text)
{
    cbor_text_bytes(writer, text, strlen(text));
}

void cbor_text_bytes(cbor_writer *writer, const void *text, size_t length)
{
    cbor_head(writer, 3, length);
    cbor_raw(writer, text, length);
}

void cbor_int(cbor_writer *writer, int value)
{
    cbor_head(writer, value < 0 ? 1 : 0, value < 0 ? -1 - value : value);
}

void cbor_bool(cbor_writer *writer, bool value)
{
    cbor_head(writer, 7, value ? 21 : 20);
}
