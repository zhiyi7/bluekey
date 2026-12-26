#include "private_fragments.h"
#include "common/byte_order.h"
#include "mbedtls/platform_util.h"

#include <stdlib.h>
#include <string.h>

steadkey_fragment_header steadkey_fragment_read(const uint8_t bytes[20])
{
    return (steadkey_fragment_header){steadkey_read_be32(bytes), steadkey_read_be32(bytes + 4), steadkey_read_be32(bytes + 8),
        steadkey_read_be32(bytes + 12), steadkey_read_be32(bytes + 16)};
}

void steadkey_fragment_write(uint8_t bytes[20], steadkey_fragment_header fragment)
{
    steadkey_write_be32(bytes, fragment.id);
    steadkey_write_be32(bytes + 4, fragment.index);
    steadkey_write_be32(bytes + 8, fragment.count);
    steadkey_write_be32(bytes + 12, fragment.total);
    steadkey_write_be32(bytes + 16, fragment.offset);
}

bool steadkey_fragment_fits(steadkey_fragment_header fragment, size_t length, size_t maximum, size_t max_count)
{
    return fragment.id && fragment.count && fragment.count <= max_count &&
           fragment.index < fragment.count && fragment.total <= maximum && fragment.count <= fragment.total &&
           fragment.offset < fragment.total && length && length <= fragment.total - fragment.offset &&
           ((fragment.index + 1 == fragment.count) == (length == fragment.total - fragment.offset)) &&
           fragment.count - fragment.index - 1 <= fragment.total - fragment.offset - length;
}

bool steadkey_fragment_collect(steadkey_fragment_rx *rx, steadkey_fragment_header fragment,
    const uint8_t *body, size_t length, int64_t now)
{
    if (!rx->body) {
        if (fragment.index || fragment.offset) return false;
        rx->body = malloc(fragment.total);
        if (!rx->body) return false;
        rx->next = fragment;
        rx->started = now;
    }
    if (fragment.id != rx->next.id || fragment.index != rx->next.index || fragment.count != rx->next.count ||
        fragment.total != rx->next.total || fragment.offset != rx->next.offset) return false;
    memcpy(rx->body + fragment.offset, body, length);
    ++rx->next.index;
    rx->next.offset += length;
    rx->last = now;
    return true;
}

uint8_t *steadkey_fragment_take(steadkey_fragment_rx *rx)
{
    if (!rx->body || rx->next.index != rx->next.count) return NULL;
    uint8_t *body = rx->body;
    rx->body = NULL;
    return body;
}

bool steadkey_fragment_expired(const steadkey_fragment_rx *rx, int64_t now, int64_t idle, int64_t lifetime)
{
    return rx->body && (now - rx->last >= idle || now - rx->started >= lifetime);
}

void steadkey_fragment_clear(steadkey_fragment_rx *rx)
{
    if (rx->body) {
        mbedtls_platform_zeroize(rx->body, rx->next.total);
        free(rx->body);
    }
    memset(rx, 0, sizeof(*rx));
}
