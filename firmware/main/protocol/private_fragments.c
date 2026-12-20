#include "private_fragments.h"
#include "common/byte_order.h"
#include "mbedtls/platform_util.h"

#include <stdlib.h>
#include <string.h>

bluekey_fragment_header bluekey_fragment_read(const uint8_t bytes[20])
{
    return (bluekey_fragment_header){bluekey_read_be32(bytes), bluekey_read_be32(bytes + 4), bluekey_read_be32(bytes + 8),
        bluekey_read_be32(bytes + 12), bluekey_read_be32(bytes + 16)};
}

void bluekey_fragment_write(uint8_t bytes[20], bluekey_fragment_header fragment)
{
    bluekey_write_be32(bytes, fragment.id);
    bluekey_write_be32(bytes + 4, fragment.index);
    bluekey_write_be32(bytes + 8, fragment.count);
    bluekey_write_be32(bytes + 12, fragment.total);
    bluekey_write_be32(bytes + 16, fragment.offset);
}

bool bluekey_fragment_fits(bluekey_fragment_header fragment, size_t length, size_t maximum, size_t max_count)
{
    return fragment.id && fragment.count && fragment.count <= max_count &&
           fragment.index < fragment.count && fragment.total <= maximum && fragment.count <= fragment.total &&
           fragment.offset < fragment.total && length && length <= fragment.total - fragment.offset &&
           ((fragment.index + 1 == fragment.count) == (length == fragment.total - fragment.offset)) &&
           fragment.count - fragment.index - 1 <= fragment.total - fragment.offset - length;
}

bool bluekey_fragment_collect(bluekey_fragment_rx *rx, bluekey_fragment_header fragment,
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

uint8_t *bluekey_fragment_take(bluekey_fragment_rx *rx)
{
    if (!rx->body || rx->next.index != rx->next.count) return NULL;
    uint8_t *body = rx->body;
    rx->body = NULL;
    return body;
}

bool bluekey_fragment_expired(const bluekey_fragment_rx *rx, int64_t now, int64_t idle, int64_t lifetime)
{
    return rx->body && (now - rx->last >= idle || now - rx->started >= lifetime);
}

void bluekey_fragment_clear(bluekey_fragment_rx *rx)
{
    if (rx->body) {
        mbedtls_platform_zeroize(rx->body, rx->next.total);
        free(rx->body);
    }
    memset(rx, 0, sizeof(*rx));
}
