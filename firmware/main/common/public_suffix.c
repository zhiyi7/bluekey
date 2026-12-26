#include "public_suffix.h"

#include <stdint.h>
#include <string.h>

#include "public_suffix.generated.inc"

bool steadkey_dns_normalize(const char *input, size_t length,
                                char output[STEADKEY_DNS_MAX + 1])
{
    if (!input || !output || !length || length > STEADKEY_DNS_MAX + 1) return false;
    if (input[length - 1] == '.') --length;
    if (!length || length > STEADKEY_DNS_MAX) return false;
    size_t label = 0;
    bool nonnumeric = false;
    for (size_t i = 0; i < length; ++i) {
        char ch = input[i];
        if (ch >= 'A' && ch <= 'Z') ch = (char)(ch + 'a' - 'A');
        if (ch == '.') {
            if (!label || input[i - 1] == '-') return false;
            label = 0;
        } else {
            if (!((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-') ||
                (ch == '-' && !label) || ++label > 63) return false;
            if (ch < '0' || ch > '9') nonnumeric = true;
        }
        output[i] = ch;
    }
    if (!label || input[length - 1] == '-' || !nonnumeric) return false;
    output[length] = 0;
    return true;
}

static bool psl_contains(const char *key)
{
    /* Generated graph: terminal bit + edge count, then sorted edges.
     * Each edge has a little-endian target offset and an ASCII label
     * whose final byte has bit 7 set. The first byte uniquely selects it. */
    const uint8_t *node = psl_graph + PSL_ROOT;
    while (*key) {
        const uint8_t *edge = node + 1;
        unsigned count = *node & 0x7f;
        while (count && (edge[2] & 0x7f) < *key) {
            edge += 2;
            while (!(*edge++ & 0x80)) {}
            --count;
        }
        if (!count) return false;
        node = psl_graph + (edge[0] | ((unsigned)edge[1] << 8));
        edge += 2;
        uint8_t ch;
        do {
            ch = *edge++;
            if ((ch & 0x7f) != *key++) return false;
        } while (!(ch & 0x80));
    }
    return (*node & 0x80) != 0;
}

bool steadkey_registrable_domain(const char *input, size_t length,
                                     char output[STEADKEY_DNS_MAX + 1])
{
    char host[STEADKEY_DNS_MAX + 1];
    if (!output || !steadkey_dns_normalize(input, length, host)) return false;

    const char *registrable = NULL;
    size_t best_suffix = 0;
    const char *previous = NULL;
    for (const char *suffix = host; ; ) {
        size_t size = strlen(suffix);
        char rule[STEADKEY_DNS_MAX + 3];
        rule[0] = '!';
        memcpy(rule + 1, suffix, size + 1);
        if (psl_contains(rule)) {
            /* An exception removes the leftmost label from the public
             * suffix, making this whole exception the registrable domain. */
            memcpy(output, suffix, size + 1);
            return true;
        }
        if (size > best_suffix && psl_contains(suffix)) {
            best_suffix = size;
            registrable = previous;
        }
        const char *dot = strchr(suffix, '.');
        if (!dot) break;
        rule[0] = '*';
        rule[1] = '.';
        memcpy(rule + 2, dot + 1, strlen(dot + 1) + 1);
        if (size > best_suffix && psl_contains(rule)) {
            best_suffix = size;
            registrable = previous;
        }
        previous = suffix;
        suffix = dot + 1;
    }
    if (!registrable) return false;
    memcpy(output, registrable, strlen(registrable) + 1);
    return true;
}
