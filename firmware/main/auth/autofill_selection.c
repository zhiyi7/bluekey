#include "auth/autofill_selection.h"
#include "hal/crypto.h"
#include "mbedtls/constant_time.h"
#include "mbedtls/platform_util.h"
#include <string.h>

static void pack_uint(uint8_t *out, size_t width, uint64_t value)
{
    while (width) {
        out[--width] = (uint8_t)value;
        value >>= 8;
    }
}

bool steadkey_autofill_selection_seal(const uint8_t key[STEADKEY_AUTOFILL_SELECTION_KEY_BYTES], const steadkey_autofill_selection *binding,
                                 uint8_t out[STEADKEY_AUTOFILL_SELECTION_BYTES])
{
    static const uint8_t label[] = "SteadKey Login selection v2";
    if (!out) return false;
    if (!key || !binding || !binding->epoch || !binding->revision) {
        memset(out, 0, STEADKEY_AUTOFILL_SELECTION_BYTES);
        return false;
    }
    uint8_t message[sizeof(label) - 1 + 110], digest[STEADKEY_AUTOFILL_SELECTION_KEY_BYTES];
    memcpy(message, label, sizeof(label) - 1);
    uint8_t *data = message + sizeof(label) - 1;
    memcpy(data, binding->session, sizeof(binding->session));
    memcpy(data + 16, binding->grant, sizeof(binding->grant));
    memcpy(data + 32, binding->query, sizeof(binding->query));
    memcpy(data + 48, binding->id, sizeof(binding->id));
    memcpy(data + 64, binding->source_hash, sizeof(binding->source_hash));
    pack_uint(data + 96, 8, binding->epoch);
    pack_uint(data + 104, 4, binding->revision);
    pack_uint(data + 108, 2, binding->ordinal);
    bool ok = steadkey_hmac(STEADKEY_HASH_SHA256, key, STEADKEY_AUTOFILL_SELECTION_KEY_BYTES, message, sizeof(message), digest) == STEADKEY_OK;
    if (ok) memcpy(out, digest, STEADKEY_AUTOFILL_SELECTION_BYTES);
    else memset(out, 0, STEADKEY_AUTOFILL_SELECTION_BYTES);
    mbedtls_platform_zeroize(digest, sizeof(digest));
    mbedtls_platform_zeroize(message, sizeof(message));
    return ok;
}

bool steadkey_autofill_selection_verify(const uint8_t key[STEADKEY_AUTOFILL_SELECTION_KEY_BYTES], const steadkey_autofill_selection *binding,
                                   const uint8_t token[STEADKEY_AUTOFILL_SELECTION_BYTES])
{
    if (!token) return false;
    uint8_t expected[STEADKEY_AUTOFILL_SELECTION_BYTES];
    bool ok = steadkey_autofill_selection_seal(key, binding, expected) &&
              mbedtls_ct_memcmp(expected, token, sizeof(expected)) == 0;
    mbedtls_platform_zeroize(expected, sizeof(expected));
    return ok;
}
