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

bool bluekey_autofill_selection_seal(const uint8_t key[BLUEKEY_AUTOFILL_SELECTION_KEY_BYTES], const bluekey_autofill_selection *binding,
                                 uint8_t out[BLUEKEY_AUTOFILL_SELECTION_BYTES])
{
    static const uint8_t label[] = "BlueKey Login selection v2";
    if (!out) return false;
    if (!key || !binding || !binding->epoch || !binding->revision) {
        memset(out, 0, BLUEKEY_AUTOFILL_SELECTION_BYTES);
        return false;
    }
    uint8_t message[sizeof(label) - 1 + 110], digest[BLUEKEY_AUTOFILL_SELECTION_KEY_BYTES];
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
    bool ok = bluekey_hmac(BK_HASH_SHA256, key, BLUEKEY_AUTOFILL_SELECTION_KEY_BYTES, message, sizeof(message), digest) == BLUEKEY_OK;
    if (ok) memcpy(out, digest, BLUEKEY_AUTOFILL_SELECTION_BYTES);
    else memset(out, 0, BLUEKEY_AUTOFILL_SELECTION_BYTES);
    mbedtls_platform_zeroize(digest, sizeof(digest));
    mbedtls_platform_zeroize(message, sizeof(message));
    return ok;
}

bool bluekey_autofill_selection_verify(const uint8_t key[BLUEKEY_AUTOFILL_SELECTION_KEY_BYTES], const bluekey_autofill_selection *binding,
                                   const uint8_t token[BLUEKEY_AUTOFILL_SELECTION_BYTES])
{
    if (!token) return false;
    uint8_t expected[BLUEKEY_AUTOFILL_SELECTION_BYTES];
    bool ok = bluekey_autofill_selection_seal(key, binding, expected) &&
              mbedtls_ct_memcmp(expected, token, sizeof(expected)) == 0;
    mbedtls_platform_zeroize(expected, sizeof(expected));
    return ok;
}
