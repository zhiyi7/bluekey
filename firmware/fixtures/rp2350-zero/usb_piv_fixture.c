#include "hal/crypto.h"
#include "hal/random.h"
#include "protocol/smartcard_apdu.h"
#include "mbedtls/constant_time.h"
#include "mbedtls/platform_util.h"

#include <string.h>

enum { P256 = 0x11, AES128 = 0x08, SLOT_AUTH = 0x9a, SLOT_MANAGE = 0x9b, SLOT_SIGN = 0x9c,
       SLOT_KEY = 0x9d, SLOT_CARD = 0x9e, RETIRED_FIRST = 0x82, RETIRED_LAST = 0x95,
       MAX_ATTEMPTS = 3, SLOT_COUNT = 24 };

typedef struct {
    steadkey_p256_key key;
    uint8_t certificate[800];
    size_t certificate_size;
} piv_slot;

static const uint8_t aid[] = {0xa0, 0, 0, 3, 8, 0, 0, 0x10, 0, 1, 0};
static piv_slot slots[SLOT_COUNT];
static bool verified, admin, witness_issued;
static uint8_t attempts = MAX_ATTEMPTS;
static uint8_t witness[16];

bool usb_ccid_piv_matches(const uint8_t *data, size_t length)
{
    return (length == 5 || length == sizeof(aid)) && !memcmp(data, aid, length);
}

void usb_ccid_piv_reset(void)
{
    verified = admin = witness_issued = false;
    mbedtls_platform_zeroize(witness, sizeof(witness));
}

static uint16_t verify_pin(const smartcard_apdu *request)
{
    static const uint8_t fixture_pin[] = {'1', '2', '3', '4', '5', '6', 0xff, 0xff};
    if (request->p1 || request->p2 != 0x80) return 0x6a86;
    if (!attempts) return 0x6983;
    if (!request->length) return verified ? 0x9000 : 0x63c0 | attempts;
    if (request->length != sizeof(fixture_pin)) return 0x6700;
    verified = !mbedtls_ct_memcmp(request->data, fixture_pin, sizeof(fixture_pin));
    if (!verified) return 0x63c0 | --attempts;
    attempts = MAX_ATTEMPTS;
    return 0x9000;
}

static piv_slot *lookup(uint8_t slot)
{
    if (slot == SLOT_AUTH) return &slots[0];
    if (slot >= SLOT_SIGN && slot <= SLOT_CARD) return &slots[1 + slot - SLOT_SIGN];
    if (slot >= RETIRED_FIRST && slot <= RETIRED_LAST) return &slots[4 + slot - RETIRED_FIRST];
    return NULL;
}

static bool key_management_slot(uint8_t slot)
{
    return slot == SLOT_KEY || (slot >= RETIRED_FIRST && slot <= RETIRED_LAST);
}

static bool new_key(uint8_t slot, steadkey_p256_key *key)
{
    return !steadkey_p256_key_generate(key, key_management_slot(slot) ? STEADKEY_P256_DERIVE : STEADKEY_P256_SIGN_HASH);
}

static bool initialize_key(piv_slot *slot, uint8_t reference)
{
    return steadkey_p256_key_ready(&slot->key) ||
           (reference >= SLOT_AUTH && new_key(reference, &slot->key));
}

static uint16_t metadata(const smartcard_apdu *request, uint8_t *output, size_t capacity, size_t *written)
{
    if (request->p1 || request->length) return 0x6a86;
    if (request->p2 == SLOT_MANAGE) {
        static const uint8_t management[] = {1, 1, AES128, 2, 2, 0, 1, 5, 1, 0};
        if (capacity < sizeof(management)) return 0x6700;
        memcpy(output, management, sizeof(management));
        *written = sizeof(management);
        return 0x9000;
    }
    piv_slot *slot = lookup(request->p2);
    if (!slot || (request->p2 <= RETIRED_LAST && !steadkey_p256_key_ready(&slot->key))) return 0x6a88;
    const uint8_t prefix[] = {1, 1, P256, 2, 2, request->p2 == SLOT_SIGN ? 3 : request->p2 == SLOT_CARD ? 1 : 2, 1,
                              3, 1, 1, 4, 67, 0x86, 65};
    if (capacity < sizeof(prefix) + 65) return 0x6700;
    if (!initialize_key(slot, request->p2) || steadkey_p256_key_public(&slot->key, output + sizeof(prefix)))
        return 0x6581;
    memcpy(output, prefix, sizeof(prefix));
    *written = sizeof(prefix) + 65;
    return 0x9000;
}

static size_t der_integer(uint8_t *out, const uint8_t raw[32])
{
    size_t offset = 0;
    while (offset < 31 && !raw[offset]) offset++;
    size_t padding = (raw[offset] & 0x80) != 0;
    out[0] = 2;
    out[1] = 32 - offset + padding;
    if (padding) out[2] = 0;
    memcpy(out + 2 + padding, raw + offset, 32 - offset);
    return 2 + out[1];
}

static uint16_t sign(const smartcard_apdu *request, uint8_t *output, size_t capacity, size_t *written)
{
    piv_slot *slot = lookup(request->p2);
    if (request->p1 != P256 || !slot || key_management_slot(request->p2)) return 0x6a86;
    if (!verified && request->p2 != SLOT_CARD) return 0x6982;
    if (request->p2 == SLOT_SIGN) verified = false;
    static const uint8_t template[] = {0x7c, 36, 0x82, 0, 0x81, 32};
    if (request->length != sizeof(template) + 32 || memcmp(request->data, template, sizeof(template))) return 0x6a80;
    if (capacity < 76) return 0x6700;
    uint8_t raw[64];
    bool ok = initialize_key(slot, request->p2) &&
        !steadkey_p256_key_sign_hash(&slot->key, request->data + sizeof(template), raw);
    if (ok) {
        size_t der = der_integer(output + 6, raw);
        der += der_integer(output + 6 + der, raw + 32);
        output[0] = 0x7c;
        output[1] = der + 4;
        output[2] = 0x82;
        output[3] = der + 2;
        output[4] = 0x30;
        output[5] = der;
        *written = der + 6;
    }
    mbedtls_platform_zeroize(raw, sizeof(raw));
    return ok ? 0x9000 : 0x6581;
}

static uint16_t derive(const smartcard_apdu *request, uint8_t *output, size_t capacity, size_t *written)
{
    static const uint8_t template[] = {0x7c, 69, 0x82, 0, 0x85, 65};
    piv_slot *slot = lookup(request->p2);
    if (request->p1 != P256 || !slot) return 0x6a86;
    if (!verified) return 0x6982;
    if (request->length != sizeof(template) + 65 || memcmp(request->data, template, sizeof(template))) return 0x6a80;
    if (capacity < 36) return 0x6700;
    if (!initialize_key(slot, request->p2)) return 0x6a88;
    if (steadkey_p256_key_agree(&slot->key, request->data + sizeof(template), output + 4)) return 0x6a80;
    memcpy(output, "\x7c\x22\x82\x20", 4);
    *written = 36;
    return 0x9000;
}

static uint16_t generate(const smartcard_apdu *request, uint8_t *output, size_t capacity, size_t *written)
{
    static const uint8_t parameters[] = {0xac, 3, 0x80, 1, P256};
    static const uint8_t prefix[] = {0x7f, 0x49, 67, 0x86, 65};
    if (!admin) return 0x6982;
    piv_slot *slot = lookup(request->p2);
    if (!slot || request->p2 < SLOT_AUTH || request->p1) return 0x6a86;
    if (request->length != sizeof(parameters) || memcmp(request->data, parameters, sizeof(parameters))) return 0x6a80;
    if (capacity < sizeof(prefix) + 65) return 0x6700;
    steadkey_p256_key key = {0};
    if (!new_key(request->p2, &key) || steadkey_p256_key_public(&key, output + sizeof(prefix))) {
        steadkey_p256_key_clear(&key);
        return 0x6581;
    }
    steadkey_p256_key_clear(&slot->key);
    mbedtls_platform_zeroize(slot, sizeof(*slot));
    slot->key = key;
    memcpy(output, prefix, sizeof(prefix));
    *written = sizeof(prefix) + 65;
    return 0x9000;
}

static uint16_t move_key(const smartcard_apdu *request)
{
    if (!admin) return 0x6982;
    piv_slot *source = lookup(request->p2), *target = lookup(request->p1);
    if (request->length || !source || !target || source == target || !key_management_slot(request->p2) ||
        request->p1 < RETIRED_FIRST || request->p1 > RETIRED_LAST) return 0x6a86;
    if (!steadkey_p256_key_ready(&source->key)) return 0x6a88;
    if (steadkey_p256_key_ready(&target->key) || target->certificate_size) return 0x6985;
    *target = *source;
    mbedtls_platform_zeroize(source, sizeof(*source));
    return 0x9000;
}

static bool management_encrypt(const uint8_t input[16], uint8_t output[16])
{
    static const uint8_t fixture_key[] = "SteadKeyTestKey16";
    return !steadkey_aes_block(fixture_key, sizeof(fixture_key) - 1, input, output);
}

static uint16_t management_auth(const smartcard_apdu *request, uint8_t *output, size_t capacity, size_t *written)
{
    static const uint8_t begin[] = {0x7c, 2, 0x80, 0};
    if (request->p1 != AES128) return 0x6a86;
    if (capacity < 20) return 0x6700;
    admin = false;
    const uint8_t *data = request->data;
    if (request->length == sizeof(begin) && !memcmp(data, begin, sizeof(begin))) {
        witness_issued = random_bytes(witness, sizeof(witness)) == STEADKEY_OK && management_encrypt(witness, output + 4);
        if (!witness_issued) return 0x6581;
        output[2] = 0x80;
    } else {
        bool accepted = witness_issued && request->length == 38 && data[0] == 0x7c && data[1] == 36 &&
                        data[2] == 0x80 && data[3] == 16 && data[20] == 0x81 && data[21] == 16 &&
                        !mbedtls_ct_memcmp(data + 4, witness, sizeof(witness));
        witness_issued = false;
        mbedtls_platform_zeroize(witness, sizeof(witness));
        if (!accepted) return 0x6982;
        if (!management_encrypt(data + 22, output + 4)) return 0x6581;
        admin = true;
        output[2] = 0x82;
    }
    output[0] = 0x7c;
    output[1] = 18;
    output[3] = 16;
    *written = 20;
    return 0x9000;
}

static uint16_t certificate_command(const smartcard_apdu *request, uint8_t *output, size_t capacity, size_t *written)
{
    static const uint8_t object[] = {0x5c, 3, 0x5f, 0xc1};
    if (request->p1 != 0x3f || request->p2 != 0xff) return 0x6a86;
    size_t object_size = sizeof(object) + 1;
    if (request->length < object_size || memcmp(request->data, object, sizeof(object))) return 0x6a82;
    piv_slot *slot;
    switch (request->data[4]) {
        case 0x05: slot = lookup(SLOT_AUTH); break;
        case 0x0a: slot = lookup(SLOT_SIGN); break;
        case 0x0b: slot = lookup(SLOT_KEY); break;
        case 0x01: slot = lookup(SLOT_CARD); break;
        default:
            if (request->data[4] < 0x0d || request->data[4] > 0x20) return 0x6a82;
            slot = lookup(RETIRED_FIRST + request->data[4] - 0x0d);
            break;
    }
    if (request->command == 0xcb) {
        if (request->length != object_size || !slot->certificate_size) return 0x6a82;
        if (slot->certificate_size > capacity) return 0x6700;
        memcpy(output, slot->certificate, slot->certificate_size);
        *written = slot->certificate_size;
    } else {
        if (!admin) return 0x6982;
        size_t size = request->length - object_size;
        const uint8_t *data = request->data + object_size;
        if (size < 2 || size > sizeof(slot->certificate) || data[0] != 0x53) return 0x6a80;
        size_t header = 2, length = data[1];
        if (data[1] == 0x81 && size > 2) { header = 3; length = data[2]; }
        if (data[1] == 0x82 && size > 3) { header = 4; length = ((size_t)data[2] << 8) | data[3]; }
        if (header + length != size) return 0x6a80;
        memcpy(slot->certificate, data, size);
        slot->certificate_size = size;
    }
    return 0x9000;
}

size_t usb_ccid_piv_apdu(const smartcard_apdu *request, uint8_t *output, size_t capacity)
{
    if (capacity < 2) return 0;
    capacity -= 2;
    if (request->le && request->le < capacity) capacity = request->le;
    uint16_t status = 0x6d00;
    size_t size = 0;
    if (request->cla) status = 0x6e00;
    else switch (request->command) {
        case 0xa4:
            usb_ccid_piv_reset();
            if (request->p1 != 4 || request->p2 != 0) status = 0x6a86;
            else if (capacity < sizeof(aid) + 4) status = 0x6700;
            else {
                output[0] = 0x61;
                output[1] = sizeof(aid) + 2;
                output[2] = 0x4f;
                output[3] = sizeof(aid);
                memcpy(output + 4, aid, sizeof(aid));
                size = sizeof(aid) + 4;
                status = 0x9000;
            }
            break;
        case 0xfd:
            if (request->length || request->p1 || request->p2 || capacity < 3) status = 0x6700;
            else { memcpy(output, "\x05\x07\x00", 3); size = 3; status = 0x9000; }
            break;
        case 0x20: status = verify_pin(request); break;
        case 0xf7: status = metadata(request, output, capacity, &size); break;
        case 0x87:
            if (request->p2 == SLOT_MANAGE) status = management_auth(request, output, capacity, &size);
            else if (key_management_slot(request->p2)) status = derive(request, output, capacity, &size);
            else status = sign(request, output, capacity, &size);
            break;
        case 0x47: status = generate(request, output, capacity, &size); break;
        case 0xf6: status = move_key(request); break;
        case 0xcb: case 0xdb: status = certificate_command(request, output, capacity, &size); break;
    }
    output[size++] = status >> 8;
    output[size++] = status;
    return size;
}
