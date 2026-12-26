#include "hal/crypto.h"
#include "protocol/smartcard_apdu.h"
#include "mbedtls/constant_time.h"

#include <string.h>

enum { SIGNATURE, DECRYPTION, AUTHENTICATION, KEY_COUNT, POINT_BYTES = 65 };
static const uint8_t aid[] = {0xd2, 0x76, 0, 1, 0x24, 1, 3, 4, 0xff, 0, 0x53, 0x4b, 0x50, 1, 0, 0};
static const uint8_t historical[] = {0, 0x73, 0, 0, 0, 5, 0x90, 0};
static steadkey_p256_key keys[KEY_COUNT];
static bool sign_verified, user_verified;
static uint8_t attempts = 3;
static uint32_t signatures;

bool usb_ccid_openpgp_matches(const uint8_t *data, size_t length)
{
    return (length == 6 || length == sizeof(aid)) && !memcmp(data, aid, length);
}

void usb_ccid_openpgp_reset(void) { sign_verified = user_verified = false; }

static uint16_t verify(const smartcard_apdu *request)
{
    static const uint8_t pin[] = "123456";
    if (request->p1 || (request->p2 != 0x81 && request->p2 != 0x82)) return 0x6a86;
    if (!attempts) return 0x6983;
    bool *verified = request->p2 == 0x81 ? &sign_verified : &user_verified;
    if (!request->length) return *verified ? 0x9000 : 0x63c0 | attempts;
    if (request->length != sizeof(pin) - 1 || mbedtls_ct_memcmp(request->data, pin, sizeof(pin) - 1)) {
        usb_ccid_openpgp_reset();
        return 0x63c0 | --attempts;
    }
    *verified = true;
    attempts = 3;
    return 0x9000;
}

static bool initialize_key(unsigned role)
{
    return steadkey_p256_key_ready(&keys[role]) ||
           !steadkey_p256_key_generate(&keys[role], role == DECRYPTION ? STEADKEY_P256_DERIVE : STEADKEY_P256_SIGN_HASH);
}

static uint16_t get_public(const smartcard_apdu *request, uint8_t *output, size_t capacity, size_t *written)
{
    if (request->p1 != 0x81 || request->p2) return 0x6a86;
    if (request->length != 2 || request->data[1]) return 0x6a80;
    unsigned role;
    switch (request->data[0]) {
        case 0xb6: role = SIGNATURE; break;
        case 0xb8: role = DECRYPTION; break;
        case 0xa4: role = AUTHENTICATION; break;
        default: return 0x6a88;
    }
    static const uint8_t prefix[] = {0x7f, 0x49, POINT_BYTES + 2, 0x86, POINT_BYTES};
    if (capacity < sizeof(prefix) + POINT_BYTES) return 0x6700;
    if (!initialize_key(role) || steadkey_p256_key_public(&keys[role], output + sizeof(prefix))) return 0x6581;
    memcpy(output, prefix, sizeof(prefix));
    *written = sizeof(prefix) + POINT_BYTES;
    return 0x9000;
}

static uint16_t get_data(const smartcard_apdu *request, uint8_t *output, size_t capacity, size_t *written)
{
    static const uint8_t capabilities[] = {0xc0, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
    static const uint8_t oid[] = {0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7};
    uint8_t pin_status[] = {0xc4, 7, 0, 6, 0, 0, attempts, 0, 0};
    uint8_t counter[] = {0x93, 3, signatures >> 16, signatures >> 8, signatures};
    const uint8_t *data;
    size_t length;
    if (request->length) return 0x6a80;
    switch ((uint16_t)request->p1 << 8 | request->p2) {
        case 0x004f: data = aid; length = sizeof(aid); break;
        case 0x5f52: data = historical; length = sizeof(historical); break;
        case 0x00c4: data = pin_status + 2; length = sizeof(pin_status) - 2; break;
        case 0x007a: data = counter; length = sizeof(counter); break;
        case 0x006e: {
            size_t discretionary = sizeof(capabilities) + 3 * (3 + sizeof(oid)) + sizeof(pin_status);
            length = 2 + sizeof(aid) + 3 + sizeof(historical) + 2 + discretionary;
            if (capacity < length) return 0x6700;
            size_t cursor = 0;
            output[cursor++] = 0x4f; output[cursor++] = sizeof(aid);
            memcpy(output + cursor, aid, sizeof(aid)); cursor += sizeof(aid);
            output[cursor++] = 0x5f; output[cursor++] = 0x52; output[cursor++] = sizeof(historical);
            memcpy(output + cursor, historical, sizeof(historical)); cursor += sizeof(historical);
            output[cursor++] = 0x73; output[cursor++] = discretionary;
            memcpy(output + cursor, capabilities, sizeof(capabilities)); cursor += sizeof(capabilities);
            for (unsigned role = 0; role < KEY_COUNT; role++) {
                output[cursor++] = 0xc1 + role; output[cursor++] = 1 + sizeof(oid);
                output[cursor++] = role == DECRYPTION ? 0x12 : 0x13;
                memcpy(output + cursor, oid, sizeof(oid)); cursor += sizeof(oid);
            }
            memcpy(output + cursor, pin_status, sizeof(pin_status));
            *written = length;
            return 0x9000;
        }
        default: return 0x6a88;
    }
    if (length > capacity) return 0x6700;
    memcpy(output, data, length);
    *written = length;
    return 0x9000;
}

static uint16_t private_operation(const smartcard_apdu *request, unsigned role, uint8_t *output,
                                  size_t capacity, size_t *written)
{
    if (role == SIGNATURE ? !sign_verified : !user_verified) return 0x6982;
    if (role == SIGNATURE) sign_verified = false;
    if (role == DECRYPTION) {
        static const uint8_t template[] = {0xa6, 0x46, 0x7f, 0x49, 0x43, 0x86, POINT_BYTES};
        if (request->length != sizeof(template) + POINT_BYTES || memcmp(request->data, template, sizeof(template)))
            return 0x6a80;
        if (capacity < 32) return 0x6700;
        if (!initialize_key(role) || steadkey_p256_key_agree(&keys[role], request->data + sizeof(template), output))
            return 0x6a80;
        *written = 32;
    } else {
        if (request->length != 32 || capacity < 64) return 0x6700;
        if (!initialize_key(role) || steadkey_p256_key_sign_hash(&keys[role], request->data, output))
            return 0x6581;
        *written = 64;
        if (role == SIGNATURE && signatures < 0xffffff) signatures++;
    }
    return 0x9000;
}

size_t usb_ccid_openpgp_apdu(const smartcard_apdu *request, uint8_t *output, size_t capacity)
{
    if (capacity < 2) return 0;
    capacity -= 2;
    if (request->le && request->le < capacity) capacity = request->le;
    uint16_t status = 0x6d00;
    size_t size = 0;
    if (request->cla) status = 0x6e00;
    else switch (request->command) {
        case 0xa4: status = 0x9000; break;
        case 0x20: status = verify(request); break;
        case 0xca: status = get_data(request, output, capacity, &size); break;
        case 0x47: status = get_public(request, output, capacity, &size); break;
        case 0x2a:
            if (request->p1 == 0x9e && request->p2 == 0x9a)
                status = private_operation(request, SIGNATURE, output, capacity, &size);
            else if (request->p1 == 0x80 && request->p2 == 0x86)
                status = private_operation(request, DECRYPTION, output, capacity, &size);
            else status = 0x6a86;
            break;
        case 0x88:
            status = request->p1 || request->p2 ? 0x6a86 :
                     private_operation(request, AUTHENTICATION, output, capacity, &size);
            break;
    }
    output[size++] = status >> 8;
    output[size++] = status;
    return size;
}
