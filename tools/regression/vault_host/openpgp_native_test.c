/* Exercise the real APDU adapter, business, permission state and native Record codec.
 * Flash and the original EC providers are substituted. RSA, P-384 and P-521 use the production provider. */
#include "card_vectors.h"
#include "auth/card_pin_sessions.h"
#include "hal/crypto.h"
#include "hal/random.h"
#include "protocol/openpgp_apdu.h"
#include "protocol/ccid_dispatch.h"
#include "protocol/usb_device.h"

uint16_t steadkey_settings_usb_enabled_apps(void) { return 8; }
size_t usb_device_get_info(uint8_t output[USB_DEVICE_INFO_BYTES]) { (void)output; return 0; }
uint16_t usb_device_write_config(const uint8_t *data, size_t length) { (void)data; (void)length; return 0; }
#include "record/pgp_record.h"
#include "record/record_utils.h"
#include "usecase/openpgp.h"
#include "mbedtls/constant_time.h"
#include "mbedtls/platform_util.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

bool steadkey_runtime_read_only(void) { return false; }
bool steadkey_device_backup_active(int64_t now) { (void)now; return false; }
static int64_t fake_time_us;
int64_t platform_time_us(void) { return fake_time_us; }

static struct { uint8_t data[8192]; size_t length; } vault;
static bool fail_write, fail_next_read;
static unsigned reads, writes;

steadkey_result record_prepare_root_key(steadkey_scope scope, const char *name, vault_item_key *key)
{
    assert(scope == STEADKEY_SCOPE_OPENPGP && !name);
    memset(key, 0x29, sizeof(*key));
    return STEADKEY_OK;
}

steadkey_result vault_read_item(const char *path, const vault_item_key *key, uint8_t *out, size_t capacity, size_t *length)
{
    assert(!strcmp(path, "state/pgp_state") && key->bytes[0] == 0x29);
    ++reads;
    if (fail_next_read) { fail_next_read = false; return STEADKEY_ERR_IO_FAILURE; }
    if (!vault.length) return STEADKEY_ERR_VAULT_ITEM_NOT_FOUND;
    *length = vault.length;
    if (capacity < vault.length) return STEADKEY_ERR_BUFFER_TOO_SMALL;
    memcpy(out, vault.data, vault.length);
    return STEADKEY_OK;
}

steadkey_result vault_read_item_limited(const char *path, const vault_item_key *key,
    uint8_t *out, size_t capacity, size_t limit, size_t *length)
{
    const steadkey_result rc = vault_read_item(path, key, out, capacity, length);
    if ((rc == STEADKEY_OK || rc == STEADKEY_ERR_BUFFER_TOO_SMALL) && *length > limit) {
        *length = 0;
        return STEADKEY_ERR_RECORD_FORMAT_INVALID;
    }
    return rc;
}

steadkey_result record_read_exact(const char *path, const vault_item_key *key, uint8_t *wire,
    size_t length, steadkey_result absent)
{
    assert(!strcmp(path, "state/pgp_state") && key->bytes[0] == 0x29);
    if (!vault.length) return absent;
    assert(length == vault.length);
    memcpy(wire, vault.data, length);
    return STEADKEY_OK;
}

steadkey_result vault_write_item(const char *path, const vault_item_key *key, const uint8_t *wire, size_t length)
{
    assert(!strcmp(path, "state/pgp_state") && key->bytes[0] == 0x29 && length <= sizeof(vault.data));
    ++writes;
    if (fail_write) return STEADKEY_ERR_IO_FAILURE;
    memcpy(vault.data, wire, length);
    vault.length = length;
    return STEADKEY_OK;
}

steadkey_result vault_delete_item(const char *path)
{
    assert(!strcmp(path, "state/pgp_state"));
    if (!vault.length) return STEADKEY_ERR_VAULT_ITEM_NOT_FOUND;
    memset(&vault, 0, sizeof(vault));
    return STEADKEY_OK;
}

uint32_t usb_device_serial(void) { return 0x12345678; }

steadkey_result steadkey_p256_generate(uint8_t scalar[32], uint8_t point[65])
{
    memset(scalar, 0x33, 32);
    memset(point, 0x44, 65);
    point[0] = 4;
    return STEADKEY_OK;
}

steadkey_result steadkey_p256_key_import(steadkey_p256_key *key, steadkey_p256_usage use,
    const uint8_t *scalar, size_t length)
{
    assert(scalar[0] == 0x33 && length == 32);
    assert(use == STEADKEY_P256_DERIVE || use == STEADKEY_P256_SIGN_HASH);
    key->opaque = use + 1;
    return STEADKEY_OK;
}

void steadkey_p256_key_clear(steadkey_p256_key *key) { key->opaque = 0; }

steadkey_result steadkey_p256_key_public(const steadkey_p256_key *key, uint8_t point[65])
{
    assert(key->opaque);
    memset(point, 0x44, 65);
    point[0] = 4;
    return STEADKEY_OK;
}

steadkey_result steadkey_p256_key_sign_hash(const steadkey_p256_key *key,
    const uint8_t hash[32], uint8_t signature[64])
{
    assert(key->opaque == STEADKEY_P256_SIGN_HASH + 1 && !hash[0]);
    memset(signature, 0x5a, 64);
    return STEADKEY_OK;
}

steadkey_result steadkey_p256_key_agree(const steadkey_p256_key *key,
    const uint8_t point[65], uint8_t output[32])
{
    assert(key->opaque == STEADKEY_P256_DERIVE + 1 && point[0] == 4);
    memset(output, 0x5b, 32);
    return STEADKEY_OK;
}

static uint8_t last_x25519_scalar[32];
static unsigned touch_calls;
static bool touch_allow = true;

bool usb_ccid_card_active(void) { return true; }
bool usb_card_confirm_touch(int64_t timeout, bool (*valid)(uint32_t), uint32_t epoch)
{
    (void)timeout;
    ++touch_calls;
    return touch_allow && valid(epoch);
}

steadkey_result steadkey_ed25519_generate(uint8_t seed[32], uint8_t pub[32])
{
    memset(seed, 0x61, 32);
    memset(pub, 0x62, 32);
    return STEADKEY_OK;
}
steadkey_result steadkey_ed25519_public_key(const uint8_t seed[32], uint8_t pub[32])
{
    memset(pub, (uint8_t)(seed[0] + 1), 32);
    return STEADKEY_OK;
}
steadkey_result steadkey_ed25519_sign(const uint8_t seed[32], const uint8_t *msg, size_t len, uint8_t sig[64])
{
    (void)msg; (void)len;
    memset(sig, seed[0], 64);
    return STEADKEY_OK;
}
steadkey_result steadkey_x25519_generate(uint8_t scalar[32], uint8_t pub[32])
{
    memset(scalar, 0x71, 32);
    memset(pub, 0x72, 32);
    return STEADKEY_OK;
}
steadkey_result steadkey_x25519_public_key(const uint8_t scalar[32], uint8_t pub[32])
{
    memcpy(last_x25519_scalar, scalar, 32);
    memset(pub, 0x72, 32);
    return STEADKEY_OK;
}
steadkey_result steadkey_x25519_agree(const uint8_t scalar[32], const uint8_t peer[32], uint8_t shared[32])
{
    memcpy(last_x25519_scalar, scalar, 32);
    (void)peer;
    memset(shared, 0x73, 32);
    return STEADKEY_OK;
}

static unsigned random_calls, fail_random_call;

steadkey_result random_bytes(void *output, size_t length)
{
    if (!output || !length || length > RANDOM_BYTES_MAX || ++random_calls == fail_random_call)
        return STEADKEY_ERR_INVALID_ARGUMENT;
    memset(output, 0xaa, length);
    return STEADKEY_OK;
}

steadkey_result steadkey_aes_block(const uint8_t *key, size_t key_length,
    const uint8_t input[16], uint8_t output[16])
{
    (void)key; (void)key_length; (void)input; (void)output;
    assert(!"OpenPGP must not use the PIV AES path");
    return STEADKEY_ERR_CRYPTO_OPERATION_FAILED;
}

static uint8_t reply[600];
static size_t checked(uint8_t ins, uint8_t p1, uint8_t p2,
    const void *data, size_t length, uint16_t expected)
{
    const smartcard_apdu apdu = {.command = ins, .p1 = p1, .p2 = p2, .data = data, .length = length};
    const size_t n = usb_ccid_openpgp_apdu(&apdu, reply, sizeof(reply));
    assert(n >= 2);
    const uint16_t status = (uint16_t)((uint16_t)reply[n - 2] << 8 | reply[n - 1]);
    if (status != expected) fprintf(stderr, "OpenPGP instruction %02x returned %04x, expected %04x\n", ins, status, expected);
    assert(status == expected);
    return n - 2;
}

int main(int argc, char **argv)
{
    const uint8_t aid[] = {0xd2, 0x76, 0, 1, 0x24, 1};
    assert(usb_ccid_openpgp_matches(aid, sizeof(aid)));
    uint8_t select[] = {0, 0xa4, 4, 0, 6, 0xd2, 0x76, 0, 1, 0x24, 1};
    assert(steadkey_ccid_dispatch_apdu(select, sizeof(select), reply, sizeof(reply)) >= 2);
    select[2] = 0;
    assert(steadkey_ccid_dispatch_apdu(select, sizeof(select), reply, sizeof(reply)) == 2);
    assert(reply[0] == 0x6a && reply[1] == 0x86);
    uint8_t extended[] = {0, 0x84, 0, 0, 0, 1, 0};
    assert(steadkey_ccid_dispatch_apdu(extended, sizeof(extended), reply, sizeof(reply)) == 258);
    assert(reply[256] == 0x90 && !reply[257]);
    extended[6] = 1;
    assert(steadkey_ccid_dispatch_apdu(extended, sizeof(extended), reply, sizeof(reply)) == 2);
    assert(reply[0] == 0x67 && !reply[1]);
    for (unsigned n = 1; n <= 256; ++n) {
        uint8_t challenge[] = {0, 0x84, 0, 0, (uint8_t)n};
        memset(reply, 0, sizeof(reply));
        assert(steadkey_ccid_dispatch_apdu(challenge, sizeof(challenge), reply, sizeof(reply)) == n + 2);
        for (unsigned i = 0; i < n; ++i) assert(reply[i] == 0xaa);
        assert(reply[n] == 0x90 && !reply[n + 1]);
    }
    fail_random_call = random_calls + 2;
    uint8_t fail_challenge[] = {0, 0x84, 0, 0, 129};
    assert(steadkey_ccid_dispatch_apdu(fail_challenge, sizeof(fail_challenge), reply, sizeof(reply)) == 2);
    assert(reply[0] == 0x6f && !reply[1] && random_calls == fail_random_call);
    fail_random_call = 0;
    uint8_t get_aid[] = {0, 0xca, 0, 0x4f, 5}, more[] = {0, 0xc0, 0, 0, 0};
    assert(steadkey_ccid_dispatch_apdu(get_aid, 5, reply, sizeof(reply)) == 7 && reply[5] == 0x61 && reply[6] == 11);
    assert(steadkey_ccid_dispatch_apdu(more, 5, reply, sizeof(reply)) == 13 && reply[11] == 0x90);
    uint8_t first[] = {0x10, 0x20, 0, 0x83, 4, '1','2','3','4'};
    uint8_t last[] = {0, 0x20, 0, 0x83, 4, '5','6','7','8'};
    assert(steadkey_ccid_dispatch_apdu(first, sizeof(first), reply, sizeof(reply)) == 2 && reply[0] == 0x90);
    assert(steadkey_ccid_dispatch_apdu(last, sizeof(last), reply, sizeof(reply)) == 2 && reply[0] == 0x90);
    usb_ccid_openpgp_reset();
    checked(0xa4, 0, 0, NULL, 0, 0x9000);
    assert(checked(0xf1, 0, 0, NULL, 0, 0x9000) == 3 && reply[0] == 5);
    assert(checked(0xca, 0, 0x4f, NULL, 0, 0x9000) == 16 &&
        !memcmp(reply + 10, "\x12\x34\x56\x78", 4));

    const uint8_t sign_reference[] = {0xb6, 0}, decrypt_reference[] = {0xb8, 0}, auth_reference[] = {0xa4, 0};
    checked(0x47, 0x80, 0, sign_reference, sizeof(sign_reference), 0x6982);
    checked(0x20, 0, 0x83, "wrongpin", 8, 0x63c2);
    usb_ccid_openpgp_reset();
    checked(0x20, 0, 0x83, NULL, 0, 0x63c2);
    checked(0x20, 0, 0x83, "12345678", 8, 0x9000);
    const uint8_t p256[] = {0x13, 0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7};
    checked(0xda, 0, 0xc1, p256, sizeof(p256), 0x9000);
    checked(0xda, 0, 0xc2, p256, sizeof(p256), 0x6a80);
    checked(0xda, 0, 0x5b, "Test User", 9, 0x9000);
    const uint8_t ts[] = {1, 2, 3, 4};
    checked(0xda, 0, 0xce, ts, sizeof(ts), 0x9000);
    pgp_storage_state saved;
    assert(pgp_state_find_unique(&saved) == STEADKEY_OK && saved.signature.origin == PGP_KEY_ABSENT &&
        !memcmp(saved.signature.timestamp, ts, sizeof(ts)));
    checked(0xda, 0, 0xc4, (const uint8_t[]){0}, 1, 0x9000);
    checked(0xda, 0, 0xd3, "reset123", 8, 0x9000);
    assert(checked(0x47, 0x80, 0, sign_reference, sizeof(sign_reference), 0x9000) == 70 && reply[5] == 4);
    const unsigned before_short = writes;
    for (unsigned le = 37; le < 70; ++le) {
        const smartcard_apdu short_request = {.command = 0x47, .p1 = 0x80,
            .data = sign_reference, .length = 2, .le = le};
        assert(usb_ccid_openpgp_apdu(&short_request, reply, sizeof(reply)) == 2);
        assert(reply[0] == 0x67 && reply[1] == 0 && writes == before_short);
    }
    /* Convert the generated P-256 fixture into the old 57-byte per-role layout. */
    assert(vault.data[0] == 2 && vault.length == 539);
    vault.data[0] = 1;
    for (size_t i = 0; i < 3; ++i) {
        vault.data[11 + i * 57] = vault.data[11 + i * 59];
        memmove(vault.data + 12 + i * 57, vault.data + 14 + i * 59, 56);
    }
    memmove(vault.data + 182, vault.data + 188, vault.length - 188);
    vault.length -= 6;
    assert(pgp_state_find_unique(&saved) == STEADKEY_OK && saved.signature.origin == PGP_KEY_GENERATED &&
           saved.signature.algorithm == PGP_ALG_P256 && saved.signature.scalar[0] == 0x33 &&
           saved.signature.uif == 0 && saved.pw1_length == 6);
    checked(0x47, 0x80, 0, decrypt_reference, sizeof(decrypt_reference), 0x9000);
    checked(0x47, 0x80, 0, auth_reference, sizeof(auth_reference), 0x9000);
    usb_ccid_openpgp_reset();
    assert(checked(0x47, 0x81, 0, sign_reference, sizeof(sign_reference), 0x9000) == 70 && reply[5] == 4);

    const uint8_t digest[32] = {0};
    checked(0x20, 0, 0x81, "123456", 6, 0x9000);
    checked(0x88, 0, 0, digest, sizeof(digest), 0x6982);
    assert(checked(0x2a, 0x9e, 0x9a, digest, sizeof(digest), 0x9000) == 64 && reply[0] == 0x5a);
    checked(0x2a, 0x9e, 0x9a, digest, sizeof(digest), 0x6982);
    assert(checked(0xca, 0, 0x7a, NULL, 0, 0x9000) == 7 && reply[6] == 1);
    checked(0x20, 0, 0x82, "123456", 6, 0x9000);
    assert(checked(0x88, 0, 0, digest, sizeof(digest), 0x9000) == 64);
    const uint8_t agreement[72] = {0xa6, 0x46, 0x7f, 0x49, 0x43, 0x86, 65, 4};
    assert(checked(0x2a, 0x80, 0x86, agreement, sizeof(agreement), 0x9000) == 32 && reply[0] == 0x5b);

    checked(0x24, 0, 0x81, "123456246813", 12, 0x9000);
    checked(0x2c, 0, 0x81, "wrong123963852", 14, 0x63c2);
    checked(0x2c, 0, 0x81, "reset123963852", 14, 0x9000);
    checked(0x20, 0, 0x81, "963852", 6, 0x9000);
    fail_write = true;
    assert(checked(0x2a, 0x9e, 0x9a, digest, sizeof(digest), 0x6581) == 0);
    fail_write = false;
    assert(checked(0xca, 0, 0x7a, NULL, 0, 0x9000) == 7 && reply[6] == 1);

    steadkey_piv_pin_result(true, true);
    checked(0xe6, 0, 0, NULL, 0, 0x6982);
    checked(0x20, 0, 0x83, "12345678", 8, 0x9000);
    checked(0xe6, 0, 0, NULL, 0, 0x9000);
    checked(0xa4, 0, 0, NULL, 0, 0x6285);
    checked(0xff, 0, 0, NULL, 0, 0x6985);
    checked(0x44, 0, 0, NULL, 0, 0x9000);
    assert(steadkey_piv_pin_granted(true));
    assert(!vault.length && steadkey_openpgp_clear_records() == STEADKEY_OK);
    checked(0x20, 0, 0x81, "123456", 6, 0x9000);
    checked(0x47, 0x81, 0, sign_reference, sizeof(sign_reference), 0x6a88);

    /* Ed25519 / X25519 algorithm switch, 0xDB import (including Cv25519 BE->LE), UIF 0xD6..0xD8, 0xFA, 0x6E. */
    checked(0x20, 0, 0x83, "12345678", 8, 0x9000);
    checked(0x20, 0, 0x81, "123456", 6, 0x9000);
    checked(0x20, 0, 0x82, "123456", 6, 0x9000);
    assert(checked(0xca, 0, 0xc0, NULL, 0, 0x9000) == 10 && reply[6] == 0 && reply[7] == 255);
    uint8_t url[256], login[256];
    memset(url, 'u', sizeof(url));
    memset(login, 'l', sizeof(login));
    checked(0xda, 0x5f, 0x50, url, 64, 0x9000);
    checked(0xda, 0, 0x5e, login, 40, 0x9000);
    assert(vault.data[0] == 2);
    checked(0xda, 0x5f, 0x50, url, 255, 0x9000);
    assert(vault.data[0] == 4 && checked(0xca, 0, 0x5e, NULL, 0, 0x9000) == 40 && !memcmp(reply, login, 40));
    checked(0xda, 0, 0x5e, login, 255, 0x9000);
    checked(0xda, 0x5f, 0x50, url, 256, 0x6700);
    checked(0xda, 0, 0x5e, login, 256, 0x6700);
    assert(checked(0xca, 0x5f, 0x50, NULL, 0, 0x9000) == 255 && !memcmp(reply, url, 255));
    checked(0xda, 0x5f, 0x50, NULL, 0, 0x9000);
    assert(checked(0xca, 0, 0x5e, NULL, 0, 0x9000) == 255 && !memcmp(reply, login, 255));
    checked(0xda, 0, 0x5e, NULL, 0, 0x9000);
    assert(vault.data[0] == 2);
    const smartcard_apdu short_fa = {.command = 0xca, .p2 = 0xfa, .le = 192};
    assert(usb_ccid_openpgp_apdu(&short_fa, reply, sizeof(reply)) == 2 && reply[0] == 0x67 && !reply[1]);
    assert(checked(0xca, 0, 0xfa, NULL, 0, 0x9000) == 193 && reply[0] == 0xfa && reply[1] == 0x81 && reply[2] == 190);
    size_t pos = 3;
    for (uint8_t tag = 0xc1; tag <= 0xc3; ++tag) {
        assert(reply[pos] == tag && reply[pos + 1] == 9 && reply[pos + 2] == (tag == 0xc2 ? 0x12 : 0x13));
        pos += 11;
        for (unsigned oid = 0x22; oid <= 0x23; ++oid) {
            assert(!memcmp(reply + pos, (uint8_t[]){tag, 6, tag == 0xc2 ? 0x12 : 0x13,
                                                    0x2b, 0x81, 4, 0, oid}, 8));
            pos += 8;
        }
        assert(reply[pos] == tag && reply[pos + 1] == (tag == 0xc2 ? 11 : 10) &&
               reply[pos + 2] == (tag == 0xc2 ? 0x12 : 0x16));
        pos += 2 + reply[pos + 1];
        for (unsigned bits = 8; bits <= 16; bits += 4) {
            assert(!memcmp(reply + pos, (uint8_t[]){tag, 6, 1, bits, 0, 0, 17, 0}, 8));
            pos += 8;
        }
    }
    assert(pos == 193);
    const uint8_t ed25519_attr[] = {0x16, 0x2b, 0x06, 0x01, 0x04, 0x01, 0xda, 0x47, 0x0f, 0x01};
    const uint8_t x25519_attr[] = {0x12, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x97, 0x55, 0x01, 0x05, 0x01};
    checked(0xda, 0, 0xc1, ed25519_attr, sizeof(ed25519_attr), 0x9000);
    checked(0xda, 0, 0xc2, x25519_attr, sizeof(x25519_attr), 0x9000);
    checked(0xda, 0, 0xc3, ed25519_attr, sizeof(ed25519_attr), 0x9000);
    checked(0xda, 0, 0xc2, ed25519_attr, sizeof(ed25519_attr), 0x6a80);
    checked(0xda, 0, 0xc1, x25519_attr, sizeof(x25519_attr), 0x6a80);
    assert(checked(0x47, 0x80, 0, sign_reference, sizeof(sign_reference), 0x9000) == 37 &&
           reply[4] == 32 && reply[5] == 0x62);
    /* Sign arbitrary-length Ed25519 message (e.g. 48 bytes). */
    const uint8_t msg48[48] = {1, 2, 3};
    assert(checked(0x2a, 0x9e, 0x9a, msg48, sizeof(msg48), 0x9000) == 64 && reply[0] == 0x61);
    /* 0xDB import Cv25519 big-endian key; verify stored scalar is reversed to little-endian. */
    uint8_t imp_x[44] = {0x4d, 42, 0xb8, 0x00, 0x7f, 0x48, 2, 0x92, 32, 0x5f, 0x48, 32};
    for (unsigned i = 0; i < 32; ++i) imp_x[12 + i] = (uint8_t)i;
    checked(0xdb, 0x3f, 0xff, imp_x, sizeof(imp_x), 0x9000);
    assert(checked(0x47, 0x81, 0, decrypt_reference, sizeof(decrypt_reference), 0x9000) == 37 &&
           last_x25519_scalar[0] == 31 && last_x25519_scalar[31] == 0);
    const uint8_t agree_x[39] = {0xa6, 0x25, 0x7f, 0x49, 0x22, 0x86, 32, 9};
    assert(checked(0x2a, 0x80, 0x86, agree_x, sizeof(agree_x), 0x9000) == 32 && reply[0] == 0x73);
    /* 0xDB import Ed25519 key into AUT and authenticate. */
    uint8_t imp_ed[44] = {0x4d, 42, 0xa4, 0x00, 0x7f, 0x48, 2, 0x92, 32, 0x5f, 0x48, 32};
    memset(imp_ed + 12, 0x88, 32);
    uint8_t fingerprint[20] = {1};
    checked(0xda, 0, 0xc9, fingerprint, sizeof(fingerprint), 0x9000);
    checked(0xda, 0, 0xd0, ts, sizeof(ts), 0x9000);
    checked(0xdb, 0x3f, 0xff, imp_ed, sizeof(imp_ed), 0x9000);
    assert(pgp_state_find_unique(&saved) == STEADKEY_OK && saved.authentication.origin == PGP_KEY_IMPORTED &&
           !memcmp(saved.authentication.fingerprint, (uint8_t[20]){0}, 20) &&
           !memcmp(saved.authentication.timestamp, (uint8_t[4]){0}, 4));
    assert(checked(0x88, 0, 0, msg48, sizeof(msg48), 0x9000) == 64 && reply[0] == 0x88);
    /* UIF 0xD6..0xD8: off -> on (touch enforced) -> cached -> fixed (immutable). */
    checked(0x20, 0, 0x81, "123456", 6, 0x9000);
    const uint8_t uif_on[2] = {1, 0x20}, uif_off[2] = {0, 0x20}, uif_fixed[2] = {2, 0x20};
    checked(0xda, 0, 0xd6, uif_on, 2, 0x9000);
    assert(checked(0xca, 0, 0xd6, NULL, 0, 0x9000) == 2 && reply[0] == 1 && reply[1] == 0x20);
    touch_calls = 0;
    fail_next_read = true;
    const unsigned before_error = reads;
    checked(0x2a, 0x9e, 0x9a, msg48, sizeof(msg48), 0x6581);
    assert(reads == before_error + 1 && touch_calls == 0);
    checked(0x2a, 0x9e, 0x9a, msg48, sizeof(msg48), 0x6982);
    assert(!touch_calls);
    checked(0x20, 0, 0x83, "12345678", 8, 0x9000);
    checked(0x20, 0, 0x81, "123456", 6, 0x9000);
    touch_allow = false;
    checked(0x2a, 0x9e, 0x9a, msg48, sizeof(msg48), 0x6982);
    assert(touch_calls == 1);
    touch_allow = true;
    checked(0x2a, 0x9e, 0x9a, msg48, sizeof(msg48), 0x9000);
    assert(touch_calls == 2);
    /* UIF=Cached (3): first use touches, within 15s reuses cache, expiry & reset require touch again. */
    const uint8_t uif_cached[2] = {3, 0x20};
    checked(0xda, 0, 0xd6, uif_cached, 2, 0x9000);
    assert(checked(0xca, 0, 0xd6, NULL, 0, 0x9000) == 2 && reply[0] == 3 && reply[1] == 0x20);
    touch_calls = 0;
    fake_time_us = 1000000;
    checked(0x20, 0, 0x81, "123456", 6, 0x9000);
    checked(0x2a, 0x9e, 0x9a, msg48, sizeof(msg48), 0x9000);
    assert(touch_calls == 1);
    fake_time_us = 15999999;
    checked(0x20, 0, 0x81, "123456", 6, 0x9000);
    checked(0x2a, 0x9e, 0x9a, msg48, sizeof(msg48), 0x9000);
    assert(touch_calls == 1);
    fake_time_us = 16000000;
    checked(0x20, 0, 0x81, "123456", 6, 0x9000);
    checked(0x2a, 0x9e, 0x9a, msg48, sizeof(msg48), 0x9000);
    assert(touch_calls == 2);
    usb_ccid_openpgp_reset();
    checked(0x20, 0, 0x83, "12345678", 8, 0x9000);
    checked(0x20, 0, 0x81, "123456", 6, 0x9000);
    fake_time_us = 16000001;
    checked(0x2a, 0x9e, 0x9a, msg48, sizeof(msg48), 0x9000);
    assert(touch_calls == 3);
    checked(0xda, 0, 0xd6, uif_fixed, 2, 0x9000);
    checked(0xda, 0, 0xd6, uif_off, 2, 0x6985);
    /* Verify 0x6E reports Extended Capabilities byte 0 = 0x75. */
    const size_t n = checked(0xca, 0, 0x6e, NULL, 0, 0x9000);
    assert(n > 40 && reply[0] == 0x6e && reply[1] == 0x81 && reply[2] == n - 3);
    assert(!memcmp(reply + 35, (uint8_t[]){0xc0, 10, 0x75}, 3));
    assert(!memcmp(reply + n - 8, (uint8_t[]){0xde, 6, 1, 1, 2, 2, 3, 2}, 8));
    /* Exercise OpenPGP RSA-2048 generation (0x47 0x80), readback, and signing. */
    {
        assert(psa_crypto_init() == PSA_SUCCESS);
        assert(!steadkey_openpgp_clear_records());
        usb_ccid_openpgp_reset();
        checked(0x20, 0, 0x83, "12345678", 8, 0x9000);
        const uint8_t rsa2048_attr[] = {1, 8, 0, 0, 17, 0};
        checked(0xda, 0, 0xc1, rsa2048_attr, sizeof(rsa2048_attr), 0x9000);
        assert(checked(0x47, 0x80, 0, sign_reference, sizeof(sign_reference), 0x9000) == 270);
        assert(!memcmp(reply, (uint8_t[]){0x7f, 0x49, 0x82, 0x01, 0x09, 0x81, 0x82, 0x01, 0x00}, 9));
        uint8_t generated_pub[270];
        memcpy(generated_pub, reply, sizeof(generated_pub));
        assert(checked(0x47, 0x81, 0, sign_reference, sizeof(sign_reference), 0x9000) == 270);
        assert(!memcmp(reply, generated_pub, sizeof(generated_pub)));
        assert(pgp_state_find_unique(&saved) == STEADKEY_OK &&
               saved.signature.origin == PGP_KEY_GENERATED && saved.signature.algorithm == PGP_ALG_RSA2048);
        checked(0x20, 0, 0x81, "123456", 6, 0x9000);
        const uint8_t digest_info[] = {
            0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
            0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20,
            1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
            17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32
        };
        assert(checked(0x2a, 0x9e, 0x9a, digest_info, sizeof(digest_info), 0x9000) == 256);
    }
    for (unsigned width = 48; width <= 66; width += 18) {
        assert(!steadkey_openpgp_clear_records());
        usb_ccid_openpgp_reset();
        checked(0x20, 0, 0x83, "12345678", 8, 0x9000);
        const uint8_t attr[] = {0x13, 0x2b, 0x81, 4, 0, width == 48 ? 0x22 : 0x23};
        const size_t header = width == 48 ? 5 : 7, point = width * 2 + 1;
        for (unsigned auth = 0; auth < 2; ++auth) {
            const size_t hash = width == 48 && !auth ? 48 : 64;
            const psa_algorithm_t alg = PSA_ALG_ECDSA(hash == 48 ? PSA_ALG_SHA_384 : PSA_ALG_SHA_512);
            const uint8_t *ref = auth ? auth_reference : sign_reference;
            checked(0xda, 0, auth ? 0xc3 : 0xc1, attr, sizeof(attr), 0x9000);
            assert(checked(0x47, 0x80, 0, ref, 2, 0x9000) == point + header);
            uint8_t pub[140], digest[64] = {0x5c};
            memcpy(pub, reply, point + header);
            assert(checked(0x47, 0x81, 0, ref, 2, 0x9000) == point + header);
            assert(!memcmp(pub, reply, point + header));
            psa_key_attributes_t a = PSA_KEY_ATTRIBUTES_INIT;
            psa_set_key_type(&a, PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_SECP_R1));
            psa_set_key_algorithm(&a, alg);
            psa_set_key_usage_flags(&a, PSA_KEY_USAGE_VERIFY_HASH);
            mbedtls_svc_key_id_t pk = MBEDTLS_SVC_KEY_ID_INIT;
            assert(!psa_import_key(&a, pub + header, point, &pk));
            checked(0x20, 0, auth ? 0x82 : 0x81, "123456", 6, 0x9000);
            checked(auth ? 0x88 : 0x2a, auth ? 0 : 0x9e, auth ? 0 : 0x9a, digest, 32, 0x6700);
            if (width == 66)
                checked(auth ? 0x88 : 0x2a, auth ? 0 : 0x9e, auth ? 0 : 0x9a, digest, 48, 0x6700);
            assert(checked(auth ? 0x88 : 0x2a, auth ? 0 : 0x9e, auth ? 0 : 0x9a,
                           digest, hash, 0x9000) == width * 2);
            assert(!psa_verify_hash(pk, alg, digest, hash, reply, width * 2));
            assert(!psa_destroy_key(pk));
        }
        const uint8_t ecdh_attr[] = {0x12, 0x2b, 0x81, 4, 0, attr[5]};
        checked(0xda, 0, 0xc2, ecdh_attr, sizeof(ecdh_attr), 0x9000);
        uint8_t pub[140];
        assert(checked(0x47, 0x80, 0, decrypt_reference, 2, 0x9000) == point + header);
        memcpy(pub, reply, point + header);
        assert(checked(0x47, 0x81, 0, decrypt_reference, 2, 0x9000) == point + header);
        assert(!memcmp(pub, reply, point + header));

        /* With peer scalar 1, ECDH returns the generated public key's X coordinate. */
        uint8_t one[66] = {0}, request[143] = {0xa6};
        one[width - 1] = 1;
        const size_t prefix = width == 48 ? 2 : 3;
        if (prefix == 3) request[1] = 0x81;
        request[prefix - 1] = point + header;
        memcpy(request + prefix, pub, header);
        assert(!steadkey_nist_public(width, one, NULL, request + prefix + header));
        checked(0x20, 0, 0x82, "123456", 6, 0x9000);
        assert(checked(0x2a, 0x80, 0x86, request, prefix + header + point, 0x9000) == width);
        assert(!memcmp(reply, pub + header + 1, width));
    }
    if (argc == 2 && !strcmp(argv[1], "--vectors")) {
        assert(!steadkey_openpgp_clear_records());
        usb_ccid_openpgp_reset();
        card_vectors(usb_ccid_openpgp_apdu);
    }
    puts("PASS OpenPGP native APDU dispatch, role grants, retries, PIN change/reset, Ed25519/X25519, RSA-2048 gen, 0xDB import, UIF 0xD6..0xD8 (incl. cached), count, reset isolation");
}
