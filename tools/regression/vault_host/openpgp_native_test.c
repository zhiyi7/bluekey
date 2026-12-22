/* Exercise the real APDU adapter, business, permission state and native Record codec.
 * The host substitutes flash and the crypto provider; this is not a crypto known-answer test. */
#include "auth/card_pin_sessions.h"
#include "hal/random.h"
#include "protocol/openpgp_apdu.h"
#include "protocol/ccid_dispatch.h"
#include "protocol/usb_device.h"

uint16_t bluekey_settings_usb_enabled_apps(void) { return 8; }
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

int mbedtls_ct_memcmp(const void *a, const void *b, size_t n) { return memcmp(a, b, n); }
void mbedtls_platform_zeroize(void *data, size_t n) { memset(data, 0, n); }
bool bluekey_runtime_read_only(void) { return false; }
bool bluekey_device_backup_active(int64_t now) { (void)now; return false; }
int64_t platform_time_us(void) { return 0; }

static struct { uint8_t data[768]; size_t length; } vault;
static bool fail_write;

bluekey_result record_prepare_root_key(bk_scope scope, const char *name, vault_item_key *key)
{
    assert(scope == BK_SCOPE_OPENPGP && !name);
    memset(key, 0x29, sizeof(*key));
    return BLUEKEY_OK;
}

bluekey_result record_read_exact(const char *path, const vault_item_key *key, uint8_t *wire,
    size_t length, bluekey_result absent)
{
    assert(!strcmp(path, "state/pgp_state") && key->bytes[0] == 0x29);
    if (!vault.length) return absent;
    assert(length == vault.length);
    memcpy(wire, vault.data, length);
    return BLUEKEY_OK;
}

bluekey_result vault_write_item(const char *path, const vault_item_key *key, const uint8_t *wire, size_t length)
{
    assert(!strcmp(path, "state/pgp_state") && key->bytes[0] == 0x29 && length <= sizeof(vault.data));
    if (fail_write) return BLUEKEY_ERR_IO_FAILURE;
    memcpy(vault.data, wire, length);
    vault.length = length;
    return BLUEKEY_OK;
}

bluekey_result vault_delete_item(const char *path)
{
    assert(!strcmp(path, "state/pgp_state"));
    if (!vault.length) return BLUEKEY_ERR_VAULT_ITEM_NOT_FOUND;
    memset(&vault, 0, sizeof(vault));
    return BLUEKEY_OK;
}

uint32_t usb_device_serial(void) { return 0x12345678; }

bluekey_result bluekey_p256_generate(uint8_t scalar[32], uint8_t point[65])
{
    memset(scalar, 0x33, 32);
    memset(point, 0x44, 65);
    point[0] = 4;
    return BLUEKEY_OK;
}

bluekey_result bluekey_p256_key_import(bluekey_p256_key *key, bluekey_p256_usage use,
    const uint8_t *scalar, size_t length)
{
    assert(scalar[0] == 0x33 && length == 32);
    assert(use == BK_P256_DERIVE || use == BK_P256_SIGN_HASH);
    key->opaque = use + 1;
    return BLUEKEY_OK;
}

void bluekey_p256_key_clear(bluekey_p256_key *key) { key->opaque = 0; }

bluekey_result bluekey_p256_key_public(const bluekey_p256_key *key, uint8_t point[65])
{
    assert(key->opaque);
    memset(point, 0x44, 65);
    point[0] = 4;
    return BLUEKEY_OK;
}

bluekey_result bluekey_p256_key_sign_hash(const bluekey_p256_key *key,
    const uint8_t hash[32], uint8_t signature[64])
{
    assert(key->opaque == BK_P256_SIGN_HASH + 1 && !hash[0]);
    memset(signature, 0x5a, 64);
    return BLUEKEY_OK;
}

bluekey_result bluekey_p256_key_agree(const bluekey_p256_key *key,
    const uint8_t point[65], uint8_t output[32])
{
    assert(key->opaque == BK_P256_DERIVE + 1 && point[0] == 4);
    memset(output, 0x5b, 32);
    return BLUEKEY_OK;
}

static unsigned random_calls, fail_random_call;

bluekey_result random_bytes(void *output, size_t length)
{
    if (!output || !length || length > RANDOM_BYTES_MAX || ++random_calls == fail_random_call)
        return BLUEKEY_ERR_INVALID_ARGUMENT;
    memset(output, 0xaa, length);
    return BLUEKEY_OK;
}

bluekey_result bluekey_aes_block(const uint8_t *key, size_t key_length,
    const uint8_t input[16], uint8_t output[16])
{
    (void)key; (void)key_length; (void)input; (void)output;
    assert(!"OpenPGP must not use the PIV AES path");
    return BLUEKEY_ERR_CRYPTO_OPERATION_FAILED;
}

static uint8_t reply[512];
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

int main(void)
{
    const uint8_t aid[] = {0xd2, 0x76, 0, 1, 0x24, 1};
    assert(usb_ccid_openpgp_matches(aid, sizeof(aid)));
    uint8_t select[] = {0, 0xa4, 4, 0, 6, 0xd2, 0x76, 0, 1, 0x24, 1};
    assert(bluekey_ccid_dispatch_apdu(select, sizeof(select), reply, sizeof(reply)) >= 2);
    select[2] = 0;
    assert(bluekey_ccid_dispatch_apdu(select, sizeof(select), reply, sizeof(reply)) == 2);
    assert(reply[0] == 0x6a && reply[1] == 0x86);
    uint8_t extended[] = {0, 0x84, 0, 0, 0, 1, 0};
    assert(bluekey_ccid_dispatch_apdu(extended, sizeof(extended), reply, sizeof(reply)) == 258);
    assert(reply[256] == 0x90 && !reply[257]);
    extended[6] = 1;
    assert(bluekey_ccid_dispatch_apdu(extended, sizeof(extended), reply, sizeof(reply)) == 2);
    assert(reply[0] == 0x67 && !reply[1]);
    for (unsigned n = 1; n <= 256; ++n) {
        uint8_t challenge[] = {0, 0x84, 0, 0, (uint8_t)n};
        memset(reply, 0, sizeof(reply));
        assert(bluekey_ccid_dispatch_apdu(challenge, sizeof(challenge), reply, sizeof(reply)) == n + 2);
        for (unsigned i = 0; i < n; ++i) assert(reply[i] == 0xaa);
        assert(reply[n] == 0x90 && !reply[n + 1]);
    }
    fail_random_call = random_calls + 2;
    uint8_t fail_challenge[] = {0, 0x84, 0, 0, 129};
    assert(bluekey_ccid_dispatch_apdu(fail_challenge, sizeof(fail_challenge), reply, sizeof(reply)) == 2);
    assert(reply[0] == 0x6f && !reply[1] && random_calls == fail_random_call);
    fail_random_call = 0;
    uint8_t get_aid[] = {0, 0xca, 0, 0x4f, 5}, more[] = {0, 0xc0, 0, 0, 0};
    assert(bluekey_ccid_dispatch_apdu(get_aid, 5, reply, sizeof(reply)) == 7 && reply[5] == 0x61 && reply[6] == 11);
    assert(bluekey_ccid_dispatch_apdu(more, 5, reply, sizeof(reply)) == 13 && reply[11] == 0x90);
    uint8_t first[] = {0x10, 0x20, 0, 0x83, 4, '1','2','3','4'};
    uint8_t last[] = {0, 0x20, 0, 0x83, 4, '5','6','7','8'};
    assert(bluekey_ccid_dispatch_apdu(first, sizeof(first), reply, sizeof(reply)) == 2 && reply[0] == 0x90);
    assert(bluekey_ccid_dispatch_apdu(last, sizeof(last), reply, sizeof(reply)) == 2 && reply[0] == 0x90);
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
    assert(pgp_state_find_unique(&saved) == BLUEKEY_OK && !saved.signature.present &&
        !memcmp(saved.signature.timestamp, ts, sizeof(ts)));
    checked(0xda, 0, 0xc4, (const uint8_t[]){0}, 1, 0x9000);
    checked(0xda, 0, 0xd3, "reset123", 8, 0x9000);
    assert(checked(0x47, 0x80, 0, sign_reference, sizeof(sign_reference), 0x9000) == 70 && reply[5] == 4);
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

    bluekey_piv_pin_result(true, true);
    checked(0xe6, 0, 0, NULL, 0, 0x6982);
    checked(0x20, 0, 0x83, "12345678", 8, 0x9000);
    checked(0xe6, 0, 0, NULL, 0, 0x9000);
    checked(0xa4, 0, 0, NULL, 0, 0x6285);
    checked(0xff, 0, 0, NULL, 0, 0x6985);
    checked(0x44, 0, 0, NULL, 0, 0x9000);
    assert(bluekey_piv_pin_granted(true));
    assert(!vault.length && bluekey_openpgp_clear_records() == BLUEKEY_OK);
    checked(0x20, 0, 0x81, "123456", 6, 0x9000);
    checked(0x47, 0x81, 0, sign_reference, sizeof(sign_reference), 0x6a88);
    puts("PASS OpenPGP native APDU dispatch, role grants, retries, PIN change/reset, crypto outputs, count, reset isolation");
}
