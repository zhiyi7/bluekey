#include "auth/credential_sessions.h"
#include "protocol/fido_cbor.h"
#include "auth/ctap_token.h"
#include "hal/platform_runtime.h"

/* Single-threaded target; production links the board lock. */
void platform_private_link_lock(void) {}
void platform_private_link_unlock(void) {}
#include "protocol/cbor.h"
#include "hal/crypto_backend.h"
#include "hal/curve25519.h"
#include "hal/random.h"
#include "usecase/settings.h"
#include "usecase/fido.h"
#include "usecase/piv.h"
#include "usecase/card.h"
#include "usecase/item_access.h"
#include "usecase/login.h"
#include "usecase/note.h"
#include "usecase/shortcut.h"
#include "usecase/pin_vault.h"
#include "record/steadkey_record_namespace.h"
#include "record/pin_record.h"
#include "bootstrap.h"
#include "hal/ble_platform.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if defined(__linux__)
#include <sys/random.h>
#endif
#include "mbedtls/platform_util.h"
#include "nvs.h"
#include "psa/crypto.h"

enum { RESIDENT_ID_BYTES = sizeof(((passkey_credential_id *)0)->bytes) };

/* Host fixture entropy only; firmware crypto and persisted records are real. */
static bool fail_entropy;

steadkey_result random_bytes(void *out, size_t length)
{
    if (!out || !length || length > RANDOM_BYTES_MAX) return STEADKEY_ERR_INVALID_ARGUMENT;
    if (fail_entropy) {
        memset(out, 0xa5, length);
        return STEADKEY_ERR_RANDOM_GENERATION_FAILED;
    }
#if defined(__linux__)
    if (getrandom(out, length, 0) != (ssize_t)length) {
        memset(out, 0, length);
        return STEADKEY_ERR_IO_FAILURE;
    }
#else
    arc4random_buf(out, length);
#endif
    return STEADKEY_OK;
}

steadkey_result random_bytes_at(void *out, size_t capacity, size_t offset, size_t length)
{
    if (!out || offset > capacity || length > capacity - offset) return STEADKEY_ERR_INVALID_ARGUMENT;
    return random_bytes((uint8_t *)out + offset, length);
}

void board_event(uint8_t event) { (void)event; }

/* Minimal stubs for BLE / management symbols referenced by credential sessions */
void steadkey_device_backup_abort(void) {}
void steadkey_private_backup_new_grant(void) {}
bool steadkey_device_backup_active(int64_t now) { (void)now; return false; }
steadkey_result protection_bonds_reset(bool erase_all, bool preserve_bonds)
{
    (void)erase_all; (void)preserve_bonds;
    return STEADKEY_OK;
}
bool relay_is_ready(void) { return false; }

uint16_t platform_usb_supported_apps(void) { return 0x202; }
static unsigned touch_requests;
static bool revoke_during_touch;

static ctap_touch test_touch(void *context)
{
    (void)context;
    ++touch_requests;
    if (revoke_during_touch) steadkey_ctap_token_clear();
    return CTAP_TOUCHED;
}
static bool test_cancelled(void *context) { (void)context; return false; }
static void test_succeeded(void) {}

static ctap_ui usb_ui(ctap_pin_cache *cache)
{
    return (ctap_ui){
        .touch = test_touch,
        .cancelled = test_cancelled,
        .succeeded = test_succeeded,
        .usb_fido = true,
        .pin_cache = cache,
        .reset_allowed_until = INT64_MAX,
    };
}

static ctap_ui ble_ui(ctap_pin_cache *cache)
{
    return (ctap_ui){
        .touch = test_touch,
        .cancelled = test_cancelled,
        .succeeded = test_succeeded,
        .standard_fido = true,
        .pin_cache = cache,
    };
}

static void aes_cbc_op(bool encrypt, const uint8_t *key, size_t key_len, const uint8_t iv[16],
                       const uint8_t *in, uint8_t *out, size_t len)
{
    mbedtls_svc_key_id_t id = MBEDTLS_SVC_KEY_ID_INIT;
    psa_cipher_operation_t op = PSA_CIPHER_OPERATION_INIT;
    size_t written = 0, final = 0;
    uint8_t tail[16];
    assert(!steadkey_import_key(PSA_KEY_TYPE_AES, PSA_ALG_CBC_NO_PADDING,
                               encrypt ? PSA_KEY_USAGE_ENCRYPT : PSA_KEY_USAGE_DECRYPT,
                               key, key_len, &id));
    assert(!(encrypt ? psa_cipher_encrypt_setup(&op, id, PSA_ALG_CBC_NO_PADDING)
                     : psa_cipher_decrypt_setup(&op, id, PSA_ALG_CBC_NO_PADDING)));
    assert(!psa_cipher_set_iv(&op, iv, 16));
    assert(!psa_cipher_update(&op, in, len, out, len, &written));
    assert(!psa_cipher_finish(&op, tail, sizeof(tail), &final));
    assert(written + final == len);
    if (final) memcpy(out + written, tail, final);
    psa_cipher_abort(&op);
    psa_destroy_key(id);
}

static void ppuat_decrypt_field(const uint8_t ppuat[32], const char *info,
                                const uint8_t enc[32], uint8_t plain[16])
{
    static const uint8_t salt[32] = {0};
    uint8_t prk[32], okm[32], labeled[32];
    size_t info_len = strlen(info);
    memcpy(labeled, info, info_len);
    labeled[info_len] = 0x01;
    assert(!steadkey_hmac(STEADKEY_HASH_SHA256, salt, sizeof(salt), ppuat, 32, prk));
    assert(!steadkey_hmac(STEADKEY_HASH_SHA256, prk, sizeof(prk), labeled, info_len + 1, okm));
    aes_cbc_op(false, okm, 16, enc, enc + 16, plain, 16);
}

static void write_cose_ecdh(cbor_writer *w, const uint8_t pub[65])
{
    cbor_head(w, 5, 5);
    cbor_int(w, 1); cbor_int(w, 2);
    cbor_int(w, 3); cbor_int(w, -25);
    cbor_int(w, -1); cbor_int(w, 1);
    cbor_int(w, -2); cbor_bytes(w, pub + 1, 32);
    cbor_int(w, -3); cbor_bytes(w, pub + 33, 32);
}

static void establish_pin_v2_secret(const ctap_ui *ui, uint8_t client_pub[65], uint8_t secret[64])
{
    uint8_t req[64], rsp[CTAP_LIMIT];
    req[0] = 0x06;
    cbor_writer w = {.data = req + 1, .capacity = sizeof(req) - 1};
    cbor_head(&w, 5, 2);
    cbor_int(&w, 1); cbor_int(&w, 2);
    cbor_int(&w, 2); cbor_int(&w, 2);
    size_t n = steadkey_fido_cbor_request(req, 1 + w.length, rsp, ui);
    assert(n > 1 && rsp[0] == 0x00);
    cbor_item body = {0};
    assert(cbor_parse(rsp + 1, n - 1, &body));
    cbor_item key = cbor_key(body, 1);
    cbor_item x = cbor_key(key, -2), y = cbor_key(key, -3);
    assert(x.length == 32 && y.length == 32);
    uint8_t auth_pub[65] = {4};
    memcpy(auth_pub + 1, x.data, 32);
    memcpy(auth_pub + 33, y.data, 32);

    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&attr, 256);
    psa_set_key_algorithm(&attr, PSA_ALG_ECDH);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_DERIVE);
    mbedtls_svc_key_id_t priv = MBEDTLS_SVC_KEY_ID_INIT;
    assert(psa_generate_key(&attr, &priv) == PSA_SUCCESS);
    size_t pub_len = 0, raw_len = 0;
    uint8_t raw[32], prk[32];
    assert(psa_export_public_key(priv, client_pub, 65, &pub_len) == PSA_SUCCESS && pub_len == 65);
    assert(psa_raw_key_agreement(PSA_ALG_ECDH, priv, auth_pub, sizeof(auth_pub), raw, sizeof(raw), &raw_len) == PSA_SUCCESS);
    psa_destroy_key(priv);

    static const uint8_t salt[32] = {0};
    static const uint8_t hmac_info[] = "CTAP2 HMAC key\x01";
    static const uint8_t aes_info[] = "CTAP2 AES key\x01";
    assert(!steadkey_hmac(STEADKEY_HASH_SHA256, salt, sizeof(salt), raw, 32, prk));
    assert(!steadkey_hmac(STEADKEY_HASH_SHA256, prk, 32, hmac_info, sizeof(hmac_info) - 1, secret));
    assert(!steadkey_hmac(STEADKEY_HASH_SHA256, prk, 32, aes_info, sizeof(aes_info) - 1, secret + 32));
}

static uint8_t pin_v2_set_or_change(const ctap_ui *ui, const char *old_pin, const char *new_pin)
{
    uint8_t pub[65], secret[64];
    establish_pin_v2_secret(ui, pub, secret);

    uint8_t padded[64] = {0};
    memcpy(padded, new_pin, strlen(new_pin));
    uint8_t new_enc[80];
    assert(random_bytes(new_enc, 16) == STEADKEY_OK);
    aes_cbc_op(true, secret + 32, 32, new_enc, padded, new_enc + 16, 64);

    uint8_t old_enc[32];
    uint8_t auth_msg[112];
    memcpy(auth_msg, new_enc, 80);
    size_t auth_len = 80;
    if (old_pin) {
        uint8_t old_hash[32];
        assert(!steadkey_sha256((const uint8_t *)old_pin, strlen(old_pin), old_hash));
        assert(random_bytes(old_enc, 16) == STEADKEY_OK);
        aes_cbc_op(true, secret + 32, 32, old_enc, old_hash, old_enc + 16, 16);
        memcpy(auth_msg + 80, old_enc, 32);
        auth_len = 112;
    }
    uint8_t mac[32];
    assert(!steadkey_hmac(STEADKEY_HASH_SHA256, secret, 32, auth_msg, auth_len, mac));

    uint8_t req[300], rsp[CTAP_LIMIT];
    req[0] = 0x06;
    cbor_writer w = {.data = req + 1, .capacity = sizeof(req) - 1};
    cbor_head(&w, 5, old_pin ? 6 : 5);
    cbor_int(&w, 1); cbor_int(&w, 2);
    cbor_int(&w, 2); cbor_int(&w, old_pin ? 4 : 3);
    cbor_int(&w, 3); write_cose_ecdh(&w, pub);
    cbor_int(&w, 4); cbor_bytes(&w, mac, 32);
    cbor_int(&w, 5); cbor_bytes(&w, new_enc, sizeof(new_enc));
    if (old_pin) { cbor_int(&w, 6); cbor_bytes(&w, old_enc, sizeof(old_enc)); }
    size_t n = steadkey_fido_cbor_request(req, 1 + w.length, rsp, ui);
    assert(n >= 1);
    return rsp[0];
}

static uint8_t pin_v2_get_token(const ctap_ui *ui, const char *pin, uint8_t permissions,
                                const char *rp, uint8_t out_token[32])
{
    uint8_t pub[65], secret[64], pin_hash[32], pin_enc[32];
    establish_pin_v2_secret(ui, pub, secret);
    assert(!steadkey_sha256((const uint8_t *)pin, strlen(pin), pin_hash));
    assert(random_bytes(pin_enc, 16) == STEADKEY_OK);
    aes_cbc_op(true, secret + 32, 32, pin_enc, pin_hash, pin_enc + 16, 16);

    uint8_t req[300], rsp[CTAP_LIMIT];
    req[0] = 0x06;
    cbor_writer w = {.data = req + 1, .capacity = sizeof(req) - 1};
    cbor_head(&w, 5, rp ? 6 : 5);
    cbor_int(&w, 1); cbor_int(&w, 2);
    cbor_int(&w, 2); cbor_int(&w, 9);
    cbor_int(&w, 3); write_cose_ecdh(&w, pub);
    cbor_int(&w, 6); cbor_bytes(&w, pin_enc, sizeof(pin_enc));
    cbor_int(&w, 9); cbor_int(&w, permissions);
    if (rp) { cbor_int(&w, 10); cbor_text(&w, rp); }
    size_t n = steadkey_fido_cbor_request(req, 1 + w.length, rsp, ui);
    assert(n >= 1);
    if (rsp[0] != 0x00) return rsp[0];
    cbor_item body = {0};
    assert(cbor_parse(rsp + 1, n - 1, &body));
    cbor_item enc_tok = cbor_key(body, 2);
    assert(enc_tok.length == 48);
    aes_cbc_op(false, secret + 32, 32, enc_tok.data, enc_tok.data + 16, out_token, 32);
    return 0x00;
}

static void register_resident(const ctap_ui *ui, const char *pin, const char *rp,
                              const uint8_t *uid, size_t uid_len, const char *uname, uint8_t protection,
                              uint8_t out_cred_id[RESIDENT_ID_BYTES], uint8_t out_pub_xy[64])
{
    uint8_t tok[32], client_hash[32], mac[32];
    assert(pin_v2_get_token(ui, pin, 0x01, rp, tok) == 0x00);
    assert(random_bytes(client_hash, sizeof(client_hash)) == STEADKEY_OK);
    assert(!steadkey_hmac(STEADKEY_HASH_SHA256, tok, 32, client_hash, 32, mac));

    uint8_t req[512], rsp[CTAP_LIMIT];
    req[0] = 0x01;
    cbor_writer w = {.data = req + 1, .capacity = sizeof(req) - 1};
    cbor_head(&w, 5, 8);
    cbor_int(&w, 1); cbor_bytes(&w, client_hash, 32);
    cbor_int(&w, 2); cbor_head(&w, 5, 1); cbor_text(&w, "id"); cbor_text(&w, rp);
    cbor_int(&w, 3); cbor_head(&w, 5, 2);
    cbor_text(&w, "id"); cbor_bytes(&w, uid, uid_len);
    cbor_text(&w, "name"); cbor_text(&w, uname);
    cbor_int(&w, 4); cbor_head(&w, 4, 1);
    cbor_head(&w, 5, 2); cbor_text(&w, "alg"); cbor_int(&w, -7);
    cbor_text(&w, "type"); cbor_text(&w, "public-key");
    cbor_int(&w, 6); cbor_head(&w, 5, 2 + (protection != 0));
    cbor_text(&w, "largeBlobKey"); cbor_bool(&w, true);
    cbor_text(&w, "minPinLength"); cbor_bool(&w, true);
    if (protection) {
        cbor_text(&w, "credProtect"); cbor_int(&w, protection);
    }
    cbor_int(&w, 7); cbor_head(&w, 5, 1); cbor_text(&w, "rk"); cbor_bool(&w, true);
    cbor_int(&w, 8); cbor_bytes(&w, mac, 32);
    cbor_int(&w, 9); cbor_int(&w, 2);
    size_t n = steadkey_fido_cbor_request(req, 1 + w.length, rsp, ui);
    assert(n > 1 && rsp[0] == 0x00);
    if (out_cred_id) {
        cbor_item body = {0};
        assert(cbor_parse(rsp + 1, n - 1, &body));
        cbor_item auth_data = cbor_key(body, 2);
        assert(auth_data.length >= 55 + RESIDENT_ID_BYTES);
        assert(cbor_bytes_of(cbor_key(body, 5), 32));
        cbor_reader trailing = {.next = auth_data.data + 55 + RESIDENT_ID_BYTES, .end = auth_data.data + auth_data.length};
        cbor_item item;
        assert(cbor_read(&trailing, &item));
        if (!strcmp(rp, "rp1")) {
            assert(cbor_read(&trailing, &item) && cbor_field(item, "minPinLength").value == 6);
        } else if (auth_data.data[32] & 0x80) {
            assert(cbor_read(&trailing, &item) && !cbor_field(item, "minPinLength").data);
        }
        assert(!memcmp(auth_data.data + 33, (const uint8_t[4]){0}, 4));
        memcpy(out_cred_id, auth_data.data + 55, RESIDENT_ID_BYTES);
        if (out_pub_xy) {
            cbor_reader reader = {.next = auth_data.data + 55 + RESIDENT_ID_BYTES,
                .end = auth_data.data + auth_data.length};
            cbor_item cose = {0};
            assert(cbor_read(&reader, &cose));
            const cbor_item x = cbor_key(cose, -2), y = cbor_key(cose, -3);
            assert(x.length == 32 && y.length == 32);
            memcpy(out_pub_xy, x.data, 32);
            memcpy(out_pub_xy + 32, y.data, 32);
        }
    }
}

static uint8_t register_non_resident(int alg, const ctap_ui *ui, const char *pin, const char *rp,
                                     const uint8_t *exclude_id, size_t exclude_len,
                                     uint8_t cred_protect, const char *cred_blob,
                                     uint8_t out_cred_id[128], size_t *out_cred_len,
                                     uint8_t out_pub_xy[64])
{
    uint8_t tok[32], client_hash[32], mac[32];
    assert(pin_v2_get_token(ui, pin, 0x01, rp, tok) == 0x00);
    assert(random_bytes(client_hash, sizeof(client_hash)) == STEADKEY_OK);
    assert(!steadkey_hmac(STEADKEY_HASH_SHA256, tok, 32, client_hash, 32, mac));

    uint8_t req[640], rsp[CTAP_LIMIT];
    req[0] = 0x01;
    cbor_writer w = {.data = req + 1, .capacity = sizeof(req) - 1};
    size_t ext_count = (cred_protect != 0) + (cred_blob != NULL);
    cbor_head(&w, 5, 7 + (exclude_id != NULL) + (ext_count > 0));
    cbor_int(&w, 1); cbor_bytes(&w, client_hash, 32);
    cbor_int(&w, 2); cbor_head(&w, 5, 1); cbor_text(&w, "id"); cbor_text(&w, rp);
    cbor_int(&w, 3); cbor_head(&w, 5, 2);
    cbor_text(&w, "id"); cbor_bytes(&w, (const uint8_t *)"nr-user", 7);
    cbor_text(&w, "name"); cbor_text(&w, "nr-name");
    cbor_int(&w, 4); cbor_head(&w, 4, 1);
    cbor_head(&w, 5, 2); cbor_text(&w, "alg"); cbor_int(&w, alg);
    cbor_text(&w, "type"); cbor_text(&w, "public-key");
    if (exclude_id) {
        cbor_int(&w, 5); cbor_head(&w, 4, 1);
        cbor_head(&w, 5, 2);
        cbor_text(&w, "id"); cbor_bytes(&w, exclude_id, exclude_len);
        cbor_text(&w, "type"); cbor_text(&w, "public-key");
    }
    if (ext_count > 0) {
        cbor_int(&w, 6); cbor_head(&w, 5, ext_count);
        if (cred_protect) { cbor_text(&w, "credProtect"); cbor_int(&w, cred_protect); }
        if (cred_blob) {
            cbor_text(&w, "credBlob");
            cbor_bytes(&w, (const uint8_t *)cred_blob, strlen(cred_blob));
        }
    }
    cbor_int(&w, 7); cbor_head(&w, 5, 1); cbor_text(&w, "rk"); cbor_bool(&w, false);
    cbor_int(&w, 8); cbor_bytes(&w, mac, 32);
    cbor_int(&w, 9); cbor_int(&w, 2);
    size_t n = steadkey_fido_cbor_request(req, 1 + w.length, rsp, ui);
    assert(n >= 1);
    if (rsp[0] != 0x00) return rsp[0];
    cbor_item body = {0}, cose = {0};
    assert(cbor_parse(rsp + 1, n - 1, &body));
    cbor_item auth_data = cbor_key(body, 2);
    assert(auth_data.length > 55);
    assert(!memcmp(auth_data.data + 33, (const uint8_t[4]){0}, 4));
    size_t id_len = ((size_t)auth_data.data[53] << 8) | auth_data.data[54];
    assert(id_len >= 66 && id_len <= 128 && auth_data.length > 55 + id_len);
    if (out_cred_id) memcpy(out_cred_id, auth_data.data + 55, id_len);
    if (out_cred_len) *out_cred_len = id_len;
    if (out_pub_xy) {
        cbor_reader r = {.next = auth_data.data + 55 + id_len, .end = auth_data.data + auth_data.length};
        assert(cbor_read(&r, &cose) && cbor_int_is(cbor_key(cose, 3), alg));
        cbor_item x = cbor_key(cose, -2), y = cbor_key(cose, -3);
        assert(x.length == 32 && y.length == 32);
        memcpy(out_pub_xy, x.data, 32);
        memcpy(out_pub_xy + 32, y.data, 32);
    }
    return 0x00;
}

static void write_fixture(const char *name, const uint8_t *data, size_t n);

static uint8_t assert_with_key(const ctap_ui *ui, const char *pin, const char *rp,
                              const uint8_t *cred_id, size_t cred_len, bool preflight,
                              bool get_cred_blob, const uint8_t *pub_xy, char *out_blob, size_t width)
{
    uint8_t challenge[32], mac[32];
    assert(random_bytes(challenge, sizeof(challenge)) == STEADKEY_OK);
    uint8_t req[640], rsp[CTAP_LIMIT];
    req[0] = 0x02;
    cbor_writer w = {.data = req + 1, .capacity = sizeof(req) - 1};
    if (preflight) {
        cbor_head(&w, 5, 4);
        cbor_int(&w, 1); cbor_text(&w, rp);
        cbor_int(&w, 2); cbor_bytes(&w, challenge, 32);
        cbor_int(&w, 3); cbor_head(&w, 4, 1);
        cbor_head(&w, 5, 2); cbor_text(&w, "id"); cbor_bytes(&w, cred_id, cred_len);
        cbor_text(&w, "type"); cbor_text(&w, "public-key");
        cbor_int(&w, 5); cbor_head(&w, 5, 2);
        cbor_text(&w, "up"); cbor_bool(&w, false);
        cbor_text(&w, "uv"); cbor_bool(&w, false);
        size_t n = steadkey_fido_cbor_request(req, 1 + w.length, rsp, ui);
        assert(n >= 1);
        if (rsp[0] == 0x00) {
            static const uint8_t no_flags_or_count[5] = {0};
            static const uint8_t placeholder_sig[] = {0x30, 6, 2, 1, 0, 2, 1, 0};
            cbor_item body = {0};
            uint8_t rp_hash[32];
            assert(!steadkey_sha256((const uint8_t *)rp, strlen(rp), rp_hash));
            assert(cbor_parse(rsp + 1, n - 1, &body));
            cbor_item auth = cbor_key(body, 2), sig = cbor_key(body, 3);
            cbor_item echoed = cbor_field(cbor_key(body, 1), "id");
            assert(echoed.length == cred_len && !memcmp(echoed.data, cred_id, cred_len));
            assert(auth.length == 37 && !memcmp(auth.data, rp_hash, 32));
            assert(!memcmp(auth.data + 32, no_flags_or_count, sizeof(no_flags_or_count)));
            assert(sig.length == sizeof(placeholder_sig) && !memcmp(sig.data, placeholder_sig, sizeof(placeholder_sig)));
        }
        return rsp[0];
    }
    uint8_t tok[32];
    assert(pin_v2_get_token(ui, pin, 0x02, rp, tok) == 0x00);
    assert(!steadkey_hmac(STEADKEY_HASH_SHA256, tok, 32, challenge, 32, mac));
    cbor_head(&w, 5, 4 + (cred_id != NULL) + get_cred_blob);
    cbor_int(&w, 1); cbor_text(&w, rp);
    cbor_int(&w, 2); cbor_bytes(&w, challenge, 32);
    if (cred_id) {
        cbor_int(&w, 3); cbor_head(&w, 4, 1);
        cbor_head(&w, 5, 2); cbor_text(&w, "id"); cbor_bytes(&w, cred_id, cred_len);
        cbor_text(&w, "type"); cbor_text(&w, "public-key");
    }
    if (get_cred_blob) {
        cbor_int(&w, 4); cbor_head(&w, 5, 1);
        cbor_text(&w, "getCredBlob"); cbor_bool(&w, true);
    }
    cbor_int(&w, 6); cbor_bytes(&w, mac, 32);
    cbor_int(&w, 7); cbor_int(&w, 2);
    size_t n = steadkey_fido_cbor_request(req, 1 + w.length, rsp, ui);
    assert(n >= 1);
    if (rsp[0] != 0x00) return rsp[0];
    cbor_item body = {0};
    assert(cbor_parse(rsp + 1, n - 1, &body));
    cbor_item echoed = cbor_field(cbor_key(body, 1), "id");
    cbor_item auth_data = cbor_key(body, 2);
    cbor_item sig = cbor_key(body, 3);
    assert(echoed.length == cred_len && memcmp(echoed.data, cred_id, cred_len) == 0);
    assert(auth_data.length >= 37);
    assert((auth_data.data[32] & 0x05) == 0x05);
    if (cred_len == FIDO_U2F_HANDLE_BYTES) assert(memcmp(auth_data.data + 33, (const uint8_t[4]){0}, 4));
    else assert(!memcmp(auth_data.data + 33, (const uint8_t[4]){0}, 4));
    if (out_blob) {
        cbor_item exts = {0};
        assert(auth_data.length > 37 && cbor_parse(auth_data.data + 37, auth_data.length - 37, &exts));
        cbor_item blob = cbor_field(exts, "credBlob");
        assert(blob.type == 2 && blob.length < 32);
        memcpy(out_blob, blob.data, blob.length);
        out_blob[blob.length] = '\0';
    }
    if (pub_xy && width == 48) {
        uint8_t msg[300];
        assert(auth_data.length + 32 <= sizeof(msg));
        memcpy(msg, auth_data.data, auth_data.length);
        memcpy(msg + auth_data.length, challenge, 32);
        const bool resident = cred_len == RESIDENT_ID_BYTES;
        write_fixture(resident ? "es384.pub" : "es384-nr.pub", pub_xy, 96);
        write_fixture(resident ? "es384.msg" : "es384-nr.msg", msg, auth_data.length + 32);
        write_fixture(resident ? "es384.sig" : "es384-nr.sig", sig.data, sig.length);
    } else if (pub_xy) {
        uint8_t uncompressed[65] = {4};
        memcpy(uncompressed + 1, pub_xy, 64);
        assert(sig.length >= 8 && sig.data[0] == 0x30);
        uint8_t rlen = sig.data[3];
        const uint8_t *r = sig.data + 4;
        uint8_t slen = sig.data[5 + rlen];
        const uint8_t *s = sig.data + 6 + rlen;
        uint8_t raw_sig[64] = {0};
        if (rlen > 32) { r++; rlen--; }
        if (slen > 32) { s++; slen--; }
        memcpy(raw_sig + 32 - rlen, r, rlen);
        memcpy(raw_sig + 64 - slen, s, slen);
        uint8_t msg[300];
        assert(auth_data.length + 32 <= sizeof(msg));
        memcpy(msg, auth_data.data, auth_data.length);
        memcpy(msg + auth_data.length, challenge, 32);
        mbedtls_svc_key_id_t pk = MBEDTLS_SVC_KEY_ID_INIT;
        assert(!steadkey_import_key(PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_SECP_R1),
                                   PSA_ALG_ECDSA(PSA_ALG_SHA_256), PSA_KEY_USAGE_VERIFY_MESSAGE,
                                   uncompressed, sizeof(uncompressed), &pk));
        assert(!psa_verify_message(pk, PSA_ALG_ECDSA(PSA_ALG_SHA_256), msg, auth_data.length + 32,
                                   raw_sig, sizeof(raw_sig)));
        psa_destroy_key(pk);
    }
    return 0x00;
}

static uint8_t assert_with_id(const ctap_ui *ui, const char *pin, const char *rp,
                              const uint8_t *cred_id, size_t cred_len, bool preflight,
                              bool get_cred_blob, const uint8_t pub_xy[64], char *out_blob)
{
    return assert_with_key(ui, pin, rp, cred_id, cred_len, preflight, get_cred_blob, pub_xy, out_blob, 32);
}

static void malformed_extension(const ctap_ui *ui, const uint8_t id[RESIDENT_ID_BYTES])
{
    uint8_t token[32], challenge[32] = {1}, mac[32], req[256] = {2}, rsp[CTAP_LIMIT];
    assert(!pin_v2_get_token(ui, "1111", 2, "google.com", token));
    assert(!steadkey_hmac(STEADKEY_HASH_SHA256, token, sizeof(token), challenge, sizeof(challenge), mac));
    cbor_writer w = {.data = req + 1, .capacity = sizeof(req) - 1};
    cbor_head(&w, 5, 6);
    cbor_int(&w, 1); cbor_text(&w, "google.com");
    cbor_int(&w, 2); cbor_bytes(&w, challenge, sizeof(challenge));
    cbor_int(&w, 3); cbor_head(&w, 4, 1); cbor_head(&w, 5, 2);
    cbor_text(&w, "id"); cbor_bytes(&w, id, RESIDENT_ID_BYTES);
    cbor_text(&w, "type"); cbor_text(&w, "public-key");
    cbor_int(&w, 4); cbor_head(&w, 5, 1); cbor_text(&w, "hmac-secret"); cbor_head(&w, 5, 0);
    cbor_int(&w, 6); cbor_bytes(&w, mac, sizeof(mac));
    cbor_int(&w, 7); cbor_int(&w, 2);
    const unsigned before = touch_requests;
    assert(!w.bad && steadkey_fido_cbor_request(req, w.length + 1, rsp, ui) == 1);
    assert(rsp[0] == 0x02 && touch_requests == before);
    passkey_item_data row;
    assert(fido_find(id, RESIDENT_ID_BYTES, NULL, true, &row) == STEADKEY_OK);
    mbedtls_platform_zeroize(&row, sizeof(row));
}

static uint8_t cm_call(const ctap_ui *ui, uint8_t sub, const uint8_t *params_cbor, size_t params_len,
                       uint8_t protocol, const uint8_t *tok, uint8_t rsp[CTAP_LIMIT], size_t *rsp_len)
{
    uint8_t req[512];
    req[0] = 0x0A;
    cbor_writer w = {.data = req + 1, .capacity = sizeof(req) - 1};
    size_t fields = 1 + (params_cbor != NULL) + (tok != NULL ? 2 : 0);
    cbor_head(&w, 5, fields);
    cbor_int(&w, 1); cbor_int(&w, sub);
    if (params_cbor) {
        cbor_int(&w, 2);
        memcpy(w.data + w.length, params_cbor, params_len);
        w.length += params_len;
    }
    if (tok) {
        uint8_t msg[1 + 256];
        msg[0] = sub;
        if (params_cbor) memcpy(msg + 1, params_cbor, params_len);
        uint8_t mac[32];
        assert(!steadkey_hmac(STEADKEY_HASH_SHA256, tok, 32, msg, 1 + params_len, mac));
        cbor_int(&w, 3); cbor_int(&w, protocol);
        cbor_int(&w, 4); cbor_bytes(&w, mac, protocol == 2 ? 32 : 16);
    }
    *rsp_len = steadkey_fido_cbor_request(req, 1 + w.length, rsp, ui);
    assert(*rsp_len >= 1);
    return rsp[0];
}

static void read_blob(const ctap_ui *ui, const uint8_t *expected, size_t length)
{
    for (size_t offset = 0; offset < length;) {
        uint8_t req[32] = {0x0c}, rsp[CTAP_LIMIT];
        cbor_writer w = {.data = req + 1, .capacity = sizeof(req) - 1};
        cbor_head(&w, 5, 2);
        cbor_int(&w, 1); cbor_int(&w, 47);
        cbor_int(&w, 3); cbor_int(&w, offset);
        size_t n = steadkey_fido_cbor_request(req, 1 + w.length, rsp, ui);
        cbor_item body;
        assert(n > 1 && rsp[0] == 0 && cbor_parse(rsp + 1, n - 1, &body));
        cbor_item chunk = cbor_key(body, 1);
        size_t count = length - offset < 47 ? length - offset : 47;
        assert(cbor_bytes_of(chunk, count) && !memcmp(chunk.data, expected + offset, count));
        offset += count;
    }
}

static uint8_t write_blob(const ctap_ui *ui, const uint8_t token[32],
    const uint8_t *chunk, size_t length, size_t offset, size_t total)
{
    uint8_t req[CTAP_LIMIT] = {0x0c}, rsp[CTAP_LIMIT], transcript[70], mac[32];
    /* CTAP transcript, built independently of the authenticator's wire helper. */
    memset(transcript, 0xff, 32);
    transcript[32] = 0x0c;
    transcript[33] = 0;
    for (size_t i = 0; i < 4; ++i) transcript[34 + i] = (uint8_t)(offset >> (8 * i));
    assert(!steadkey_sha256(chunk, length, transcript + 38));
    assert(!steadkey_hmac(STEADKEY_HASH_SHA256, token, 32, transcript, sizeof(transcript), mac));
    cbor_writer w = {.data = req + 1, .capacity = sizeof(req) - 1};
    cbor_head(&w, 5, total ? 5 : 4);
    cbor_int(&w, 2); cbor_bytes(&w, chunk, length);
    cbor_int(&w, 3); cbor_int(&w, offset);
    if (total) { cbor_int(&w, 4); cbor_int(&w, total); }
    cbor_int(&w, 5); cbor_bytes(&w, mac, sizeof(mac));
    cbor_int(&w, 6); cbor_int(&w, 2);
    assert(!w.bad && steadkey_fido_cbor_request(req, 1 + w.length, rsp, ui) == 1);
    return rsp[0];
}

static uint8_t configure(const ctap_ui *ui, const uint8_t token[32],
    uint8_t subcommand, const uint8_t *params, size_t length)
{
    uint8_t req[128] = {0x0d}, rsp[CTAP_LIMIT], transcript[64], mac[32];
    assert(length <= sizeof(transcript) - 34);
    memset(transcript, 0xff, 32);
    transcript[32] = 0x0d; transcript[33] = subcommand;
    if (length) memcpy(transcript + 34, params, length);
    assert(!steadkey_hmac(STEADKEY_HASH_SHA256, token, 32, transcript, 34 + length, mac));
    cbor_writer w = {.data = req + 1, .capacity = sizeof(req) - 1};
    cbor_head(&w, 5, length ? 4 : 3);
    cbor_int(&w, 1); cbor_int(&w, subcommand);
    if (length) {
        cbor_int(&w, 2);
        assert(w.length + length <= w.capacity);
        memcpy(w.data + w.length, params, length);
        w.length += length;
    }
    cbor_int(&w, 3); cbor_int(&w, 2);
    cbor_int(&w, 4); cbor_bytes(&w, mac, sizeof(mac));
    assert(!w.bad && steadkey_fido_cbor_request(req, 1 + w.length, rsp, ui) == 1);
    return rsp[0];
}

static void test_large_blobs(const ctap_ui *ui, const char *pin)
{
    uint8_t empty[17] = {0x80}, digest[32];
    assert(!steadkey_sha256(empty, 1, digest));
    memcpy(empty + 1, digest, 16);
    read_blob(ui, empty, sizeof(empty));

    uint8_t response[CTAP_LIMIT];
    const uint8_t zero_get[] = {0x0c, 0xa2, 1, 0, 3, 0};
    assert(steadkey_fido_cbor_request(zero_get, sizeof(zero_get), response, ui) == 4 &&
           !memcmp(response, (uint8_t[]){0, 0xa1, 1, 0x40}, 4));
    const uint8_t at_limit[] = {0x0c, 0xa2, 1, 0x19, 0x07, 0xc0, 3, 0};
    assert(steadkey_fido_cbor_request(at_limit, sizeof(at_limit), response, ui) == 4 + sizeof(empty) &&
           !memcmp(response, (uint8_t[]){0, 0xa1, 1, 0x51}, 4) && !memcmp(response + 4, empty, sizeof(empty)));
    const uint8_t too_long[] = {0x0c, 0xa2, 1, 0x19, 0x07, 0xc1, 3, 0};
    assert(steadkey_fido_cbor_request(too_long, sizeof(too_long), response, ui) == 1 && response[0] == 0x03);
    const uint8_t too_large[] = {0x0c, 0xa3, 2, 0x41, 0, 3, 0, 4, 0x19, 4, 1};
    assert(steadkey_fido_cbor_request(too_large, sizeof(too_large), response, ui) == 1 && response[0] == 0x18);

    uint8_t token[32], blob[192], encrypted[96] = {42}, nonce[12] = {13};
    cbor_writer w = {.data = blob, .capacity = sizeof(blob) - 16};
    cbor_head(&w, 4, 1); cbor_head(&w, 5, 3);
    cbor_int(&w, 1); cbor_bytes(&w, encrypted, sizeof(encrypted));
    cbor_int(&w, 2); cbor_bytes(&w, nonce, sizeof(nonce));
    cbor_int(&w, 3); cbor_int(&w, 80);
    assert(!w.bad && !steadkey_sha256(blob, w.length, digest));
    memcpy(blob + w.length, digest, 16);
    size_t total = w.length + 16;
    assert(pin_v2_get_token(ui, pin, 0x10, NULL, token) == 0);
    const uint8_t oversized[1985] = {0};
    assert(write_blob(ui, token, oversized, 500, 0, 1025) == 0x18);
    assert(write_blob(ui, token, oversized, 1025, 0, 1025) == 0x18);
    assert(write_blob(ui, token, oversized, 1984, 0, 1984) == 0x18);
    assert(write_blob(ui, token, oversized, 1985, 0, 1985) == 0x03);
    assert(write_blob(ui, token, oversized, 1025, 0, 1024) == 0x02);
    read_blob(ui, empty, sizeof(empty));
    assert(write_blob(ui, token, blob, 53, 0, total) == 0);
    read_blob(ui, empty, sizeof(empty)); /* Uncommitted chunks do not change the readable array. */
    assert(write_blob(ui, token, blob + 53, total - 53, 53, 0) == 0);
    read_blob(ui, blob, total);
    ctap_new_session();
    read_blob(ui, blob, total);
    puts("PASS USB CTAP LargeBlobs: authenticated chunks, commit, exact readback, and reconnect");
}

static cbor_item read_info(const ctap_ui *ui, uint8_t reply[CTAP_LIMIT])
{
    uint8_t request = 0x04;
    size_t n = steadkey_fido_cbor_request(&request, 1, reply, ui);
    cbor_item info;
    assert(n > 1 && reply[0] == 0 && cbor_parse(reply + 1, n - 1, &info));
    return info;
}

static void check_presence_only(const ctap_ui *ui, const uint8_t id[RESIDENT_ID_BYTES], uint8_t expected)
{
    uint8_t request[CTAP_LIMIT] = {0x02}, reply[CTAP_LIMIT], challenge[32];
    assert(random_bytes(challenge, sizeof(challenge)) == STEADKEY_OK);
    cbor_writer w = {.data = request + 1, .capacity = sizeof(request) - 1};
    cbor_head(&w, 5, 3);
    cbor_int(&w, 1); cbor_text(&w, "github.com");
    cbor_int(&w, 2); cbor_bytes(&w, challenge, sizeof(challenge));
    cbor_int(&w, 3); cbor_head(&w, 4, 1);
    cbor_head(&w, 5, 2);
    cbor_text(&w, "id"); cbor_bytes(&w, id, RESIDENT_ID_BYTES);
    cbor_text(&w, "type"); cbor_text(&w, "public-key");
    unsigned prompts_before = touch_requests;
    size_t n = steadkey_fido_cbor_request(request, w.length + 1, reply, ui);
    assert(n >= 1 && reply[0] == expected);
    if (expected) {
        assert(n == 1 && prompts_before == touch_requests);
    } else {
        cbor_item response;
        assert(n > 1 && cbor_parse(reply + 1, n - 1, &response));
        cbor_item auth = cbor_key(response, 2);
        assert(auth.length >= 37 && (auth.data[32] & 0x05) == 0x01 && touch_requests == prompts_before + 1);
    }
}

static void test_fido_config(const ctap_ui *ui, const uint8_t id[RESIDENT_ID_BYTES])
{
    uint8_t token[32], reply[CTAP_LIMIT];
    assert(pin_v2_get_token(ui, "2222", 0x20, NULL, token) == 0);
    assert(!cbor_flag(cbor_key(read_info(ui, reply), 4), "alwaysUv"));
    check_presence_only(ui, id, 0);
    assert(pin_v2_get_token(ui, "2222", 0x20, NULL, token) == 0);
    assert(configure(ui, token, 2, NULL, 0) == 0);
    assert(cbor_flag(cbor_key(read_info(ui, reply), 4), "alwaysUv"));
    check_presence_only(ui, id, 0x36);
    assert(assert_with_id(ui, "2222", "github.com", id, RESIDENT_ID_BYTES, false, false, NULL, NULL) == 0);
    assert(pin_v2_get_token(ui, "2222", 0x20, NULL, token) == 0);
    assert(configure(ui, token, 2, NULL, 0) == 0);
    assert(!cbor_flag(cbor_key(read_info(ui, reply), 4), "alwaysUv"));
    check_presence_only(ui, id, 0);
    assert(pin_v2_get_token(ui, "2222", 0x20, NULL, token) == 0);

    /* Four Unicode code points, twelve UTF-8 bytes. */
    const char unicode_pin[] = "\xef\xbc\x91\xef\xbc\x91\xef\xbc\x91\xef\xbc\x91";
    assert(pin_v2_set_or_change(ui, "2222", unicode_pin) == 0);
    assert(pin_v2_get_token(ui, unicode_pin, 0x20, NULL, token) == 0);
    const uint8_t pin_policy[] = {0xa2, 1, 6, 2, 0x81, 0x63, 'r', 'p', '1'};
    assert(configure(ui, token, 3, pin_policy, sizeof(pin_policy)) == 0);
    ctap_new_session();
    fido_config_data persisted;
    assert(fido_config_find_unique(&persisted) == STEADKEY_OK && persisted.min_pin_rp_count == 1);
    uint8_t expected_rp[32];
    assert(!steadkey_sha256((const uint8_t *)"rp1", 3, expected_rp));
    assert(!memcmp(persisted.min_pin_rp_hashes[0], expected_rp, 32));
    cbor_item info = read_info(ui, reply);
    assert(cbor_key(info, 13).value == 6 && cbor_key(info, 12).value == 21);
    assert(pin_v2_get_token(ui, unicode_pin, 2, "github.com", token) == 0x37);
    assert(pin_v2_set_or_change(ui, unicode_pin, "12345") == 0x37);
    assert(pin_v2_set_or_change(ui, unicode_pin, "123456") == 0);
    info = read_info(ui, reply);
    assert(cbor_key(info, 13).value == 6 && cbor_key(info, 12).value == 20);
    assert(assert_with_id(ui, "123456", "github.com", id, RESIDENT_ID_BYTES, false, false, NULL, NULL) == 0);
    /* CTAP setMinPINLength only replaces the RP list when it contains a string. */
    const uint8_t empty_rps[] = {0xa1, 2, 0x80};
    assert(pin_v2_get_token(ui, "123456", 0x20, NULL, token) == 0);
    assert(configure(ui, token, 3, empty_rps, sizeof(empty_rps)) == 0);
    assert(fido_config_find_unique(&persisted) == STEADKEY_OK && persisted.min_pin_rp_count == 1);
    assert(!memcmp(persisted.min_pin_rp_hashes[0], expected_rp, 32));
    uint8_t test_id[RESIDENT_ID_BYTES];
    register_resident(ui, "123456", "rp1", (const uint8_t *)"u", 1, "user", 0, test_id, NULL);
    register_resident(ui, "123456", "rp2", (const uint8_t *)"u", 1, "user", 0, test_id, NULL);
    puts("PASS USB CTAP configuration: Always UV, minimum PIN, RP policy and automatic forced PIN change");
}

static vault_text_view fixture_text(const char *value)
{
    return (vault_text_view){(const uint8_t *)value, strlen(value)};
}

static void expect_usb_reset_blocked(const ctap_ui *usb)
{
    uint8_t command = 0x07, reply[CTAP_LIMIT];
    unsigned prompts_before = touch_requests;
    assert(steadkey_fido_cbor_request(&command, 1, reply, usb) == 1 && reply[0] == 0x30);
    assert(touch_requests == prompts_before && pin_vault_is_configured());
}

static void test_fido_reset_guards(const ctap_ui *usb)
{
    vault_item_write_result created, removed;
    {
        login_item_data entry = {.title = fixture_text("Login"), .username = fixture_text("User"),
                                .password = fixture_text("synthetic")};
        assert(steadkey_login_save(NULL, 0, &entry, &created) == STEADKEY_OK);
        expect_usb_reset_blocked(usb);
        uint8_t scratch[LOGIN_WORKSPACE_BYTES];
        login_item_data read = {.workspace = {.bytes = scratch, .capacity = sizeof(scratch)}};
        assert(steadkey_login_read(&created.id, created.revision, &read) == STEADKEY_OK &&
               read.password.length == entry.password.length && !memcmp(read.password.bytes, entry.password.bytes, read.password.length));
        assert(steadkey_login_remove(&created.id, created.revision, &removed) == STEADKEY_OK);
    }
    {
        card_item_data entry = {.number = fixture_text("4111111111111111")};
        assert(steadkey_card_save(NULL, 0, &entry, &created) == STEADKEY_OK);
        expect_usb_reset_blocked(usb);
        uint8_t scratch[CARD_WORKSPACE_BYTES];
        card_item_data read = {.workspace = {.bytes = scratch, .capacity = sizeof(scratch)}};
        assert(steadkey_card_read(&created.id, created.revision, &read) == STEADKEY_OK &&
               read.number.length == entry.number.length && !memcmp(read.number.bytes, entry.number.bytes, read.number.length));
        assert(steadkey_card_remove(&created.id, created.revision, &removed) == STEADKEY_OK);
    }
    {
        note_item_data entry = {.title = fixture_text("Note"), .body = fixture_text("synthetic text")};
        assert(steadkey_note_save(NULL, 0, &entry, &created) == STEADKEY_OK);
        expect_usb_reset_blocked(usb);
        note_item_data read = {0};
        assert(steadkey_note_load(&created.id, created.revision, &read) == STEADKEY_OK &&
               read.body.length == entry.body.length && !memcmp(read.body.bytes, entry.body.bytes, read.body.length));
        note_release(&read);
        assert(steadkey_note_remove(&created.id, created.revision, &removed) == STEADKEY_OK);
    }
    {
        static const uint8_t sample[] = "synthetic macro";
        assert(steadkey_shortcut_save(1, sample, sizeof(sample) - 1) == STEADKEY_OK);
        expect_usb_reset_blocked(usb);
        steadkey_macro read;
        assert(steadkey_shortcut_read(1, &read) == STEADKEY_OK && read.length == sizeof(sample) - 1 &&
               !memcmp(read.text, sample, read.length));
        // Remove the fixture record; the user-facing clear writes an empty binding instead.
        record_banked_access access = {0};
        vault_entry_id id;
        assert(steadkey_item_access_open(RECORD_BANK_SHORTCUT, &access) == STEADKEY_OK);
        assert(shortcut_find_unique_by_binding(&access.records, 1, &id) == STEADKEY_OK);
        assert(shortcut_delete(&access.records, &id) == STEADKEY_OK);
        record_banked_access_close(&access);
    }
    puts("PASS USB CTAP FIDO Reset guarded by real Login, Card, Note and Shortcut records");
}

static void test_resident_rp_prefix(void)
{
    /* Different RPs with a real SHA-256 prefix collision. An unrelated record
     * with a different proof key makes accidental I/O detectable in strict scans. */
    const vault_item_key body = {.bytes = {1}}, proof = {.bytes = {2}}, other = {.bytes = {3}};
    const passkey_record_context db = {.area = 'b', .strict_scan = true, .storage_epoch = 1,
        .body_key = &body, .proof_key = &proof};
    passkey_record_context foreign = db;
    passkey_record_context projected = db;
    projected.summary_key = &other;
    const passkey_algorithm aliases[] = {PASSKEY_ESP256, PASSKEY_ED25519, PASSKEY_ES384};
    for (size_t i = 0; i < 3; ++i) {
        passkey_item_data item = {.algorithm = aliases[i], .rp_id = "rfc.example", .rp_id_length = 11};
        passkey_public_key key = {.bytes = {i == 1 ? PASSKEY_EDDSA_PUBKEY_TAG : 4, 0xab}};
        if (i == 2) key.bytes[96] = 0xcd;
        passkey_credential_id id;
        passkey_readonly_summary summary;
        assert(!passkey_create(&projected, NULL, &item, NULL, &key, &id));
        assert(!passkey_summary_find_unique(&projected, &id, &summary));
        assert(summary.algorithm == aliases[i] && !memcmp(summary.public_key.bytes, key.bytes, sizeof(key.bytes)));
        assert(!passkey_delete(&projected, &id));
    }
    foreign.proof_key = &other;
    const passkey_item_data a = {.algorithm = PASSKEY_ES256, .rp_id = "case1446.test", .rp_id_length = 13};
    const passkey_item_data b = {.algorithm = PASSKEY_ES256, .rp_id = "case7144.test", .rp_id_length = 13};
    const passkey_item_data c = {.algorithm = PASSKEY_ES256, .rp_id = "example.test", .rp_id_length = 12};
    passkey_credential_id first, second, third, got;
    assert(passkey_create(&db, NULL, &a, NULL, NULL, &first) == STEADKEY_OK);
    assert(passkey_create(&db, NULL, &b, NULL, NULL, &second) == STEADKEY_OK);
    assert(passkey_create(&foreign, NULL, &c, NULL, NULL, &third) == STEADKEY_OK);
    assert(!memcmp(first.bytes, "2cae52", 6) && !memcmp(second.bytes, "2cae52", 6));
    assert(!memcmp(third.bytes, "9b263f", 6) && memcmp(first.bytes, second.bytes, 15));

    const passkey_rp_query query = {PASSKEY_RP_ID, a.rp_id, a.rp_id_length};
    vault_item_cursor scan = {0};
    assert(passkey_find_many(&db, &query, &scan, &got) == STEADKEY_OK);
    assert(!memcmp(got.bytes, first.bytes, sizeof(first.bytes)));
    assert(passkey_find_many(&db, &query, &scan, &got) == STEADKEY_CURSOR_END);
    passkey_uv_policy uv;
    assert(passkey_probe_item(&db, &second, &query, &uv) == STEADKEY_ERR_RECORD_NOT_FOUND);
    assert(passkey_probe_item(&db, &third, &query, &uv) == STEADKEY_ERR_RECORD_NOT_FOUND);
    passkey_item_data row;
    assert(passkey_find_unique(&db, &third, NULL, &row) == STEADKEY_ERR_VAULT_RECORD_AUTHENTICATION_FAILED);
    scan = (vault_item_cursor){0};
    assert(passkey_find_many(&db, NULL, &scan, &got) == STEADKEY_OK);
    assert(passkey_find_many(&db, NULL, &scan, &got) == STEADKEY_OK);
    assert(passkey_find_many(&db, NULL, &scan, &got) == STEADKEY_ERR_VAULT_RECORD_AUTHENTICATION_FAILED);
    assert(passkey_find_many(&db, NULL, &scan, &got) == STEADKEY_CURSOR_END);

    assert(passkey_delete(&foreign, &third) == STEADKEY_OK);
    assert(passkey_create(&db, &third, &a, NULL, NULL, &got) == STEADKEY_ERR_RECORD_BINDING_MISMATCH);
    assert(passkey_upsert(&db, &third, &a, NULL, &got) == STEADKEY_ERR_RECORD_BINDING_MISMATCH);
    assert(passkey_create(&db, &third, &c, NULL, NULL, &got) == STEADKEY_OK);
    assert(!memcmp(got.bytes, third.bytes, sizeof(third.bytes)));
    assert(passkey_delete(&db, &third) == STEADKEY_OK);
    assert(passkey_delete(&db, &second) == STEADKEY_OK);
    assert(passkey_delete(&db, &first) == STEADKEY_OK);
    puts("PASS resident RP prefix: collision, unrelated proof skipped, unfiltered inventory and exact-ID restore");
}

/* Repeatable synthetic site and user labels only. Credential IDs and keys
 * still use the normal host entropy source through CTAP MakeCredential. */
static void fixture_label(uint32_t *seed, char *out)
{
    static const char alphabet[] = "abcdefghijklmnopqrstuvwxyz0123456789";
    for (size_t i = 0; i < 12; ++i) {
        *seed = *seed * 1664525u + 1013904223u;
        out[i] = alphabet[(*seed >> 16) % (sizeof(alphabet) - 1)];
    }
    out[12] = 0;
}

static void test_resident_lookup_matrix(const ctap_ui *ui)
{
    enum { SITES = 10, USERS = 3, TOTAL = SITES * USERS };
    char sites[SITES][18], names[TOTAL][13];
    passkey_credential_id ids[TOTAL], got;
    uint32_t seed = 0xd01a1d5u;
    for (size_t i = 0; i < SITES; ++i) {
        fixture_label(&seed, sites[i]);
        strcat(sites[i], ".test");
        for (size_t j = i * USERS; j < (i + 1) * USERS; ++j) {
            fixture_label(&seed, names[j]);
            const uint8_t uid = j + 1;
            register_resident(ui, "1111", sites[i], &uid, 1, names[j], 0, ids[j].bytes, NULL);
        }
    }

    passkey_item_data row;
    for (size_t i = 0; i < TOTAL; ++i) {
        assert(fido_find(ids[i].bytes, RESIDENT_ID_BYTES, NULL, true, &row) == STEADKEY_OK);
        assert(row.rp_id_length == strlen(sites[i / USERS]) && !memcmp(row.rp_id, sites[i / USERS], row.rp_id_length));
        assert(row.user_id_length == 1 && row.user_id[0] == i + 1);
        assert(row.user_name_length == strlen(names[i]) && !memcmp(row.user_name, names[i], row.user_name_length));
    }

    /* One listing per RP. Compare IDs against the already verified ID reads
     * above; do not reopen credential bodies just to verify the listing. */
    for (size_t i = 0; i < SITES; ++i) {
        passkey_rp_id_hash hash;
        assert(!steadkey_sha256((const uint8_t *)sites[i], strlen(sites[i]), hash.bytes));
        const size_t start = i * USERS;
        bool seen[USERS] = {0};
        vault_item_cursor cursor = {0};
        steadkey_result rc;
        while ((rc = fido_find_next(&hash, &cursor, &got)) == STEADKEY_OK) {
            size_t j = 0;
            while (j < USERS && memcmp(got.bytes, ids[start + j].bytes, RESIDENT_ID_BYTES)) ++j;
            assert(j < USERS && !seen[j]);
            seen[j] = true;
        }
        assert(rc == STEADKEY_CURSOR_END);
        for (size_t j = 0; j < USERS; ++j) assert(seen[j]);
    }
    for (size_t i = 0; i < TOTAL; ++i) assert(fido_delete_credential(&ids[i]) == STEADKEY_OK);
    puts("PASS 30 resident CTAP registrations: 10 RP listings and 30 ID reads");
}

static void test_projected_replacement(const ctap_ui *ui)
{
    const char *rp = "rotate.test";
    const uint8_t uid[] = "u1";
    passkey_credential_id old, next;
    uint8_t old_key[64], new_key[64];
    register_resident(ui, "1111", rp, uid, 2, "old", 0, old.bytes, old_key);
    passkey_readonly_summary summary;
    assert(fido_find_summary(&old, true, &summary) == STEADKEY_OK);
    passkey_item_data row;
    assert(fido_find(old.bytes, RESIDENT_ID_BYTES, NULL, true, &row) == STEADKEY_OK);
    vault_item_area area;
    assert(pin_check_find_active_area(&area) == STEADKEY_OK);
    /* Host NVS encodes the namespace (a/passkey or b/passkey) in hex. */
    char file[96];
    snprintf(file, sizeof(file), "vault-nvs-%s2f706173736b6579/%.*s",
        area == VAULT_AREA_PRIMARY ? "61" : "62", VAULT_ITEM_NAME_BYTES, (const char *)old.bytes);
    assert(!setenv("STEADKEY_TEST_FAIL_WRITE", file, 1));
    uint8_t id[FIDO_SEALED_ID_MAX];
    size_t length = 0;
    passkey_public_key key;
    assert(fido_register(&row, summary.account.rp_hash.bytes, true, id, &length, &key, NULL) ==
        STEADKEY_ERR_VAULT_BACKEND_OPERATION_FAILED);
    assert(!unsetenv("STEADKEY_TEST_FAIL_WRITE"));
    ctap_new_session();
    assert(fido_find_summary(&old, true, &summary) == STEADKEY_OK);
    assert(!memcmp(summary.public_key.bytes + 1, old_key, 64));
    assert(assert_with_id(ui, "1111", rp, old.bytes, RESIDENT_ID_BYTES, false, false, old_key, NULL) == 0);

    register_resident(ui, "1111", rp, uid, 2, "new", 0, next.bytes, new_key);
    assert(fido_find_summary(&old, true, &summary) == STEADKEY_ERR_RECORD_NOT_FOUND);
    assert(fido_find_summary(&next, true, &summary) == STEADKEY_OK);
    assert(!memcmp(summary.public_key.bytes + 1, new_key, 64));
    assert(fido_delete_credential(&old) == STEADKEY_ERR_RECORD_NOT_FOUND);
    assert(assert_with_id(ui, "1111", rp, next.bytes, RESIDENT_ID_BYTES, false, false, new_key, NULL) == 0);
    /* Host NVS commits the bytes but corrupts the verification read only. */
    const uint32_t revision = fido_catalog_revision();
    assert(!setenv("STEADKEY_TEST_MISMATCH_READBACK", file, 1));
    assert(fido_register(&row, summary.account.rp_hash.bytes, true, id, &length, &key, NULL) ==
        STEADKEY_ERR_COMMIT_UNCONFIRMED);
    assert(!unsetenv("STEADKEY_TEST_MISMATCH_READBACK"));
    assert(fido_catalog_revision() != revision);
    ctap_new_session();
    vault_item_cursor cursor = {0};
    passkey_credential_id current, extra;
    assert(fido_find_next(&summary.account.rp_hash, &cursor, &current) == STEADKEY_OK);
    assert(fido_find_next(&summary.account.rp_hash, &cursor, &extra) == STEADKEY_CURSOR_END);
    assert(memcmp(current.bytes, next.bytes, RESIDENT_ID_BYTES));
    assert(fido_find_summary(&current, true, &summary) == STEADKEY_OK);
    assert(!memcmp(summary.public_key.bytes, key.bytes, sizeof(key.bytes)));
    assert(assert_with_id(ui, "1111", rp, current.bytes, RESIDENT_ID_BYTES, false, false, key.bytes + 1, NULL) == 0);
    assert(fido_delete_credential(&current) == STEADKEY_OK);
    ctap_new_session();
}

/* RFC 8032 section 7.1 (empty message), RFC 7748 section 6.1. */
static void test_curve25519_vectors(void)
{
    static const uint8_t seed[32] =
        "\x9d\x61\xb1\x9d\xef\xfd\x5a\x60\xba\x84\x4a\xf4\x92\xec\x2c\xc4"
        "\x44\x49\xc5\x69\x7b\x32\x69\x19\x70\x3b\xac\x03\x1c\xae\x7f\x60";
    static const uint8_t public_key[32] =
        "\xd7\x5a\x98\x01\x82\xb1\x0a\xb7\xd5\x4b\xfe\xd3\xc9\x64\x07\x3a"
        "\x0e\xe1\x72\xf3\xda\xa6\x23\x25\xaf\x02\x1a\x68\xf7\x07\x51\x1a";
    static const uint8_t signature[64] =
        "\xe5\x56\x43\x00\xc3\x60\xac\x72\x90\x86\xe2\xcc\x80\x6e\x82\x8a"
        "\x84\x87\x7f\x1e\xb8\xe5\xd9\x74\xd8\x73\xe0\x65\x22\x49\x01\x55"
        "\x5f\xb8\x82\x15\x90\xa3\x3b\xac\xc6\x1e\x39\x70\x1c\xf9\xb4\x6b"
        "\xd2\x5b\xf5\xf0\x59\x5b\xbe\x24\x65\x51\x41\x43\x8e\x7a\x10\x0b";
    static const uint8_t alice[32] =
        "\x77\x07\x6d\x0a\x73\x18\xa5\x7d\x3c\x16\xc1\x72\x51\xb2\x66\x45"
        "\xdf\x4c\x2f\x87\xeb\xc0\x99\x2a\xb1\x77\xfb\xa5\x1d\xb9\x2c\x2a";
    static const uint8_t alice_pub[32] =
        "\x85\x20\xf0\x09\x89\x30\xa7\x54\x74\x8b\x7d\xdc\xb4\x3e\xf7\x5a"
        "\x0d\xbf\x3a\x0d\x26\x38\x1a\xf4\xeb\xa4\xa9\x8e\xaa\x9b\x4e\x6a";
    static const uint8_t bob_pub[32] =
        "\xde\x9e\xdb\x7d\x7b\x7d\xc1\xb4\xd3\x5b\x61\xc2\xec\xe4\x35\x37"
        "\x3f\x83\x43\xc8\x5b\x78\x67\x4d\xad\xfc\x7e\x14\x6f\x88\x2b\x4f";
    static const uint8_t secret[32] =
        "\x4a\x5d\x9d\x5b\xa4\xce\x2d\xe1\x72\x8e\x3b\xf4\x80\x35\x0f\x25"
        "\xe0\x7e\x21\xc9\x47\xd1\x9e\x33\x76\xf0\x9b\x3c\x1e\x16\x17\x42";
    uint8_t out[64];
    assert(!steadkey_ed25519_public_key(seed, out) && !memcmp(out, public_key, 32));
    assert(!steadkey_ed25519_sign(seed, NULL, 0, out) && !memcmp(out, signature, 64));
    assert(!steadkey_x25519_public_key(alice, out) && !memcmp(out, alice_pub, 32));
    assert(!steadkey_x25519_agree(alice, bob_pub, out) && !memcmp(out, secret, 32));
    assert(steadkey_x25519_agree(alice, (uint8_t[32]){0}, out) == STEADKEY_ERR_CRYPTO_DATA_INVALID);
    assert(!memcmp(out, (uint8_t[32]){0}, 32));
}

static void write_fixture(const char *name, const uint8_t *data, size_t n)
{
    FILE *f = fopen(name, "wb");
    assert(f && fwrite(data, 1, n, f) == n && !fclose(f));
}

static void test_curve25519_adapter(void)
{
    uint8_t seed[32], pub[32], copy[32], sig[64], repeated[64];
    static const uint8_t zero[32] = {0};
    fail_entropy = true;
    memset(pub, 0xa5, sizeof(pub));
    assert(steadkey_ed25519_generate(seed, pub) == STEADKEY_ERR_RANDOM_GENERATION_FAILED);
    assert(!memcmp(seed, zero, 32) && !memcmp(pub, zero, 32));
    memset(pub, 0xa5, sizeof(pub));
    assert(steadkey_x25519_generate(seed, pub) == STEADKEY_ERR_RANDOM_GENERATION_FAILED);
    assert(!memcmp(seed, zero, 32) && !memcmp(pub, zero, 32));
    fail_entropy = false;

    /* Monocypher wipes the seed argument. Repeated derivations must preserve our record. */
    assert(!steadkey_ed25519_generate(seed, pub));
    memcpy(copy, seed, 32);
    assert(!steadkey_ed25519_public_key(seed, repeated) && !memcmp(repeated, pub, 32));
    assert(!memcmp(copy, seed, 32));
    assert(steadkey_ed25519_sign(seed, NULL, 1, sig) == STEADKEY_ERR_INVALID_ARGUMENT);
    uint8_t message[1024];
    for (size_t i = 0; i < sizeof(message); ++i) message[i] = (uint8_t)i;
    const size_t lengths[] = {0, 1, 31, 32, 48, 64, 111, 112, 127, 128, 129, 255, 1024};
    FILE *vectors = fopen("ed25519-vectors.bin", "wb");
    assert(vectors && fwrite(pub, 1, 32, vectors) == 32);
    for (size_t i = 0; i < sizeof(lengths) / sizeof(lengths[0]); ++i) {
        const size_t n = lengths[i];
        assert(!steadkey_ed25519_sign(seed, message, n, sig));
        assert(!steadkey_ed25519_sign(seed, message, n, repeated));
        assert(!memcmp(sig, repeated, 64) && !memcmp(seed, copy, 32));
        assert(fwrite(sig, 1, 64, vectors) == 64);
    }
    assert(!fclose(vectors));
    mbedtls_platform_zeroize(copy, sizeof(copy));
    mbedtls_platform_zeroize(seed, sizeof(seed));

    uint8_t scalar[32], peer[32], peer_pub[32], shared[32];
    assert(!steadkey_x25519_generate(scalar, pub));
    assert(!(scalar[0] & 7) && (scalar[31] & 0xc0) == 0x40);
    assert(!steadkey_x25519_public_key(scalar, copy) && !memcmp(copy, pub, 32));
    assert(!steadkey_x25519_generate(peer, peer_pub));
    assert(!steadkey_x25519_agree(scalar, peer_pub, shared));
    assert(!steadkey_x25519_agree(peer, pub, copy) && !memcmp(copy, shared, 32));
    mbedtls_platform_zeroize(scalar, sizeof(scalar));
    mbedtls_platform_zeroize(peer, sizeof(peer));
    mbedtls_platform_zeroize(shared, sizeof(shared));
    mbedtls_platform_zeroize(copy, sizeof(copy));
}

static void test_attestation(void)
{
    uint8_t key[512], output[1536];
    size_t key_len, n;
    const uint8_t algs[] = {STEADKEY_PIV_P256, STEADKEY_PIV_ED25519, STEADKEY_PIV_X25519,
        STEADKEY_PIV_P384, STEADKEY_PIV_RSA2048, STEADKEY_PIV_RSA3072, STEADKEY_PIV_RSA4096};
    const char *cert[] = {"p256.der", "ed.der", "x.der", "p384.der", "rsa2048.der", "rsa3072.der", "rsa4096.der"};
    const char *pub[] = {"p256.pub", "ed.pub", "x.pub", "p384.pub", "rsa2048.pub", "rsa3072.pub", "rsa4096.pub"};
    for (unsigned i = 0; i < sizeof(algs); ++i) {
        assert(!steadkey_piv_generate(0x9d, algs[i], 2, 1, key, sizeof(key), &key_len));
        assert(!steadkey_piv_attest(0x9d, 0x12345678, true, output, sizeof(output), &n));
        write_fixture(cert[i], output, n);
        write_fixture(pub[i], key, key_len);
        if (algs[i] == STEADKEY_PIV_P384) {
            steadkey_piv_key_use use;
            assert(!steadkey_piv_prepare_key_use(0x9d, algs[i], false, &use));
            assert(!steadkey_piv_finish_key_use(&use, (uint8_t[48]){0}, 48, output));
            write_fixture("p384.sig", output, 96);
        }
    }
    assert(!steadkey_piv_read_object(true, STEADKEY_PIV_ATTESTATION, output, sizeof(output), &n));
    write_fixture("issuer.tlv", output, n);
}

static void test_ed25519_nonresident(void)
{
    const passkey_algorithm algorithms[] = {PASSKEY_EDDSA, PASSKEY_ED25519};
    for (size_t i = 0; i < 2; ++i) {
        const passkey_algorithm alg = algorithms[i];
        const uint8_t tag = passkey_algorithm_tag(alg);
        passkey_item_data row = {.algorithm = alg, .rp_id = "nr.example", .rp_id_length = 10};
        passkey_rp_id_hash rp;
        assert(!steadkey_sha256((const uint8_t *)row.rp_id, row.rp_id_length, rp.bytes));
        uint8_t id[FIDO_SEALED_ID_MAX], sig[64];
        size_t length;
        passkey_public_key key;
        assert(!fido_register(&row, rp.bytes, false, id, &length, &key, NULL));
        assert(length == 66 && !memcmp(id, "SKNR", 4) && id[4] == tag);
        assert(!fido_find(id, length, &rp, true, &row) && row.algorithm == alg);
        assert(!fido_sign_eddsa(row.key_material, id, length, sig));
        if (!i) {
            write_fixture("nonresident.pub", key.bytes + 1, 32);
            write_fixture("nonresident.msg", id, length);
            write_fixture("nonresident.sig", sig, sizeof(sig));
        } else {
            mbedtls_svc_key_id_t pk = MBEDTLS_SVC_KEY_ID_INIT;
            (void)pk;
            assert(!steadkey_ed25519_public_key(row.key_material, (uint8_t[32]){0}));
        }
        id[4] = 1;
        assert(fido_find(id, length, &rp, true, &row) != STEADKEY_OK);
    }
}

static void run_ctap_ppuat_test(void)
{
    ctap_new_session();
    ctap_pin_cache cache = {.generation = 1};
    ctap_ui usb = usb_ui(&cache);
    ctap_ui ble = ble_ui(&cache);
    uint8_t req[256], rsp[CTAP_LIMIT];
    size_t n;

    /* 1. Before PIN is set: USB GetInfo has FIDO_2_3 + perCredMgmtRO, omits encIdentifier/encCredStoreState. */
    req[0] = 0x04;
    n = steadkey_fido_cbor_request(req, 1, rsp, &usb);
    assert(n > 1 && rsp[0] == 0x00);
    cbor_item info = {0};
    assert(cbor_parse(rsp + 1, n - 1, &info));
    cbor_item versions = cbor_key(info, 1);
    assert(versions.type == 4 && versions.value == 4);
    cbor_reader version_list = cbor_children(versions);
    cbor_item version;
    assert(cbor_read(&version_list, &version) && version.type == 3 && version.length == 6 &&
        !memcmp(version.data, "U2F_V2", 6));
    cbor_item options = cbor_key(info, 4);
    assert(cbor_flag(options, "perCredMgmtRO"));
    assert(!cbor_flag(options, "clientPin"));
    assert(!cbor_key(info, 25).data && !cbor_key(info, 30).data);

    /* BLE GetInfo shape must remain unchanged (no FIDO_2_3, no perCredMgmtRO, no pinUvAuthToken). */
    n = steadkey_fido_cbor_request(req, 1, rsp, &ble);
    assert(n > 1 && rsp[0] == 0x00);
    assert(cbor_parse(rsp + 1, n - 1, &info));
    assert(cbor_key(info, 1).value == 2);
    assert(!cbor_field(cbor_key(info, 4), "perCredMgmtRO").data);
    assert(!cbor_field(cbor_key(info, 4), "pinUvAuthToken").data);
    assert(!cbor_key(info, 25).data && !cbor_key(info, 30).data);

    /* PCMR rejected before PIN is set. */
    uint8_t tok[32];
    assert(pin_v2_get_token(&usb, "1111", 0x40, NULL, tok) == 0x35); /* PIN_NOT_SET */

    /* 2. Set PIN and register 3 resident credentials across 2 RPs BEFORE first PCMR request. */
    assert(pin_v2_set_or_change(&usb, NULL, "1111") == 0x00);
    test_resident_lookup_matrix(&usb);
    uint8_t cred_alice[RESIDENT_ID_BYTES], cred_carol[RESIDENT_ID_BYTES], cred_bob[RESIDENT_ID_BYTES];
    uint8_t original[RESIDENT_ID_BYTES], old_key[64], new_key[64], carol_key[64];
    register_resident(&usb, "1111", "github.com", (const uint8_t *)"u1", 2, "alice", 0, original, old_key);
    uint8_t resident_public_key[64];
    register_resident(&usb, "1111", "google.com", (const uint8_t *)"u2", 2, "bob", 3, cred_bob, resident_public_key);
    register_resident(&usb, "1111", "github.com", (const uint8_t *)"u3", 2, "carol", 2, cred_carol, carol_key);
    register_resident(&usb, "1111", "github.com", (const uint8_t *)"u1", 2, "alice", 0, cred_alice, new_key);
    assert(!memcmp(original, cred_alice, VAULT_ITEM_NAME_BYTES));
    assert(memcmp(original, cred_alice, RESIDENT_ID_BYTES) && memcmp(old_key, new_key, 64));
    assert(assert_with_id(&usb, NULL, "github.com", original, sizeof(original), true, false, NULL, NULL) == 0x2e);
    assert(assert_with_id(&usb, "1111", "github.com", original, sizeof(original), false, false, NULL, NULL) == 0x2e);
    assert(assert_with_id(&ble, "1111", "github.com", cred_alice, sizeof(cred_alice), false, false, new_key, NULL) == 0);
    assert(assert_with_id(&usb, "1111", "github.com", cred_carol, sizeof(cred_carol), false, false, carol_key, NULL) == 0);
    assert(!memcmp(cred_alice, "3aeb00", 6) && !memcmp(cred_carol, "3aeb00", 6));
    assert(!memcmp(cred_bob, "d4c9d9", 6));
    malformed_extension(&usb, cred_bob);
    revoke_during_touch = true;
    assert(assert_with_id(&usb, "1111", "google.com", cred_bob, sizeof(cred_bob),
                          false, false, NULL, NULL) == 0x36);
    revoke_during_touch = false;
    const char app_id[] = "https://example.com/appid";
    uint8_t app_hash[32];
    assert(!steadkey_sha256((const uint8_t *)app_id, strlen(app_id), app_hash));
    fido_u2f_registration legacy;
    assert(fido_u2f_register(app_hash, (uint8_t[32]){1}, &legacy) == STEADKEY_OK);
    assert(assert_with_id(&usb, "1111", app_id, legacy.handle, sizeof(legacy.handle), false, false,
                          legacy.public_key + 1, NULL) == 0);
    assert(assert_with_id(&usb, "1111", "example.com", legacy.handle, sizeof(legacy.handle),
                          false, false, NULL, NULL) == 0x2e);

    /* With or without a link PIN cache, a no-UV probe cannot match level 3.
     * Windows-style BLE probes for ordinary allow-listed credentials still return the placeholder. */
    assert(assert_with_id(&usb, NULL, "google.com", cred_bob, sizeof(cred_bob), true, false, NULL, NULL) == 0x2e);
    assert(assert_with_id(&usb, "1111", "google.com", cred_bob, sizeof(cred_bob), false, false, resident_public_key, NULL) == 0x00);
    assert(assert_with_id(&ble, "1111", "google.com", cred_bob, sizeof(cred_bob), false, false, resident_public_key, NULL) == 0x00);
    assert(assert_with_id(&ble, NULL, "google.com", cred_bob, sizeof(cred_bob), true, false, NULL, NULL) == 0x2e);
    assert(assert_with_id(&ble, NULL, "github.com", cred_alice, sizeof(cred_alice), true, false, NULL, NULL) == 0x00);
    assert(assert_with_id(&ble, NULL, "github.com", cred_carol, sizeof(cred_carol), true, false, NULL, NULL) == 0x00);

    /* 3. Reconnect before enrollment: GetInfo advertises support but has no token-bound fields. */
    ctap_new_session();
    cache.generation++;
    assert(!pin_vault_is_unlocked());
    n = steadkey_fido_cbor_request(req, 1, rsp, &usb);
    assert(n > 1 && rsp[0] == 0x00 && cbor_parse(rsp + 1, n - 1, &info));
    assert(cbor_flag(cbor_key(info, 4), "perCredMgmtRO"));
    assert(!cbor_key(info, 25).data && !cbor_key(info, 30).data);

    /* Negative cases: invalid permission combinations and a BLE PCMR request. */
    assert(pin_v2_get_token(&usb, "1111", 0x40 | 0x02, "github.com", tok) == 0x40);
    assert(pin_v2_get_token(&usb, "1111", 0x40 | 0x04, NULL, tok) == 0x40);
    assert(pin_v2_get_token(&ble, "1111", 0x40, NULL, tok) == 0x40);

    /* Normal enrollment: obtain the persistent token with PIN before reading its fields. */
    uint8_t ppuat[32];
    assert(pin_v2_get_token(&usb, "1111", 0x40, NULL, ppuat) == 0x00);
    assert(!pin_vault_is_unlocked());
    test_projected_replacement(&usb);
    /* rotate.test used the same user handle as Alice on github.com. */
    assert(assert_with_id(&usb, "1111", "github.com", cred_alice, sizeof(cred_alice), false, false, new_key, NULL) == 0);
    ctap_new_session();

    uint8_t enc_id1[32], enc_state1[32], enc_id2[32], enc_state2[32];
    n = steadkey_fido_cbor_request(req, 1, rsp, &usb);
    assert(n > 1 && rsp[0] == 0x00 && cbor_parse(rsp + 1, n - 1, &info));
    assert(cbor_key(info, 25).length == 32 && cbor_key(info, 30).length == 32);
    memcpy(enc_id1, cbor_key(info, 25).data, 32);
    memcpy(enc_state1, cbor_key(info, 30).data, 32);

    n = steadkey_fido_cbor_request(req, 1, rsp, &usb);
    assert(n > 1 && rsp[0] == 0x00 && cbor_parse(rsp + 1, n - 1, &info));
    assert(cbor_key(info, 25).length == 32 && cbor_key(info, 30).length == 32);
    memcpy(enc_id2, cbor_key(info, 25).data, 32);
    memcpy(enc_state2, cbor_key(info, 30).data, 32);
    assert(memcmp(enc_id1, enc_id2, 32) != 0);
    assert(memcmp(enc_state1, enc_state2, 32) != 0);

    /* Decrypt encIdentifier & encCredStoreState from both GetInfo calls: plaintexts must match! */
    uint8_t id1[16], id2[16], st1[16], st2[16];
    ppuat_decrypt_field(ppuat, "encIdentifier", enc_id1, id1);
    ppuat_decrypt_field(ppuat, "encIdentifier", enc_id2, id2);
    ppuat_decrypt_field(ppuat, "encCredStoreState", enc_state1, st1);
    ppuat_decrypt_field(ppuat, "encCredStoreState", enc_state2, st2);
    assert(memcmp(id1, id2, 16) == 0);
    assert(memcmp(st1, st2, 16) == 0);

    /* 4. Simulate full replug / reboot: vault is locked, enumerate using ONLY PPUAT! */
    ctap_new_session();
    cache.generation++;
    assert(!pin_vault_is_unlocked());

    assert(cm_call(&usb, 1, NULL, 0, 2, ppuat, rsp, &n) == 0x00);
    assert(!pin_vault_is_unlocked());
    cbor_item meta = {0};
    assert(cbor_parse(rsp + 1, n - 1, &meta));
    assert(cbor_key(meta, 1).value == 3 && cbor_key(meta, 2).value > 0);

    /* Also verify Protocol 1 HMAC works with PPUAT. */
    assert(cm_call(&usb, 1, NULL, 0, 1, ppuat, rsp, &n) == 0x00);
    assert(!pin_vault_is_unlocked());

    /* Enumerate RPs (0x02 + 0x03) while locked, and verify cross-channel CM continuation hijack is rejected. */
    ctap_pin_cache cache_b = {.generation = cache.generation + 10};
    ctap_ui usb_b = usb_ui(&cache_b);
    uint8_t rp_scoped_cm[32];
    assert(pin_v2_get_token(&usb_b, "1111", 0x04, "google.com", rp_scoped_cm) == 0x00);

    const uint8_t short_hash[] = {0xa1, 1, 0x41, 0};
    assert(cm_call(&usb, 2, short_hash, sizeof(short_hash), 2, ppuat, rsp, &n) == 0x02);
    assert(cm_call(&usb, 4, short_hash, sizeof(short_hash), 2, ppuat, rsp, &n) == 0x02);
    assert(cm_call(&usb, 2, NULL, 0, 2, ppuat, rsp, &n) == 0x00);
    cbor_item rp1 = {0}, rp2 = {0};
    assert(cbor_parse(rsp + 1, n - 1, &rp1) && cbor_key(rp1, 5).value == 2);
    /* Channel B (with RP-scoped ephemeral CM token) MUST NOT steal Channel A's PPUAT continuation! */
    assert(cm_call(&usb_b, 3, NULL, 0, 2, NULL, rsp, &n) == 0x30); /* NOT_ALLOWED */
    (void)read_info(&usb_b, rsp);
    /* Channel A can still finish its own continuation cleanly. */
    assert(cm_call(&usb, 3, NULL, 0, 2, NULL, rsp, &n) == 0x00);
    assert(cbor_parse(rsp + 1, n - 1, &rp2) && cbor_key(rp2, 4).length == 32);

    /* Re-lock after Channel B's ephemeral CM test. */
    ctap_new_session();
    cache.generation++;
    assert(!pin_vault_is_unlocked());

    /* Enumerate credentials for github.com (0x04 + 0x05) while locked. */
    uint8_t gh_hash[32], params[256];
    assert(!steadkey_sha256((const uint8_t *)"github.com", 10, gh_hash));
    cbor_writer pw = {.data = params, .capacity = sizeof(params)};
    cbor_head(&pw, 5, 1); cbor_int(&pw, 1); cbor_bytes(&pw, gh_hash, 32);
    assert(cm_call(&usb, 4, params, pw.length, 2, ppuat, rsp, &n) == 0x00);
    cbor_item c1 = {0}, c2 = {0};
    assert(cbor_parse(rsp + 1, n - 1, &c1) && cbor_key(c1, 9).value == 2);
    assert(cbor_key(c1, 8).type == 5 && !cbor_key(c1, 11).data);
    assert(cm_call(&usb, 5, NULL, 0, 2, NULL, rsp, &n) == 0x00);
    assert(cbor_parse(rsp + 1, n - 1, &c2) && cbor_key(c2, 7).type == 5);
    assert(!pin_vault_is_unlocked());

    uint8_t cm_token[32];
    assert(pin_v2_get_token(&usb, "1111", 4, "github.com", cm_token) == 0);
    assert(cm_call(&usb, 4, params, pw.length, 2, cm_token, rsp, &n) == 0);
    assert(cbor_parse(rsp + 1, n - 1, &c1) && cbor_bytes_of(cbor_key(c1, 11), 32));
    ctap_new_session();
    cache.generation++;

    /* 5. Security boundaries: PPUAT must NEVER allow delete, update, GetAssertion, or wrong token! */
    uint8_t wrong_tok[32] = {0xaa};
    assert(cm_call(&usb, 1, NULL, 0, 2, wrong_tok, rsp, &n) == 0x33); /* PIN_AUTH_INVALID */

    pw = (cbor_writer){.data = params, .capacity = sizeof(params)};
    cbor_head(&pw, 5, 1); cbor_int(&pw, 2);
    cbor_head(&pw, 5, 2); cbor_text(&pw, "id"); cbor_bytes(&pw, cred_alice, RESIDENT_ID_BYTES);
    cbor_text(&pw, "type"); cbor_text(&pw, "public-key");
    assert(cm_call(&usb, 6, params, pw.length, 2, ppuat, rsp, &n) == 0x36); /* PIN_REQUIRED */

    pw = (cbor_writer){.data = params, .capacity = sizeof(params)};
    cbor_head(&pw, 5, 2);
    cbor_int(&pw, 2); cbor_head(&pw, 5, 2);
    cbor_text(&pw, "id"); cbor_bytes(&pw, cred_alice, RESIDENT_ID_BYTES);
    cbor_text(&pw, "type"); cbor_text(&pw, "public-key");
    cbor_int(&pw, 3); cbor_head(&pw, 5, 2);
    cbor_text(&pw, "id"); cbor_bytes(&pw, (const uint8_t *)"u1", 2);
    cbor_text(&pw, "name"); cbor_text(&pw, "evil");
    assert(cm_call(&usb, 7, params, pw.length, 2, ppuat, rsp, &n) == 0x36); /* PIN_REQUIRED */

    /* GetAssertion signed with PPUAT must be rejected! */
    uint8_t challenge[32] = {7}, ga_mac[32];
    assert(!steadkey_hmac(STEADKEY_HASH_SHA256, ppuat, 32, challenge, 32, ga_mac));
    req[0] = 0x02;
    cbor_writer gw = {.data = req + 1, .capacity = sizeof(req) - 1};
    cbor_head(&gw, 5, 4);
    cbor_int(&gw, 1); cbor_text(&gw, "github.com");
    cbor_int(&gw, 2); cbor_bytes(&gw, challenge, 32);
    cbor_int(&gw, 6); cbor_bytes(&gw, ga_mac, 32);
    cbor_int(&gw, 7); cbor_int(&gw, 2);
    n = steadkey_fido_cbor_request(req, 1 + gw.length, rsp, &usb);
    assert(n == 1 && rsp[0] == 0x36); /* PIN_REQUIRED */
    assert(!pin_vault_is_unlocked());

    /* 6. Mutating credential via real CM token rotates encCredStoreState and updates RO metadata. */
    uint8_t cm_tok[32];
    assert(pin_v2_get_token(&usb, "1111", 0x04, NULL, cm_tok) == 0x00);
    pw = (cbor_writer){.data = params, .capacity = sizeof(params)};
    cbor_head(&pw, 5, 1); cbor_int(&pw, 2);
    cbor_head(&pw, 5, 2); cbor_text(&pw, "id"); cbor_bytes(&pw, cred_bob, RESIDENT_ID_BYTES);
    cbor_text(&pw, "type"); cbor_text(&pw, "public-key");
    assert(cm_call(&usb, 6, params, pw.length, 2, cm_tok, rsp, &n) == 0x00);

    ctap_new_session();
    cache.generation++;
    req[0] = 0x04;
    n = steadkey_fido_cbor_request(req, 1, rsp, &usb);
    assert(n > 1 && rsp[0] == 0x00 && cbor_parse(rsp + 1, n - 1, &info));
    uint8_t id3[16], st3[16];
    ppuat_decrypt_field(ppuat, "encIdentifier", cbor_key(info, 25).data, id3);
    ppuat_decrypt_field(ppuat, "encCredStoreState", cbor_key(info, 30).data, st3);
    assert(memcmp(id1, id3, 16) == 0);
    assert(memcmp(st1, st3, 16) != 0);

    assert(cm_call(&usb, 1, NULL, 0, 2, ppuat, rsp, &n) == 0x00);
    assert(cbor_parse(rsp + 1, n - 1, &meta) && cbor_key(meta, 1).value == 2);

    /* 6b. Stateless non-resident (rk=false) credentials use 0 slots, verify via allowList/excludeList,
     * respect credProtect/credBlob/RP isolation, and survive PIN changes. */
    uint32_t creds_before, remaining;
    assert(fido_inventory(&creds_before, &remaining) == STEADKEY_OK);
    uint8_t nr_id[128], nr_pub[64], nr_prot_id[128], nr_prot_pub[64];
    size_t nr_len = 0, nr_prot_len = 0;
    assert(register_non_resident(-7, &usb, "1111", "nr.example", NULL, 0, 0, NULL, nr_id, &nr_len, nr_pub) == 0x00);
    test_ed25519_nonresident();
    uint8_t esp_id[128], esp_pub[96];
    size_t esp_len;
    assert(!register_non_resident(-9, &usb, "1111", "nr.example", NULL, 0, 0, NULL, esp_id, &esp_len, esp_pub));
    assert(esp_id[4] == 3 && !assert_with_id(&usb, "1111", "nr.example", esp_id, esp_len, false, false, esp_pub, NULL));
    assert(nr_len == 66 && memcmp(nr_id, "SKNR\x01", 5) == 0);
    assert(register_non_resident(-7, &usb, "1111", "nr.example", NULL, 0, 3, "nr-blob",
                                 nr_prot_id, &nr_prot_len, nr_prot_pub) == 0x00);
    assert(nr_prot_len == 66 + 7);
    uint32_t creds_after;
    assert(fido_inventory(&creds_after, &remaining) == STEADKEY_OK);
    assert(creds_after == creds_before);
    assert(register_non_resident(-7, &usb, "1111", "nr.example", nr_id, nr_len, 0, NULL, NULL, NULL, NULL) == 0x19);
    assert(register_non_resident(-7, &usb, "1111", "other.example", nr_id, nr_len, 0, NULL, NULL, NULL, NULL) == 0x00);

    steadkey_runtime_lock();
    ctap_new_session();
    cache.generation++;
    assert(assert_with_id(&usb, "1111", "nr.example", nr_id, nr_len, true, false, NULL, NULL) == 0x00);
    assert(assert_with_id(&usb, "1111", "other.example", nr_id, nr_len, true, false, NULL, NULL) == 0x2e);
    assert(assert_with_id(&usb, "1111", "nr.example", nr_prot_id, nr_prot_len, true, false, NULL, NULL) == 0x2e);
    nr_id[0] = 'B';
    assert(assert_with_id(&usb, "1111", "nr.example", nr_id, nr_len, true, false, NULL, NULL) == 0x2e);
    nr_id[0] = 'S';
    nr_id[nr_len - 1] ^= 0x01;
    assert(assert_with_id(&usb, "1111", "nr.example", nr_id, nr_len, true, false, NULL, NULL) == 0x2e);
    nr_id[nr_len - 1] ^= 0x01;

    char blob_out[32] = {0};
    assert(assert_with_id(&usb, "1111", "nr.example", nr_id, nr_len, false, false, nr_pub, NULL) == 0x00);
    assert(assert_with_id(&usb, "1111", "nr.example", nr_prot_id, nr_prot_len, false, true, nr_prot_pub, blob_out) == 0x00);
    assert(strcmp(blob_out, "nr-blob") == 0);
    assert(assert_with_id(&usb, "1111", "nr.example", NULL, 0, false, false, NULL, NULL) == 0x2e);

    /* 7. PIN change invalidates old PPUAT immediately and fails closed until RO metadata is re-synced on new bank. */
    {
        const char *path = STEADKEY_RECORD_AREA_A_PREFIX STEADKEY_RECORD_NS_LOGIN_INDEX_WEB "/example.com";
        const vault_item_key key = {.bytes = {1}};
        static const uint8_t oversized[LOGIN_INDEX_BUCKET_LIMIT + 1] = {1};
        assert(vault_write_item(path, &key, oversized, LOGIN_INDEX_BUCKET_LIMIT) == STEADKEY_OK);
        assert(login_check_index_sizes('a') == STEADKEY_OK);
        assert(vault_write_item(path, &key, oversized, sizeof(oversized)) == STEADKEY_OK);
        assert(login_check_index_sizes('a') == STEADKEY_ERR_RECORD_FORMAT_INVALID);
        assert(pin_v2_set_or_change(&usb, "1111", "2222") != 0x00);
        assert(pin_vault_resume_change() == STEADKEY_OK);
        assert(vault_delete_item(path) == STEADKEY_OK);
    }
    const pin_retry_state old_retry = {.failure_count = 1};
    assert(pin_retry_upsert(&old_retry) == STEADKEY_OK);
    assert(setenv("STEADKEY_TEST_FAIL_ERASE", "pin_retry", 1) == 0);
    assert(pin_v2_set_or_change(&usb, "1111", "2222") == 0x00);
    pin_retry_state stale_retry;
    assert(pin_retry_find_unique(&stale_retry) == STEADKEY_ERR_PIN_RETRY_CHECK_BINDING_MISMATCH);
    assert(pin_vault_resume_change() == STEADKEY_OK);
    assert(unsetenv("STEADKEY_TEST_FAIL_ERASE") == 0);
    assert(pin_retry_delete() == STEADKEY_OK);
    ctap_new_session();
    cache.generation++;
    fido_ppuat_data read_only_token = {0};
    assert(fido_read_ppuat(false, &read_only_token) == STEADKEY_ERR_FIDO_PPUAT_NOT_FOUND);
    assert(cm_call(&usb, 1, NULL, 0, 2, ppuat, rsp, &n) == 0x33); /* PIN_AUTH_INVALID */

    uint8_t ppuat2[32];
    assert(pin_v2_get_token(&usb, "2222", 0x40, NULL, ppuat2) == 0x00);
    assert(fido_read_ppuat(false, &read_only_token) == STEADKEY_OK);
    mbedtls_platform_zeroize(&read_only_token, sizeof(read_only_token));
    assert(memcmp(ppuat, ppuat2, 32) != 0);
    req[0] = 0x04;
    n = steadkey_fido_cbor_request(req, 1, rsp, &usb);
    assert(n > 1 && rsp[0] == 0x00 && cbor_parse(rsp + 1, n - 1, &info));
    uint8_t id4[16];
    ppuat_decrypt_field(ppuat2, "encIdentifier", cbor_key(info, 25).data, id4);
    assert(memcmp(id1, id4, 16) == 0);
    assert(cm_call(&usb, 1, NULL, 0, 2, ppuat2, rsp, &n) == 0x00);
    assert(cbor_parse(rsp + 1, n - 1, &meta) && cbor_key(meta, 1).value == 2);
    /* Non-resident credentials survive PIN change ("1111" -> "2222"). */
    assert(assert_with_id(&usb, "2222", "nr.example", nr_id, nr_len, false, false, nr_pub, NULL) == 0x00);

    /* 7b. Corrupt fido_cfg must fail closed: block PCMR issuance, PPUAT CM, and GetInfo PPUAT fields. */
    {
        nvs_handle_t h = 0;
        /* Deliberately corrupt the persisted envelope, bypassing only the
         * typed writer here. Assert that the actual owner sees the corruption. */
        fido_config_data saved_cfg;
        const steadkey_result saved = fido_config_find_unique(&saved_cfg);
        assert(saved == STEADKEY_OK || saved == STEADKEY_ERR_FIDO_CONFIG_NOT_FOUND);
        assert(nvs_open_from_partition("vault", STEADKEY_RECORD_NS_STATE, NVS_READWRITE, &h) == ESP_OK);
        uint8_t bad_cfg[28 + 4 + FIDO_MIN_PIN_RP_MAX * 32 + 1] = {0xff, 0x00, 0xde, 0xad};
        assert(nvs_set_blob(h, "fido_cfg", bad_cfg, sizeof(bad_cfg)) == ESP_OK);
        assert(nvs_commit(h) == ESP_OK);
        nvs_close(h);
        /* Exceed the largest supported policy envelope by one byte.
         * Exercise both the pre-allocation bound and a bad tag at legal size. */
        assert(fido_config_find_unique(&(fido_config_data){0}) == STEADKEY_ERR_RECORD_FORMAT_INVALID);
        assert(nvs_open_from_partition("vault", STEADKEY_RECORD_NS_STATE, NVS_READWRITE, &h) == ESP_OK);
        assert(nvs_set_blob(h, "fido_cfg", bad_cfg, sizeof(bad_cfg) - 1) == ESP_OK);
        assert(nvs_commit(h) == ESP_OK);
        nvs_close(h);
        assert(fido_config_find_unique(&(fido_config_data){0}) ==
            STEADKEY_ERR_VAULT_RECORD_AUTHENTICATION_FAILED);

        assert(pin_v2_get_token(&usb, "2222", 0x40, NULL, tok) == 0x7f); /* OTHER */
        steadkey_runtime_lock();
        ctap_new_session();
        assert(!pin_vault_is_unlocked());
        assert(pin_v2_get_token(&usb, "2222", 0x01, "example.com", tok) == 0x7f); /* Non-PCMR policy failure relocks Vault */
        assert(!pin_vault_is_unlocked());
        {
            uint8_t cat_req[4] = {0x40, 0xa1, 0x02, 0x00}; /* mac_catalog over USB FIDO */
            n = steadkey_fido_cbor_request(cat_req, sizeof(cat_req), rsp, &usb);
            assert(n == 1 && rsp[0] == 0x01); /* INVALID_COMMAND */
        }
        assert(cm_call(&usb, 1, NULL, 0, 2, ppuat2, rsp, &n) == 0x7f); /* OTHER */
        assert(pin_v2_set_or_change(&usb, "2222", "3333") == 0x7f); /* OTHER: do not silently bypass policy */
        req[0] = 0x04;
        n = steadkey_fido_cbor_request(req, 1, rsp, &usb);
        assert(n > 1 && rsp[0] == 0x00 && cbor_parse(rsp + 1, n - 1, &info));
        assert(!cbor_key(info, 25).data && !cbor_key(info, 30).data);
        assert(cbor_key(info, 12).type == 7 && cbor_key(info, 12).value == 20); /* forcePinChange=false (no loop) */

        assert((saved == STEADKEY_OK ? fido_config_upsert(&saved_cfg) : fido_fixed_delete(FIDO_RECORD_CONFIG))
            == STEADKEY_OK);
        assert(cm_call(&usb, 1, NULL, 0, 2, ppuat2, rsp, &n) == 0x00);
    }

    test_large_blobs(&usb, "2222");
    test_fido_config(&usb, cred_alice);
    test_fido_reset_guards(&usb);

    /* Verify both COSE identifiers through the same registration and restore path. */
    const int ed_algorithms[] = {-8, -19};
    for (size_t index = 0; index < 2; ++index) {
        const int alg = ed_algorithms[index];
        uint8_t info_req[1] = {0x04};
        n = steadkey_fido_cbor_request(info_req, 1, rsp, &usb);
        assert(n > 1 && rsp[0] == 0x00 && cbor_parse(rsp + 1, n - 1, &info));
        bool saw_mc = false, saw_eddsa = false;
        cbor_reader er = cbor_children(cbor_key(info, 2));
        cbor_item e;
        while (cbor_read(&er, &e)) if (cbor_text_is(e, "hmac-secret-mc")) saw_mc = true;
        cbor_reader ar = cbor_children(cbor_key(info, 10));
        cbor_item a;
        bool saw_esp = false, saw_es384 = false;
        while (cbor_read(&ar, &a)) {
            saw_eddsa |= cbor_int_is(cbor_field(a, "alg"), alg);
            saw_esp |= cbor_int_is(cbor_field(a, "alg"), -9);
            saw_es384 |= cbor_int_is(cbor_field(a, "alg"), -35);
        }
        assert(saw_esp && saw_es384);
        assert(saw_mc && saw_eddsa);

        uint8_t tok[32], pub[65], secret[64], salt[32], salt_enc[48], salt_auth[32];
        assert(pin_v2_get_token(&usb, "123456", 1, "eddsa.example", tok) == 0x00);
        establish_pin_v2_secret(&usb, pub, secret);
        memset(salt, 0x5a, sizeof(salt));
        assert(random_bytes(salt_enc, 16) == STEADKEY_OK);
        aes_cbc_op(true, secret + 32, 32, salt_enc, salt, salt_enc + 16, 32);
        assert(!steadkey_hmac(STEADKEY_HASH_SHA256, secret, 32, salt_enc, sizeof(salt_enc), salt_auth));

        uint8_t cdh[32] = {0x22}, mac[32];
        assert(!steadkey_hmac(STEADKEY_HASH_SHA256, tok, 32, cdh, 32, mac));
        uint8_t mc_req[512];
        mc_req[0] = 0x01;
        cbor_writer w = {.data = mc_req + 1, .capacity = sizeof(mc_req) - 1};
        cbor_head(&w, 5, 8);
        cbor_int(&w, 1); cbor_bytes(&w, cdh, 32);
        cbor_int(&w, 2); cbor_head(&w, 5, 1); cbor_text(&w, "id"); cbor_text(&w, "eddsa.example");
        cbor_int(&w, 3); cbor_head(&w, 5, 2); cbor_text(&w, "id"); cbor_bytes(&w, (const uint8_t *)"u1", 2);
            cbor_text(&w, "name"); cbor_text(&w, "ed");
        cbor_int(&w, 4); cbor_head(&w, 4, 1); cbor_head(&w, 5, 2);
            cbor_text(&w, "alg"); cbor_int(&w, alg); cbor_text(&w, "type"); cbor_text(&w, "public-key");
        cbor_int(&w, 6); cbor_head(&w, 5, 2);
            cbor_text(&w, "hmac-secret"); cbor_bool(&w, true);
            cbor_text(&w, "hmac-secret-mc"); cbor_head(&w, 5, 4);
                cbor_int(&w, 1); write_cose_ecdh(&w, pub);
                cbor_int(&w, 2); cbor_bytes(&w, salt_enc, sizeof(salt_enc));
                cbor_int(&w, 3); cbor_bytes(&w, salt_auth, sizeof(salt_auth));
                cbor_int(&w, 4); cbor_int(&w, 2);
        cbor_int(&w, 7); cbor_head(&w, 5, 1); cbor_text(&w, "rk"); cbor_bool(&w, true);
        cbor_int(&w, 8); cbor_bytes(&w, mac, 32);
        cbor_int(&w, 9); cbor_int(&w, 2);
        assert(!w.bad);
        n = steadkey_fido_cbor_request(mc_req, 1 + w.length, rsp, &usb);
        assert(n > 1 && rsp[0] == 0x00);
        cbor_item mc_rsp = {0};
        assert(cbor_parse(rsp + 1, n - 1, &mc_rsp));
        cbor_item ad = cbor_key(mc_rsp, 2);
        assert(ad.type == 2 && ad.length > 55 + 32);
        uint16_t cid_len = (uint16_t)((ad.data[53] << 8) | ad.data[54]);
        assert(cid_len == 32);
        uint8_t ed_id[32];
        memcpy(ed_id, ad.data + 55, 32);
        cbor_item cose = {0}, mc_exts = {0};
        cbor_reader ad_tail = {.next = ad.data + 55 + 32, .end = ad.data + ad.length};
        assert(cbor_read(&ad_tail, &cose) && cbor_read(&ad_tail, &mc_exts) && ad_tail.next == ad_tail.end);
        assert(cbor_int_is(cbor_key(cose, 1), 1) && cbor_int_is(cbor_key(cose, 3), alg) &&
               cbor_int_is(cbor_key(cose, -1), 6));
        cbor_item ed_x = cbor_key(cose, -2);
        assert(ed_x.type == 2 && ed_x.length == 32);
        uint8_t ed_pub[32];
        memcpy(ed_pub, ed_x.data, 32);
        cbor_item hs_mc = cbor_field(mc_exts, "hmac-secret-mc");
        assert(hs_mc.type == 2 && hs_mc.length == 48);
        uint8_t mc_plain[32];
        aes_cbc_op(false, secret + 32, 32, hs_mc.data, hs_mc.data + 16, mc_plain, 32);

        /* GetAssertion on the Ed25519 credential with hmac-secret; verify sig AND matching secret output. */
        assert(pin_v2_get_token(&usb, "123456", 2, "eddsa.example", tok) == 0x00);
        uint8_t ga_cdh[32] = {0x33}, ga_mac[32];
        assert(!steadkey_hmac(STEADKEY_HASH_SHA256, tok, 32, ga_cdh, 32, ga_mac));
        uint8_t ga_req[512];
        ga_req[0] = 0x02;
        w = (cbor_writer){.data = ga_req + 1, .capacity = sizeof(ga_req) - 1};
        cbor_head(&w, 5, 6);
        cbor_int(&w, 1); cbor_text(&w, "eddsa.example");
        cbor_int(&w, 2); cbor_bytes(&w, ga_cdh, 32);
        cbor_int(&w, 3); cbor_head(&w, 4, 1); cbor_head(&w, 5, 2);
            cbor_text(&w, "id"); cbor_bytes(&w, ed_id, 32); cbor_text(&w, "type"); cbor_text(&w, "public-key");
        cbor_int(&w, 4); cbor_head(&w, 5, 1);
            cbor_text(&w, "hmac-secret"); cbor_head(&w, 5, 4);
                cbor_int(&w, 1); write_cose_ecdh(&w, pub);
                cbor_int(&w, 2); cbor_bytes(&w, salt_enc, sizeof(salt_enc));
                cbor_int(&w, 3); cbor_bytes(&w, salt_auth, sizeof(salt_auth));
                cbor_int(&w, 4); cbor_int(&w, 2);
        cbor_int(&w, 6); cbor_bytes(&w, ga_mac, 32);
        cbor_int(&w, 7); cbor_int(&w, 2);
        n = steadkey_fido_cbor_request(ga_req, 1 + w.length, rsp, &usb);
        assert(n > 1 && rsp[0] == 0x00);
        cbor_item ga_rsp = {0}, ga_exts = {0};
        assert(cbor_parse(rsp + 1, n - 1, &ga_rsp));
        cbor_item ga_ad = cbor_key(ga_rsp, 2), ga_sig = cbor_key(ga_rsp, 3);
        assert(ga_sig.type == 2 && ga_sig.length == 64);
        assert(cbor_parse(ga_ad.data + 37, ga_ad.length - 37, &ga_exts));
        cbor_item hs_ga = cbor_field(ga_exts, "hmac-secret");
        assert(hs_ga.type == 2 && hs_ga.length == 48);
        uint8_t ga_plain[32];
        aes_cbc_op(false, secret + 32, 32, hs_ga.data, hs_ga.data + 16, ga_plain, 32);
        assert(memcmp(mc_plain, ga_plain, 32) == 0);
        uint8_t signed_msg[300];
        memcpy(signed_msg, ga_ad.data, ga_ad.length);
        memcpy(signed_msg + ga_ad.length, ga_cdh, 32);
        write_fixture("resident.pub", ed_pub, sizeof(ed_pub));
        write_fixture("resident.msg", signed_msg, ga_ad.length + 32);
        write_fixture("resident.sig", ga_sig.data, ga_sig.length);
        /* Recreate through the same API used by restore, preserving the original RP public key. */
        passkey_item_data restored;
        passkey_credential_id resident;
        memcpy(resident.bytes, ed_id, sizeof(resident.bytes));
        assert(!fido_find(ed_id, sizeof(ed_id), NULL, true, &restored));
        assert(restored.algorithm == alg);
        assert(!fido_delete_credential(&resident));
        assert(!fido_create_resident(&resident, &restored));
        mbedtls_platform_zeroize(&restored, sizeof(restored));
        assert(!fido_find(ed_id, sizeof(ed_id), NULL, true, &restored));
        uint8_t restored_sig[64];
        assert(restored.algorithm == alg && !fido_sign_eddsa(restored.key_material,
            signed_msg, ga_ad.length + 32, restored_sig));
        assert(!memcmp(restored_sig, ga_sig.data, sizeof(restored_sig)));
        write_fixture("restored.sig", restored_sig, sizeof(restored_sig));
        mbedtls_platform_zeroize(&restored, sizeof(restored));
        printf("PASS CTAP2 Ed25519 (%d) + hmac-secret-mc round-trip and deterministic signing\n", alg);
    }

    /* Resident ECDSA with hmac-secret-mc, assertion and restore. */
    const int ecdsa_algorithms[] = {-9, -35};
    for (size_t index = 0; index < 2; ++index) {
        const int alg = ecdsa_algorithms[index];
        const size_t width = alg == -35 ? 48 : 32;
        uint8_t tok[32], pub[65], secret[64], salt[32], salt_enc[48], salt_auth[32];
        assert(pin_v2_get_token(&usb, "123456", 1, "esp256.example", tok) == 0x00);
        establish_pin_v2_secret(&usb, pub, secret);
        memset(salt, 0x3c, sizeof(salt));
        assert(random_bytes(salt_enc, 16) == STEADKEY_OK);
        aes_cbc_op(true, secret + 32, 32, salt_enc, salt, salt_enc + 16, 32);
        assert(!steadkey_hmac(STEADKEY_HASH_SHA256, secret, 32, salt_enc, sizeof(salt_enc), salt_auth));

        uint8_t cdh[32] = {0x44}, mac[32];
        assert(!steadkey_hmac(STEADKEY_HASH_SHA256, tok, 32, cdh, 32, mac));
        uint8_t mc_req[512];
        mc_req[0] = 0x01;
        cbor_writer w = {.data = mc_req + 1, .capacity = sizeof(mc_req) - 1};
        cbor_head(&w, 5, 8);
        cbor_int(&w, 1); cbor_bytes(&w, cdh, 32);
        cbor_int(&w, 2); cbor_head(&w, 5, 1); cbor_text(&w, "id"); cbor_text(&w, "esp256.example");
        cbor_int(&w, 3); cbor_head(&w, 5, 2); cbor_text(&w, "id"); cbor_bytes(&w, (const uint8_t *)"u9", 2);
            cbor_text(&w, "name"); cbor_text(&w, "esp");
        cbor_int(&w, 4); cbor_head(&w, 4, 1); cbor_head(&w, 5, 2);
            cbor_text(&w, "alg"); cbor_int(&w, alg); cbor_text(&w, "type"); cbor_text(&w, "public-key");
        cbor_int(&w, 6); cbor_head(&w, 5, 2);
            cbor_text(&w, "hmac-secret"); cbor_bool(&w, true);
            cbor_text(&w, "hmac-secret-mc"); cbor_head(&w, 5, 4);
                cbor_int(&w, 1); write_cose_ecdh(&w, pub);
                cbor_int(&w, 2); cbor_bytes(&w, salt_enc, sizeof(salt_enc));
                cbor_int(&w, 3); cbor_bytes(&w, salt_auth, sizeof(salt_auth));
                cbor_int(&w, 4); cbor_int(&w, 2);
        cbor_int(&w, 7); cbor_head(&w, 5, 1); cbor_text(&w, "rk"); cbor_bool(&w, true);
        cbor_int(&w, 8); cbor_bytes(&w, mac, 32);
        cbor_int(&w, 9); cbor_int(&w, 2);
        assert(!w.bad);
        n = steadkey_fido_cbor_request(mc_req, 1 + w.length, rsp, &usb);
        assert(n > 1 && rsp[0] == 0x00);
        cbor_item mc_rsp = {0};
        assert(cbor_parse(rsp + 1, n - 1, &mc_rsp));
        cbor_item ad = cbor_key(mc_rsp, 2);
        assert(ad.type == 2 && ad.length > 55 + 32);
        assert(((ad.data[53] << 8) | ad.data[54]) == 32);
        uint8_t esp_id[32], esp_pub[64];
        memcpy(esp_id, ad.data + 55, 32);
        cbor_item cose = {0}, mc_exts = {0};
        cbor_reader ad_tail = {.next = ad.data + 55 + 32, .end = ad.data + ad.length};
        assert(cbor_read(&ad_tail, &cose) && cbor_read(&ad_tail, &mc_exts) && ad_tail.next == ad_tail.end);
        assert(cbor_int_is(cbor_key(cose, 1), 2) && cbor_int_is(cbor_key(cose, 3), alg) &&
               cbor_int_is(cbor_key(cose, -1), width == 48 ? 2 : 1));
        cbor_item x = cbor_key(cose, -2), y = cbor_key(cose, -3);
        assert(x.length == width && y.length == width);
        memcpy(esp_pub, x.data, width);
        memcpy(esp_pub + width, y.data, width);
        cbor_item hs_mc = cbor_field(mc_exts, "hmac-secret-mc");
        assert(hs_mc.type == 2 && hs_mc.length == 48);
        uint8_t mc_plain[32];
        aes_cbc_op(false, secret + 32, 32, hs_mc.data, hs_mc.data + 16, mc_plain, 32);

        assert(assert_with_key(&usb, "123456", "esp256.example", esp_id, 32, false, false, esp_pub, NULL, width) == 0x00);
        passkey_item_data restored;
        passkey_credential_id resident;
        memcpy(resident.bytes, esp_id, sizeof(resident.bytes));
        assert(!fido_find(esp_id, sizeof(esp_id), NULL, true, &restored) && restored.algorithm == alg);
        assert(!fido_delete_credential(&resident));
        assert(!fido_create_resident(&resident, &restored));
        mbedtls_platform_zeroize(&restored, sizeof(restored));
        assert(assert_with_key(&usb, "123456", "esp256.example", esp_id, 32, false, false, esp_pub, NULL, width) == 0x00);
        assert(!fido_delete_credential(&resident));
        printf("PASS CTAP2 resident %d + hmac-secret-mc, assertion, and restore\n", alg);
    }

    {
        passkey_item_data row = {.algorithm = PASSKEY_ES384, .rp_id = "nr.example", .rp_id_length = 10,
            .cred_blob_length = PASSKEY_CRED_BLOB_MAX, .cred_blob = {[31] = 0x39}};
        passkey_rp_id_hash rp;
        uint8_t id[FIDO_SEALED_ID_MAX], point[97];
        passkey_public_key key;
        size_t length;
        assert(!steadkey_sha256(row.rp_id, row.rp_id_length, rp.bytes));
        assert(!fido_register(&row, rp.bytes, false, id, &length, &key, NULL));
        assert(length == 114 && fido_find(id, 81, &rp, true, &row) != STEADKEY_OK);
        assert(!fido_find(id, length, &rp, true, &row) && row.algorithm == PASSKEY_ES384);
        assert(row.cred_blob_length == 32 && row.cred_blob[31] == 0x39);
        assert(!steadkey_nist_public(48, row.key_material, NULL, point) && !memcmp(point, key.bytes, 97));
        assert(!assert_with_key(&ble, "123456", "nr.example", id, length, false, false, key.bytes + 1, NULL, 48));
    }

    /* 8. FIDO Reset wipes PPUAT, identifier, and credentials; persist id1 + nr_id for cold post-reset check. */
    FILE *f = fopen("ppuat_id1.bin", "wb");
    assert(f && fwrite(id1, 1, sizeof(id1), f) == sizeof(id1) && fclose(f) == 0);
    uint8_t nr_len_byte = (uint8_t)nr_len;
    FILE *fnr = fopen("nr_id.bin", "wb");
    assert(fnr && fwrite(&nr_len_byte, 1, 1, fnr) == 1 && fwrite(nr_id, 1, nr_len, fnr) == nr_len && fclose(fnr) == 0);
    req[0] = 0x07;
    n = steadkey_fido_cbor_request(req, 1, rsp, &usb);
    assert(n == 1 && rsp[0] == 0x00);

    puts("PASS CTAP 2.3 PPUAT lifecycle, locked enumeration, HKDF/AES-128-CBC, and security boundaries");
}

static void run_ctap_ppuat_post_reset_test(void)
{
    ctap_new_session();
    ctap_pin_cache cache = {.generation = 1};
    ctap_ui usb = usb_ui(&cache);
    uint8_t req[256], rsp[CTAP_LIMIT], id1[16];
    size_t n;

    FILE *f = fopen("ppuat_id1.bin", "rb");
    assert(f && fread(id1, 1, sizeof(id1), f) == sizeof(id1) && fclose(f) == 0);

    req[0] = 0x04;
    n = steadkey_fido_cbor_request(req, 1, rsp, &usb);
    assert(n > 1 && rsp[0] == 0x00);
    cbor_item info = {0}, meta = {0};
    assert(cbor_parse(rsp + 1, n - 1, &info));
    assert(!cbor_flag(cbor_key(info, 4), "clientPin"));
    assert(!cbor_key(info, 25).data && !cbor_key(info, 30).data);

    assert(pin_v2_set_or_change(&usb, NULL, "1111") == 0x00);
    uint8_t ppuat3[32];
    assert(pin_v2_get_token(&usb, "1111", 0x40, NULL, ppuat3) == 0x00);
    n = steadkey_fido_cbor_request(req, 1, rsp, &usb);
    assert(n > 1 && rsp[0] == 0x00 && cbor_parse(rsp + 1, n - 1, &info));
    uint8_t id5[16];
    ppuat_decrypt_field(ppuat3, "encIdentifier", cbor_key(info, 25).data, id5);
    assert(memcmp(id1, id5, 16) != 0);
    assert(cm_call(&usb, 1, NULL, 0, 2, ppuat3, rsp, &n) == 0x00);
    assert(cbor_parse(rsp + 1, n - 1, &meta) && cbor_key(meta, 1).value == 0);

    uint8_t nr_len_byte = 0, nr_id[128];
    FILE *fnr = fopen("nr_id.bin", "rb");
    assert(fnr && fread(&nr_len_byte, 1, 1, fnr) == 1 && nr_len_byte >= 66 && nr_len_byte <= 128 &&
           fread(nr_id, 1, nr_len_byte, fnr) == nr_len_byte && fclose(fnr) == 0);
    assert(assert_with_id(&usb, "1111", "nr.example", nr_id, nr_len_byte, true, false, NULL, NULL) == 0x2e);
    assert(assert_with_id(&usb, "1111", "nr.example", nr_id, nr_len_byte, false, false, NULL, NULL) == 0x2e);

    pin_check_record legacy_check;
    assert(pin_check_find_unique(&legacy_check) == STEADKEY_OK && legacy_check.code_points == 4);
    legacy_check.code_points = 0;
    assert(pin_check_update(&legacy_check) == STEADKEY_OK);
    assert(fido_update_pin_policy(5, false) == STEADKEY_OK);
    fido_config_data policy;
    assert(fido_read_config(&policy) == STEADKEY_OK && policy.force_pin_change);
    puts("PASS CTAP 2.3 PPUAT cold post-reset state, rotated identifier, non-resident reset, and empty credential store");
}


int main(int argc, char **argv)
{
    if (argc != 2 || (strcmp(argv[1], "ctap-ppuat") && strcmp(argv[1], "ctap-ppuat-post-reset"))) {
        fprintf(stderr, "usage: %s ctap-ppuat|ctap-ppuat-post-reset\n", argv[0]);
        return 2;
    }
    assert(steadkey_crypto_init() == STEADKEY_OK);
    assert(steadkey_runtime_initialize() == STEADKEY_OK);
    steadkey_load_settings();
    if (!strcmp(argv[1], "ctap-ppuat")) {
        test_curve25519_vectors();
        test_curve25519_adapter();
        test_attestation();
        test_resident_rp_prefix();
        run_ctap_ppuat_test();
    } else run_ctap_ppuat_post_reset_test();
    return 0;
}
