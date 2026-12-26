#include "protocol/card_key_wire.h"
#include "auth/usb_fido_access.h"
#include "auth/oath_session.h"
#include "protocol/oath_apdu.h"
#include "protocol/private_message.h"
#include "hal/crypto.h"
#include "hal/random.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static uint32_t store_epoch = 1;
static const uint8_t oath_key[16] = {1,2,3,4};

void mbedtls_platform_zeroize(void *ptr, size_t len) { memset(ptr, 0, len); }
int mbedtls_ct_memcmp(const void *a, const void *b, size_t len) { return memcmp(a, b, len); }
steadkey_result random_bytes(void *ptr, size_t len) { memset(ptr, 0x76, len); return STEADKEY_OK; }
size_t steadkey_hash_size(steadkey_hash hash)
{
    return hash == STEADKEY_HASH_SHA1 ? 20 : hash == STEADKEY_HASH_SHA256 ? 32 : 64;
}
steadkey_result steadkey_hmac(steadkey_hash hash, const uint8_t *key, size_t key_length,
    const uint8_t *data, size_t length, uint8_t *out)
{
    /* Exercise flow and proof binding, not the cryptographic primitive. */
    for (size_t i = 0; i < steadkey_hash_size(hash); ++i)
        out[i] = (uint8_t)(i ^ data[i % length] ^ key[i % key_length]);
    return STEADKEY_OK;
}

static smartcard_oath_access_result access_state(void *ctx, uint8_t id[8], uint8_t key[16])
{
    (void)ctx;
    memset(id, 0x37, 8);
    memcpy(key, oath_key, 16);
    return OATH_ACCESS_SET;
}
static uint32_t auth_epoch(void *ctx) { (void)ctx; return store_epoch; }
static bool challenge_bytes(void *ctx, uint8_t out[8])
{
    (void)ctx;
    memset(out, 0x19, 8);
    return true;
}
static smartcard_oath_read_result empty_list(void *ctx, vault_item_cursor *cursor, smartcard_oath_entry *entry)
{
    (void)ctx; (void)cursor; (void)entry;
    return OATH_ENTRY_END;
}

static uint16_t run(smartcard_oath_session *session, const smartcard_oath_storage *storage,
    const uint8_t *request, size_t length, uint8_t out[64], size_t *out_len)
{
    smartcard_apdu apdu;
    assert(smartcard_apdu_parse(request, length, &apdu));
    *out_len = smartcard_oath_run(session, storage, &apdu, out, 64);
    assert(*out_len >= 2);
    return (uint16_t)((uint16_t)out[*out_len - 2] << 8 | out[*out_len - 1]);
}

static void test_card_wire(void)
{
    const uint8_t name[] = {0x71, 3, 't', 0xc3, 0xa9};
    oath_wire_bytes decoded;
    assert(oath_wire_decode_delete((oath_wire_bytes){name, sizeof(name)}, &decoded));
    assert(decoded.length == 3 && !memcmp(decoded.data, name + 2, 3));
    const uint8_t invalid_name[] = {0x71, 2, 't', 0};
    assert(!oath_wire_decode_delete((oath_wire_bytes){invalid_name, sizeof(invalid_name)}, &decoded));
    const uint8_t invalid_utf8[] = {0x71, 2, 0xc3, 0x28};
    const uint8_t valid_utf8[] = {0x71, 2, 0xc3, 0xa9};
    assert(!oath_wire_decode_delete((oath_wire_bytes){invalid_utf8, sizeof(invalid_utf8)}, &decoded));
    assert(oath_wire_decode_delete((oath_wire_bytes){valid_utf8, sizeof(valid_utf8)}, &decoded));
    const uint8_t put[] = {0x71, 1, 'x', 0x73, 3, 0x21, 6, 0x01, 0x78, 2};
    oath_wire_put item;
    assert(oath_wire_decode_put((oath_wire_bytes){put, sizeof(put)}, &item));
    assert(item.touch && item.digits == 6 && item.seed.length == 1 && item.seed.data[0] == 1);

    uint8_t witness[38] = {0x7c, 36, 0x80, 16};
    witness[20] = 0x81;
    witness[21] = 16;
    smartcard_apdu apdu = {.data = witness, .length = sizeof(witness)};
    const uint8_t *proof, *challenge;
    assert(piv_wire_decode_witness(&apdu, &proof, &challenge) == STEADKEY_PIV_WITNESS_REQUEST_FINISH);
    assert(proof == witness + 4 && challenge == witness + 22);
    witness[21] = 15;
    assert(piv_wire_decode_witness(&apdu, &proof, &challenge) == STEADKEY_ERR_PIV_WITNESS_REQUEST_FORMAT);
    assert(!proof && !challenge);
    uint8_t signature[64] = {0x80}, response[PIV_SIGNATURE_REPLY_MAX_BYTES];
    signature[32] = 0x80;
    assert(piv_wire_write_signature(response, signature) == sizeof(response));
    assert(response[0] == 0x7c && response[4] == 0x30 && response[7] == 33 && !response[8]);

    const uint8_t key_request[] = {0xb8, 0};
    apdu = (smartcard_apdu){.p1 = 0x81, .length = sizeof(key_request), .data = key_request};
    pgp_wire_role role;
    bool generate;
    assert(pgp_wire_decode_key_request(&apdu, &role, &generate) == 0x9000);
    assert(!generate && role == CARD_PGP_DECRYPTION);
    uint8_t aid[16];
    pgp_wire_write_aid(aid, UINT32_C(0x01020304));
    assert(pgp_wire_match_aid(aid, 6, 0));
    assert(pgp_wire_match_aid(aid, sizeof(aid), UINT32_C(0x01020304)));
    assert(!pgp_wire_match_aid(aid, sizeof(aid), UINT32_C(0x01020305)));

    assert(usb_fido_u2f_admitted(true, true, false));
    assert(!usb_fido_u2f_admitted(true, true, true));
    assert(!usb_fido_u2f_admitted(true, false, false));
    assert(!usb_fido_u2f_admitted(false, true, false));
    assert(!usb_management_bootloader_admitted(true));
    assert(usb_management_bootloader_admitted(false));
}

int main(void)
{
    test_card_wire();
    smartcard_oath_session session = {0};
    const smartcard_oath_storage storage = {
        .access = access_state, .auth_epoch = auth_epoch, .challenge = challenge_bytes, .read = empty_list
    };
    const uint8_t select[] = {0,0xa4,4,0,7,0xa0,0,0,5,0x27,0x21,1};
    const uint8_t list[] = {0,0xa1,0,0};
    uint8_t validate[37] = {0,0xa3,0,0,32,0x75,20};
    validate[27] = 0x74; validate[28] = 8;
    memset(validate + 29, 0x29, 8);
    uint8_t device_challenge[8], expected_proof[20], out[64];
    memset(device_challenge, 0x19, 8);
    assert(oath_make_proof(oath_key, device_challenge, validate + 7));
    assert(oath_make_proof(oath_key, validate + 29, expected_proof));
    size_t n;

    assert(run(&session, &storage, select, sizeof(select), out, &n) == 0x9000);
    assert(run(&session, &storage, list, sizeof(list), out, &n) == 0x6982);
    assert(run(&session, &storage, validate, sizeof(validate), out, &n) == 0x9000);
    assert(n == 24 && out[0] == 0x75 && out[1] == 20 && !memcmp(out + 2, expected_proof, 20));
    assert(run(&session, &storage, validate, sizeof(validate), out, &n) == 0x6982);
    assert(run(&session, &storage, list, sizeof(list), out, &n) == 0x9000);
    store_epoch++;
    assert(run(&session, &storage, list, sizeof(list), out, &n) == 0x6982);
    assert(run(&session, &storage, select, sizeof(select), out, &n) == 0x9000);
    validate[7] ^= 1;
    assert(run(&session, &storage, validate, sizeof(validate), out, &n) == 0x6982);
    assert(run(&session, &storage, list, sizeof(list), out, &n) == 0x6982);
    validate[7] ^= 1;
    validate[29] ^= 1;
    assert(oath_make_proof(oath_key, validate + 29, expected_proof));
    assert(run(&session, &storage, validate, sizeof(validate), out, &n) == 0x9000);
    assert(n == 24 && !memcmp(out + 2, expected_proof, 20));
    assert(run(&session, &storage, validate, sizeof(validate), out, &n) == 0x6982);
    assert(run(&session, &storage, list, sizeof(list), out, &n) == 0x9000);

    steadkey_oath_web_reply web;
    steadkey_oath_web_epoch(store_epoch);
    assert(steadkey_oath_web_open(false, oath_key, true, validate + 7, validate + 29, &web) ==
           STEADKEY_ERR_OATH_WEB_EXCHANGE_INPUT_INVALID);
    assert(steadkey_oath_web_open(false, oath_key, false, NULL, NULL, &web) == STEADKEY_OATH_WEB_PUBLIC);
    assert(steadkey_oath_web_granted(web.token));
    assert(steadkey_oath_web_open(true, oath_key, false, NULL, NULL, &web) == STEADKEY_OATH_WEB_CHALLENGE);
    assert(!steadkey_oath_web_granted(web.token));
    assert(oath_make_proof(oath_key, web.challenge, validate + 7));
    assert(steadkey_oath_web_open(true, oath_key, true, validate + 7, validate + 29, &web) ==
           STEADKEY_OATH_WEB_GRANTED);
    assert(steadkey_oath_web_granted(web.token) && !memcmp(web.proof, expected_proof, 20));
    cbor_writer writer = {.data = out, .capacity = sizeof(out)};
    const uint8_t id[8] = {1};
    steadkey_private_write_oath_view(&writer, id, true, web.token, NULL, web.proof);
    cbor_item response;
    assert(!writer.bad && cbor_parse(out, writer.length, &response) && response.value == 4);
    assert(cbor_key(response, 1).length == STEADKEY_OATH_VIEW_BYTES && cbor_key(response, 4).data == NULL &&
           cbor_key(response, 5).length == OATH_PROOF_BYTES);
    assert(steadkey_oath_web_open(true, oath_key, true, validate + 7, validate + 29, &web) ==
           STEADKEY_ERR_OATH_WEB_EXCHANGE_INPUT_INVALID);
    steadkey_oath_web_epoch(++store_epoch);
    assert(!steadkey_oath_web_granted(web.token));

    puts("PASS card wire codecs and USB admission, independent CCID/Web OATH grants");
    return 0;
}
