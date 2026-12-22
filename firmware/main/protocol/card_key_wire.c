#include "bluekey_errors.h"
#include "protocol/bluekey_status.h"
#include "protocol/card_key_wire.h"
#include "common/es256_der.h"

#include <string.h>

static const uint8_t *exact_body(const smartcard_apdu *apdu, const uint8_t *prefix,
                                 size_t prefix_size, size_t body_size)
{
    return apdu->length == prefix_size + body_size && !memcmp(apdu->data, prefix, prefix_size) ?
           apdu->data + prefix_size : NULL;
}

static bool ber_read_tlv(const uint8_t *buf, size_t len, size_t *offset,
                         uint8_t *tag, const uint8_t **value, size_t *val_len)
{
    size_t pos = *offset;
    if (pos + 2 > len) return false;
    *tag = buf[pos++];
    size_t l = buf[pos++];
    if (l & 0x80u) {
        const size_t nbytes = l & 0x7fu;
        if (!nbytes || nbytes > 2 || pos + nbytes > len) return false;
        l = 0;
        for (size_t i = 0; i < nbytes; ++i) l = (l << 8) | buf[pos++];
    }
    if (pos + l > len) return false;
    *value = buf + pos;
    *val_len = l;
    *offset = pos + l;
    return true;
}

static const uint8_t *piv_decode_dynamic_auth(const smartcard_apdu *apdu, uint8_t want_tag, size_t want_len)
{
    if (!apdu || !apdu->data || apdu->length < 4) return NULL;
    size_t outer_off = 0;
    uint8_t outer_tag = 0;
    const uint8_t *inner = NULL;
    size_t inner_len = 0;
    if (!ber_read_tlv(apdu->data, apdu->length, &outer_off, &outer_tag, &inner, &inner_len) ||
        outer_tag != 0x7c || outer_off != apdu->length)
        return NULL;
    bool saw_response = false;
    const uint8_t *payload = NULL;
    size_t pos = 0;
    while (pos < inner_len) {
        uint8_t tag = 0;
        const uint8_t *val = NULL;
        size_t vlen = 0;
        if (!ber_read_tlv(inner, inner_len, &pos, &tag, &val, &vlen)) return NULL;
        if (tag == 0x82 && vlen == 0 && !saw_response) {
            saw_response = true;
        } else if (tag == want_tag && vlen == want_len && !payload) {
            payload = val;
        } else {
            return NULL;
        }
    }
    return saw_response ? payload : NULL;
}

const uint8_t *piv_wire_decode_sign(const smartcard_apdu *apdu)
{
    return piv_decode_dynamic_auth(apdu, 0x81, 32);
}

const uint8_t *piv_wire_decode_agree(const smartcard_apdu *apdu)
{
    return piv_decode_dynamic_auth(apdu, 0x85, CARD_P256_POINT_BYTES);
}

piv_wire_witness piv_wire_decode_witness(const smartcard_apdu *apdu,
    const uint8_t **witness, const uint8_t **challenge)
{
    *witness = *challenge = NULL;
    static const uint8_t begin[] = {0x7c, 2, 0x80, 0};
    if (exact_body(apdu, begin, sizeof(begin), 0)) return BLUEKEY_PIV_WITNESS_REQUEST_BEGIN;
    const uint8_t *data = apdu->data;
    if (apdu->length != 38 || data[0] != 0x7c || data[1] != 36 ||
        data[2] != 0x80 || data[3] != 16 || data[20] != 0x81 || data[21] != 16)
        return BLUEKEY_ERR_PIV_WITNESS_REQUEST_FORMAT;
    *witness = data + 4;
    *challenge = data + 22;
    return BLUEKEY_PIV_WITNESS_REQUEST_FINISH;
}

bool piv_wire_decode_management_key(const smartcard_apdu *apdu,
    uint8_t *algorithm, uint8_t *length, const uint8_t **key)
{
    if (apdu->length < 3 || apdu->data[1] != 0x9b) return false;
    const uint8_t alg = apdu->data[0], len = apdu->data[2];
    if (apdu->length != (size_t)(3 + len) ||
        !((alg == 0x08 && len == 16) || (alg == 0x0a && len == 24) ||
          (alg == 0x0c && len == 32))) return false;
    *algorithm = alg;
    *length = len;
    *key = apdu->data + 3;
    return true;
}

bool piv_wire_decode_generate(const smartcard_apdu *apdu, uint8_t *pin_policy, uint8_t *touch_policy)
{
    if (apdu->length < 5 || apdu->data[0] != 0xac || apdu->data[1] != apdu->length - 2) return false;
    bool p256 = false;
    uint8_t pin = 0, touch = 0;
    for (size_t i = 2; i + 2 <= apdu->length;) {
        const uint8_t tag = apdu->data[i], len = apdu->data[i + 1];
        if (i + 2 + len > apdu->length) return false;
        if (len == 1) {
            const uint8_t value = apdu->data[i + 2];
            if (tag == 0x80 && value == 0x11) p256 = true;
            else if (tag == 0xaa) pin = value;
            else if (tag == 0xab) touch = value;
        }
        i += 2 + len;
    }
    if (!p256 || pin > 3 || touch > 3) return false;
    *pin_policy = pin;
    *touch_policy = touch;
    return true;
}

size_t piv_wire_write_signature(uint8_t *out, const uint8_t raw[64])
{
    const size_t der = bluekey_es256_encode_der(out + 4, raw);
    out[0] = 0x7c;
    out[1] = (uint8_t)(der + 2);
    out[2] = 0x82;
    out[3] = (uint8_t)der;
    return der + 4;
}

size_t piv_wire_finish_agreement(uint8_t *out)
{
    static const uint8_t prefix[] = {0x7c, 0x22, 0x82, 0x20};
    memcpy(out, prefix, sizeof(prefix));
    return PIV_AGREEMENT_REPLY_BYTES;
}

size_t piv_wire_finish_witness(uint8_t *out, bool begin)
{
    out[0] = 0x7c;
    out[1] = 18;
    out[2] = begin ? 0x80 : 0x82;
    out[3] = 16;
    return PIV_WITNESS_REPLY_BYTES;
}

size_t card_wire_write_p256_header(uint8_t *out)
{
    static const uint8_t prefix[] = {0x7f, 0x49, CARD_P256_POINT_BYTES + 2, 0x86, CARD_P256_POINT_BYTES};
    memcpy(out, prefix, sizeof(prefix));
    return CARD_P256_REPLY_BYTES;
}

uint16_t pgp_wire_decode_key_request(const smartcard_apdu *apdu, pgp_wire_role *role, bool *generate)
{
    if ((apdu->p1 != 0x80 && apdu->p1 != 0x81) || apdu->p2) return BLUEKEY_APDU_SW_INCORRECT_P1_P2;
    if (apdu->length < 2 || apdu->data[1]) return BLUEKEY_APDU_SW_WRONG_DATA;
    switch (apdu->data[0]) {
        case 0xb6: *role = CARD_PGP_SIGNATURE; break;
        case 0xb8: *role = CARD_PGP_DECRYPTION; break;
        case 0xa4: *role = CARD_PGP_AUTHENTICATION; break;
        default: return BLUEKEY_APDU_SW_REFERENCED_DATA_NOT_FOUND;
    }
    *generate = apdu->p1 == 0x80;
    return BLUEKEY_APDU_SW_OK;
}

const uint8_t *pgp_wire_decode_agree(const smartcard_apdu *apdu)
{
    static const uint8_t prefix[] = {0xa6, 0x46, 0x7f, 0x49, 0x43, 0x86, CARD_P256_POINT_BYTES};
    return exact_body(apdu, prefix, sizeof(prefix), CARD_P256_POINT_BYTES);
}

static const uint8_t openpgp_aid_prefix[] = {0xd2, 0x76, 0, 1, 0x24, 1};

void pgp_wire_write_aid(uint8_t out[16], uint32_t serial)
{
    static const uint8_t suffix[] = {3, 4, 0, 6};
    memcpy(out, openpgp_aid_prefix, sizeof(openpgp_aid_prefix));
    memcpy(out + 6, suffix, sizeof(suffix));
    for (size_t i = 0; i < 4; ++i) out[10 + i] = (uint8_t)(serial >> (24 - 8 * i));
    out[14] = out[15] = 0;
}

bool pgp_wire_match_aid(const uint8_t *data, size_t length, uint32_t serial)
{
    if (length == sizeof(openpgp_aid_prefix)) return !memcmp(data, openpgp_aid_prefix, length);
    if (length != 16) return false;
    uint8_t full[16];
    pgp_wire_write_aid(full, serial);
    return !memcmp(data, full, length);
}

bool piv_wire_decode_import(const smartcard_apdu *apdu, uint8_t scalar[32],
    uint8_t *pin_policy, uint8_t *touch_policy)
{
    bool has_scalar = false;
    uint8_t pin = 0, touch = 0;
    memset(scalar, 0, 32);
    for (size_t i = 0; i + 2 <= apdu->length;) {
        const uint8_t tag = apdu->data[i], len = apdu->data[i + 1];
        if (i + 2 + len > apdu->length) return false;
        if (tag == 0x06 && len > 0 && len <= 32) {
            memcpy(scalar + 32 - len, apdu->data + i + 2, len);
            has_scalar = true;
        } else if (tag == 0xaa && len == 1) pin = apdu->data[i + 2];
        else if (tag == 0xab && len == 1) touch = apdu->data[i + 2];
        i += 2 + len;
    }
    if (!has_scalar || pin > 3 || touch > 3) return false;
    *pin_policy = pin;
    *touch_policy = touch;
    return true;
}

uint16_t pgp_wire_data_tag(const smartcard_apdu *apdu)
{
    return (uint16_t)((apdu->p1 << 8) | apdu->p2);
}

size_t pgp_wire_write_tlv(uint8_t *out, uint8_t tag, const uint8_t *val, size_t len)
{
    size_t p = 0;
    out[p++] = tag;
    if (len < 128) out[p++] = (uint8_t)len;
    else if (len < 256) { out[p++] = 0x81; out[p++] = (uint8_t)len; }
    else { out[p++] = 0x82; out[p++] = (uint8_t)(len >> 8); out[p++] = (uint8_t)len; }
    if (len) memcpy(out + p, val, len);
    return p + len;
}

uint16_t piv_wire_decode_object(const smartcard_apdu *apdu, piv_wire_object *out)
{
    const uint8_t *data = apdu->data;
    if (apdu->p1 != 0x3f || apdu->p2 != 0xff) return BLUEKEY_APDU_SW_INCORRECT_P1_P2;
    if (apdu->length < 3 || data[0] != 0x5c) return BLUEKEY_APDU_SW_FILE_OR_APP_NOT_FOUND;
    const size_t width = data[1], header = 2 + width;
    if (apdu->length < header) return BLUEKEY_APDU_SW_FILE_OR_APP_NOT_FOUND;
    *out = (piv_wire_object){.read = apdu->command == 0xcb, .body = data + header, .length = apdu->length - header};
    if (width == 1 && data[2] == 0x7e) {
        out->kind = PIV_WIRE_OBJECT_DISCOVERY;
    } else if (width == 3 && data[2] == 0x5f && data[3] == 0xff && data[4] == 0) {
        out->kind = PIV_WIRE_OBJECT_ADMIN;
    } else if (width == 3 && data[2] == 0x5f && data[3] == 0xc1) {
        const uint8_t tag = data[4];
        out->kind = PIV_WIRE_OBJECT_CERTIFICATE;
        switch (tag) {
        case 0x05: out->number = 0x9a; break;
        case 0x0a: out->number = 0x9c; break;
        case 0x0b: out->number = 0x9d; break;
        case 0x01: out->number = 0x9e; break;
        case 0x02: case 0x07: case 0x09: case 0x0c:
            out->kind = PIV_WIRE_OBJECT_DATA; out->number = tag; break;
        default:
            if (tag < 0x0d || tag > 0x20) return BLUEKEY_APDU_SW_FILE_OR_APP_NOT_FOUND;
            out->number = (uint8_t)(0x82 + tag - 0x0d);
            break;
        }
    } else return BLUEKEY_APDU_SW_FILE_OR_APP_NOT_FOUND;
    return BLUEKEY_APDU_SW_OK;
}

size_t piv_wire_write_discovery(uint8_t *out, size_t capacity)
{
    static const uint8_t discovery[] = {0x7e, 0x12, 0x4f, 0x0b, 0xa0, 0, 0, 3, 8, 0, 0, 0x10, 0, 1, 0, 0x5f, 0x2f, 2, 0x40, 0};
    if (capacity < sizeof(discovery)) return 0;
    memcpy(out, discovery, sizeof(discovery));
    return sizeof(discovery);
}

bool piv_wire_object_write_valid(const piv_wire_object *object, size_t max_length)
{
    return object->length >= 2 && object->length <= max_length && object->body[0] == 0x53;
}

bool piv_wire_pin_reference(const smartcard_apdu *apdu, bool allow_puk)
{
    return !apdu->p1 && (apdu->p2 == 0x80 || (allow_puk && apdu->p2 == 0x81));
}

bool piv_wire_pin_length(const smartcard_apdu *apdu, bool pair)
{
    return apdu->length == (pair ? 16u : 8u);
}

bool pgp_wire_decode_verify(const smartcard_apdu *apdu, pgp_wire_pin_reference *reference, bool *revoke)
{
    if (apdu->p1 && apdu->p1 != 0xff) return false;
    switch (apdu->p2) {
        case 0x81: *reference = PGP_WIRE_PIN_SIGN; break;
        case 0x82: *reference = PGP_WIRE_PIN_USER; break;
        case 0x83: *reference = PGP_WIRE_PIN_ADMIN; break;
        default: return false;
    }
    *revoke = apdu->p1 == 0xff;
    return true;
}

bool pgp_wire_decode_change(const smartcard_apdu *apdu, bool *admin)
{
    if (apdu->p1 || (apdu->p2 != 0x81 && apdu->p2 != 0x83)) return false;
    *admin = apdu->p2 == 0x83;
    return true;
}

bool pgp_wire_decode_reset(const smartcard_apdu *apdu, bool *admin)
{
    if (apdu->p2 != 0x81 || (apdu->p1 != 0 && apdu->p1 != 2)) return false;
    *admin = apdu->p1 == 2;
    return true;
}

uint16_t pgp_wire_encode_data(const smartcard_apdu *request, uint32_t serial,
    const pgp_wire_data_view *view, uint8_t *output, size_t capacity, size_t *written)
{
    static const uint8_t historical[] = {0, 0x73, 0, 0, 0, 5, 0x90, 0};
    static const uint8_t capabilities[] = {0xc0, 10, 0x40, 0, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0, 0};
    static const uint8_t oid[] = {0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7};
    uint8_t aid[16];
    pgp_wire_write_aid(aid, serial);
    uint8_t pin_status[] = {0xc4, 7, view->pw1_valid_once, 64, 64, 64, view->pw1_retries, view->rc_retries, view->pw3_retries};
    uint8_t counter[] = {0x93, 3, (uint8_t)(view->signatures >> 16), (uint8_t)(view->signatures >> 8), (uint8_t)view->signatures};
    if (request->length) return BLUEKEY_APDU_SW_WRONG_DATA;
    uint16_t tag = pgp_wire_data_tag(request);
    switch (tag) {
        case 0x004f:
            if (capacity < sizeof(aid)) return BLUEKEY_APDU_SW_WRONG_LENGTH;
            memcpy(output, aid, sizeof(aid)); *written = sizeof(aid); return BLUEKEY_APDU_SW_OK;
        case 0x5f52:
            if (capacity < sizeof(historical)) return BLUEKEY_APDU_SW_WRONG_LENGTH;
            memcpy(output, historical, sizeof(historical)); *written = sizeof(historical); return BLUEKEY_APDU_SW_OK;
        case 0x00c4:
            if (capacity < 7) return BLUEKEY_APDU_SW_WRONG_LENGTH;
            memcpy(output, pin_status + 2, 7); *written = 7; return BLUEKEY_APDU_SW_OK;
        case 0x007a: {
            if (capacity < 2 + sizeof(counter)) return BLUEKEY_APDU_SW_WRONG_LENGTH;
            *written = pgp_wire_write_tlv(output, 0x7a, counter, sizeof(counter));
            return BLUEKEY_APDU_SW_OK;
        }
        case 0x00f1:
            if (capacity < 3) return BLUEKEY_APDU_SW_WRONG_LENGTH;
            memcpy(output, "\x05\x08\x00", 3); *written = 3; return BLUEKEY_APDU_SW_OK;
        case 0x00fa: {
            /* OpenPGP Card 3.4 §4.4.3.11 Algorithm Information: NIST P-256 on C1/C2/C3. */
            const uint8_t alg_info[] = {
                0xc1, 9, 0x13, 0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7,
                0xc2, 9, 0x12, 0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7,
                0xc3, 9, 0x13, 0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7,
            };
            if (capacity < sizeof(alg_info)) return BLUEKEY_APDU_SW_WRONG_LENGTH;
            memcpy(output, alg_info, sizeof(alg_info)); *written = sizeof(alg_info); return BLUEKEY_APDU_SW_OK;
        }
        case 0x5f50:
            if (capacity < view->url_length) return BLUEKEY_APDU_SW_WRONG_LENGTH;
            if (view->url_length) memcpy(output, view->url, view->url_length);
            *written = view->url_length; return BLUEKEY_APDU_SW_OK;
        case 0x005e:
            if (capacity < view->login_length) return BLUEKEY_APDU_SW_WRONG_LENGTH;
            if (view->login_length) memcpy(output, view->login, view->login_length);
            *written = view->login_length; return BLUEKEY_APDU_SW_OK;
        case 0x0065: {
            uint8_t buf[64];
            size_t p = 0;
            p += pgp_wire_write_tlv(buf + p, 0x5b, view->name, view->name_length);
            buf[p++] = 0x5f; buf[p++] = 0x2d; buf[p++] = view->language_length;
            if (view->language_length) { memcpy(buf + p, view->language, view->language_length); p += view->language_length; }
            buf[p++] = 0x5f; buf[p++] = 0x35; buf[p++] = 1; buf[p++] = view->sex;
            if (capacity < p + 3) return BLUEKEY_APDU_SW_WRONG_LENGTH;
            *written = pgp_wire_write_tlv(output, 0x65, buf, p);
            return BLUEKEY_APDU_SW_OK;
        }
        case 0x006e: {
            uint8_t disc[256], inner[300];
            size_t d = 0;
            memcpy(disc + d, capabilities, sizeof(capabilities)); d += sizeof(capabilities);
            for (unsigned role = 0; role < CARD_PGP_KEY_COUNT; role++) {
                disc[d++] = (uint8_t)(0xc1 + role);
                disc[d++] = (uint8_t)(1 + sizeof(oid));
                disc[d++] = role == CARD_PGP_DECRYPTION ? 0x12 : 0x13;
                memcpy(disc + d, oid, sizeof(oid)); d += sizeof(oid);
            }
            memcpy(disc + d, pin_status, sizeof(pin_status)); d += sizeof(pin_status);
            disc[d++] = 0xc5; disc[d++] = 60;
            for (unsigned r = 0; r < CARD_PGP_KEY_COUNT; r++) { memcpy(disc + d, view->fingerprint[r], 20); d += 20; }
            disc[d++] = 0xc6; disc[d++] = 60;
            memset(disc + d, 0, 60); d += 60;
            disc[d++] = 0xcd; disc[d++] = 12;
            for (unsigned r = 0; r < CARD_PGP_KEY_COUNT; r++) { memcpy(disc + d, view->timestamp[r], 4); d += 4; }
            disc[d++] = 0xde; disc[d++] = 6;
            disc[d++] = 1; disc[d++] = view->has_key[CARD_PGP_SIGNATURE];
            disc[d++] = 2; disc[d++] = view->has_key[CARD_PGP_DECRYPTION];
            disc[d++] = 3; disc[d++] = view->has_key[CARD_PGP_AUTHENTICATION];
            size_t p = 0;
            p += pgp_wire_write_tlv(inner + p, 0x4f, aid, sizeof(aid));
            inner[p++] = 0x5f; inner[p++] = 0x52; inner[p++] = sizeof(historical);
            memcpy(inner + p, historical, sizeof(historical)); p += sizeof(historical);
            p += pgp_wire_write_tlv(inner + p, 0x73, disc, d);
            if (capacity < p + 3) return BLUEKEY_APDU_SW_WRONG_LENGTH;
            *written = pgp_wire_write_tlv(output, 0x6e, inner, p);
            return BLUEKEY_APDU_SW_OK;
        }
        default: return BLUEKEY_APDU_SW_REFERENCED_DATA_NOT_FOUND;
    }
}

size_t piv_wire_write_management_metadata(uint8_t *out, size_t capacity, uint8_t algorithm, uint8_t default_key)
{
    const uint8_t data[] = {1, 1, algorithm, 2, 2, 0, 1, 5, 1, default_key};
    if (capacity < sizeof(data)) return 0;
    memcpy(out, data, sizeof(data));
    return sizeof(data);
}

size_t piv_wire_write_pin_metadata(uint8_t *out, size_t capacity, uint8_t default_pin, uint8_t limit, uint8_t retries)
{
    const uint8_t data[] = {5, 1, default_pin, 6, 2, limit, retries};
    if (capacity < sizeof(data)) return 0;
    memcpy(out, data, sizeof(data));
    return sizeof(data);
}

size_t piv_wire_finish_slot_metadata(uint8_t *out, uint8_t pin_policy, uint8_t touch_policy, uint8_t origin)
{
    const uint8_t data[PIV_WIRE_SLOT_METADATA_PREFIX_BYTES] =
        {1, 1, 0x11, 2, 2, pin_policy, touch_policy, 3, 1, origin, 4, 67, 0x86, CARD_P256_POINT_BYTES};
    memcpy(out, data, sizeof(data));
    return PIV_WIRE_SLOT_METADATA_BYTES;
}

uint16_t pgp_wire_decode_data_write(const smartcard_apdu *apdu, pgp_wire_write *out)
{
    const uint16_t tag = pgp_wire_data_tag(apdu);
    const size_t length = apdu->length;
    *out = (pgp_wire_write){.data = apdu->data, .length = length};
    switch (tag) {
        case 0x005b:
            if (length > PGP_WIRE_NAME_MAX) return BLUEKEY_APDU_SW_WRONG_LENGTH;
            out->kind = PGP_WRITE_NAME; break;
        case 0x5f2d:
            if (length > PGP_WIRE_LANGUAGE_MAX) return BLUEKEY_APDU_SW_WRONG_LENGTH;
            out->kind = PGP_WRITE_LANGUAGE; break;
        case 0x5f35:
            if (length != 1) return BLUEKEY_APDU_SW_WRONG_LENGTH;
            out->kind = PGP_WRITE_SEX; break;
        case 0x5f50:
            if (length > PGP_WIRE_URL_MAX) return BLUEKEY_APDU_SW_WRONG_LENGTH;
            out->kind = PGP_WRITE_URL; break;
        case 0x005e:
            if (length > PGP_WIRE_LOGIN_MAX) return BLUEKEY_APDU_SW_WRONG_LENGTH;
            out->kind = PGP_WRITE_LOGIN; break;
        case 0x00c4:
            if (length != 1 || apdu->data[0] > 1) return BLUEKEY_APDU_SW_WRONG_DATA;
            out->kind = PGP_WRITE_PIN_STATUS; break;
        case 0x00c7: case 0x00c8: case 0x00c9:
            if (length != 20) return BLUEKEY_APDU_SW_WRONG_LENGTH;
            out->kind = PGP_WRITE_FINGERPRINT; out->role = tag - 0x00c7; break;
        case 0x00ce: case 0x00cf: case 0x00d0:
            if (length != 4) return BLUEKEY_APDU_SW_WRONG_LENGTH;
            out->kind = PGP_WRITE_TIMESTAMP; out->role = tag - 0x00ce; break;
        case 0x00d3:
            if (length && (length < 8 || length > PGP_WIRE_RESET_CODE_MAX)) return BLUEKEY_APDU_SW_WRONG_LENGTH;
            out->kind = PGP_WRITE_RESET_CODE; break;
        case 0x00c1: case 0x00c2: case 0x00c3: {
            static const uint8_t p256_oid[] = {0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7};
            const uint8_t expected_alg = tag == 0x00c2 ? 0x12 : 0x13;
            if (length != 1 + sizeof(p256_oid) || apdu->data[0] != expected_alg ||
                memcmp(apdu->data + 1, p256_oid, sizeof(p256_oid)))
                return BLUEKEY_APDU_SW_WRONG_DATA;
            out->kind = PGP_WRITE_ALGORITHM_NO_CHANGE; break;
        }
        default: return BLUEKEY_APDU_SW_REFERENCED_DATA_NOT_FOUND;
    }
    return BLUEKEY_APDU_SW_OK;
}
