#include "common/card_identity.h"
#include "common/card_key.h"
#include "steadkey_errors.h"
#include "protocol/steadkey_status.h"
#include "protocol/card_key_wire.h"
#include "common/es256_der.h"

#include <string.h>

static const uint8_t *exact_body(const smartcard_apdu *apdu, const uint8_t *prefix,
                                 size_t prefix_size, size_t body_size)
{
    return apdu->length == prefix_size + body_size && !memcmp(apdu->data, prefix, prefix_size) ?
           apdu->data + prefix_size : NULL;
}

static bool ber_read_len(const uint8_t *buf, size_t len, size_t *offset, size_t *out_len)
{
    size_t pos = *offset;
    if (pos >= len) return false;
    size_t l = buf[pos++];
    if (l & 0x80u) {
        const size_t nbytes = l & 0x7fu;
        if (!nbytes || nbytes > 2 || pos + nbytes > len) return false;
        l = 0;
        for (size_t i = 0; i < nbytes; ++i) l = (l << 8) | buf[pos++];
    }
    *out_len = l;
    *offset = pos;
    return true;
}

static bool ber_read_tag(const uint8_t *buf, size_t len, size_t *offset, uint16_t *tag)
{
    size_t pos = *offset;
    if (pos >= len) return false;
    const uint8_t first = buf[pos++];
    if ((first & 0x1fu) == 0x1fu) {
        if (pos >= len) return false;
        *tag = (uint16_t)(((uint16_t)first << 8) | buf[pos++]);
    } else {
        *tag = first;
    }
    *offset = pos;
    return true;
}

static bool ber_read_tlv(const uint8_t *buf, size_t len, size_t *offset,
                         uint8_t *tag, const uint8_t **value, size_t *val_len)
{
    size_t pos = *offset;
    if (pos + 2 > len) return false;
    *tag = buf[pos++];
    size_t l = 0;
    if (!ber_read_len(buf, len, &pos, &l) || pos + l > len) return false;
    *value = buf + pos;
    *val_len = l;
    *offset = pos + l;
    return true;
}

static const uint8_t *piv_decode_dynamic_auth(const smartcard_apdu *apdu, uint8_t want_tag,
                                                size_t want_len, size_t *out_len)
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
    size_t payload_len = 0;
    size_t pos = 0;
    while (pos < inner_len) {
        uint8_t tag = 0;
        const uint8_t *val = NULL;
        size_t vlen = 0;
        if (!ber_read_tlv(inner, inner_len, &pos, &tag, &val, &vlen)) return NULL;
        if (tag == 0x82 && vlen == 0 && !saw_response) {
            saw_response = true;
        } else if (tag == want_tag && (!want_len || vlen == want_len) && !payload) {
            payload = val;
            payload_len = vlen;
        } else {
            return NULL;
        }
    }
    if (!saw_response || !payload) return NULL;
    if (out_len) *out_len = payload_len;
    return payload;
}

const uint8_t *piv_wire_decode_sign(const smartcard_apdu *apdu)
{
    return piv_decode_dynamic_auth(apdu, 0x81, 32, NULL);
}

const uint8_t *piv_wire_decode_sign_any(const smartcard_apdu *apdu, size_t *length)
{
    return piv_decode_dynamic_auth(apdu, 0x81, 0, length);
}

const uint8_t *piv_wire_decode_agree(const smartcard_apdu *apdu)
{
    return piv_decode_dynamic_auth(apdu, 0x85, apdu->p1 == STEADKEY_PIV_P384 ? 97 : CARD_P256_POINT_BYTES, NULL);
}

const uint8_t *piv_wire_decode_agree_x25519(const smartcard_apdu *apdu)
{
    return piv_decode_dynamic_auth(apdu, 0x85, CARD_KEY25519_BYTES, NULL);
}

piv_wire_witness piv_wire_decode_witness(const smartcard_apdu *apdu,
    const uint8_t **witness, const uint8_t **challenge)
{
    *witness = *challenge = NULL;
    static const uint8_t begin[] = {0x7c, 2, 0x80, 0};
    if (exact_body(apdu, begin, sizeof(begin), 0)) return STEADKEY_PIV_WITNESS_REQUEST_BEGIN;
    const uint8_t *data = apdu->data;
    if (apdu->length != 38 || data[0] != 0x7c || data[1] != 36 ||
        data[2] != 0x80 || data[3] != 16 || data[20] != 0x81 || data[21] != 16)
        return STEADKEY_ERR_PIV_WITNESS_REQUEST_FORMAT;
    *witness = data + 4;
    *challenge = data + 22;
    return STEADKEY_PIV_WITNESS_REQUEST_FINISH;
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

bool piv_wire_decode_generate(const smartcard_apdu *apdu, uint8_t *algorithm,
    uint8_t *pin_policy, uint8_t *touch_policy)
{
    if (apdu->length < 5 || apdu->data[0] != 0xac || apdu->data[1] != apdu->length - 2) return false;
    uint8_t alg = 0, pin = 0, touch = 0;
    bool has_pin = false, has_touch = false;
    for (size_t i = 2; i < apdu->length; i += 3) {
        if (apdu->length - i < 3 || apdu->data[i + 1] != 1) return false;
        const uint8_t tag = apdu->data[i], value = apdu->data[i + 2];
        if (tag == 0x80 && !alg && piv_algorithm_allowed(value)) alg = value;
        else if (tag == 0xaa && !has_pin) { pin = value; has_pin = true; }
        else if (tag == 0xab && !has_touch) { touch = value; has_touch = true; }
        else return false;
    }
    if (!alg || pin > 3 || touch > 3) return false;
    *algorithm = alg;
    *pin_policy = pin;
    *touch_policy = touch;
    return true;
}

size_t piv_wire_p384_signature(uint8_t *out, const uint8_t raw[96])
{
    const size_t der = steadkey_ecdsa_encode_der(out + 4, raw, 48);
    out[0] = 0x7c;
    out[1] = der + 2;
    out[2] = 0x82;
    out[3] = der;
    return der + 4;
}

/* 7F49 (or metadata tag 04) wraps 81 modulus and 82 exponent. */
size_t card_wire_rsa_public(uint8_t *out, const uint8_t *modulus, size_t bytes, bool metadata)
{
    const size_t inner = bytes + 9;
    size_t p = 0;
    if (!metadata) out[p++] = 0x7f;
    out[p++] = metadata ? 4 : 0x49;
    out[p++] = 0x82;
    out[p++] = inner >> 8;
    out[p++] = inner;
    p += pgp_wire_write_tlv(out + p, 0x81, modulus, bytes);
    return p + pgp_wire_write_tlv(out + p, 0x82, (const uint8_t[]){1, 0, 1}, 3);
}

size_t piv_wire_write_signature(uint8_t *out, const uint8_t raw[64])
{
    const size_t der = steadkey_es256_encode_der(out + 4, raw);
    out[0] = 0x7c;
    out[1] = (uint8_t)(der + 2);
    out[2] = 0x82;
    out[3] = (uint8_t)der;
    return der + 4;
}

size_t piv_wire_write_ed25519_signature(uint8_t *out, const uint8_t raw[64])
{
    static const uint8_t prefix[] = {0x7c, 0x42, 0x82, 0x40};
    memcpy(out, prefix, sizeof(prefix));
    memcpy(out + sizeof(prefix), raw, 64);
    return sizeof(prefix) + 64;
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

size_t card_wire_write_key25519_header(uint8_t *out)
{
    static const uint8_t prefix[] = {0x7f, 0x49, CARD_KEY25519_BYTES + 2, 0x86, CARD_KEY25519_BYTES};
    memcpy(out, prefix, sizeof(prefix));
    return CARD_KEY25519_REPLY_BYTES;
}

uint16_t pgp_wire_decode_key_request(const smartcard_apdu *apdu, pgp_wire_role *role, bool *generate)
{
    if ((apdu->p1 != 0x80 && apdu->p1 != 0x81) || apdu->p2) return STEADKEY_APDU_SW_INCORRECT_P1_P2;
    if (apdu->length < 2 || apdu->data[1]) return STEADKEY_APDU_SW_WRONG_DATA;
    switch (apdu->data[0]) {
        case 0xb6: *role = CARD_PGP_SIGNATURE; break;
        case 0xb8: *role = CARD_PGP_DECRYPTION; break;
        case 0xa4: *role = CARD_PGP_AUTHENTICATION; break;
        default: return STEADKEY_APDU_SW_REFERENCED_DATA_NOT_FOUND;
    }
    *generate = apdu->p1 == 0x80;
    return STEADKEY_APDU_SW_OK;
}

const uint8_t *pgp_wire_decode_agree(const smartcard_apdu *apdu, size_t *length)
{
    if (!apdu->data || !length) return NULL;
    if ((apdu->length == 257 || apdu->length == 385 || apdu->length == 513) && !apdu->data[0]) {
        *length = apdu->length - 1;
        return apdu->data + 1;
    }
    const uint16_t tags[] = {0xa6, 0x7f49, 0x86};
    size_t pos = 0;
    for (unsigned i = 0; i < 3; ++i) {
        uint16_t tag;
        if (!ber_read_tag(apdu->data, apdu->length, &pos, &tag) || tag != tags[i] ||
            !ber_read_len(apdu->data, apdu->length, &pos, length) || *length != apdu->length - pos)
            return NULL;
    }
    return *length == 32 || *length == 65 || *length == 97 || *length == 133 ? apdu->data + pos : NULL;
}

uint16_t pgp_wire_decode_import_key(const smartcard_apdu *apdu, pgp_wire_role *role,
    const uint8_t **scalar, size_t *length)
{
    if (apdu->p1 != 0x3f || apdu->p2 != 0xff) return STEADKEY_APDU_SW_INCORRECT_P1_P2;
    if (!apdu->data || apdu->length < 6) return STEADKEY_APDU_SW_WRONG_DATA;
    size_t pos = 0, outer_len = 0;
    uint16_t tag = 0;
    if (!ber_read_tag(apdu->data, apdu->length, &pos, &tag) || tag != 0x4d ||
        !ber_read_len(apdu->data, apdu->length, &pos, &outer_len) ||
        pos + outer_len != apdu->length)
        return STEADKEY_APDU_SW_WRONG_DATA;
    const uint8_t *body = apdu->data + pos;
    const size_t body_len = outer_len;
    pos = 0;
    size_t dummy = 0;
    if (!ber_read_tag(body, body_len, &pos, &tag) ||
        !ber_read_len(body, body_len, &pos, &dummy) || dummy != 0)
        return STEADKEY_APDU_SW_WRONG_DATA;
    switch (tag) {
        case 0xb6: *role = CARD_PGP_SIGNATURE; break;
        case 0xb8: *role = CARD_PGP_DECRYPTION; break;
        case 0xa4: *role = CARD_PGP_AUTHENTICATION; break;
        default: return STEADKEY_APDU_SW_WRONG_DATA;
    }
    size_t tpl_len = 0, data_len = 0;
    if (!ber_read_tag(body, body_len, &pos, &tag) || tag != 0x7f48 ||
        !ber_read_len(body, body_len, &pos, &tpl_len) || pos + tpl_len > body_len)
        return STEADKEY_APDU_SW_WRONG_DATA;
    const uint8_t *tpl = body + pos;
    pos += tpl_len;
    if (!ber_read_tag(body, body_len, &pos, &tag) || tag != 0x5f48 ||
        !ber_read_len(body, body_len, &pos, &data_len) || pos + data_len != body_len)
        return STEADKEY_APDU_SW_WRONG_DATA;
    const uint8_t *key_data = body + pos;
    /* Standard RSA import template: exponent, then equal-width P and Q. */
    if (tpl_len && tpl[0] == 0x91) {
        size_t offset = 0, e = 0, p = 0, q = 0;
        if (!ber_read_tag(tpl, tpl_len, &offset, &tag) ||
            !ber_read_len(tpl, tpl_len, &offset, &e) || (e != 3 && e != 4) ||
            !ber_read_tag(tpl, tpl_len, &offset, &tag) || tag != 0x92 ||
            !ber_read_len(tpl, tpl_len, &offset, &p) ||
            !ber_read_tag(tpl, tpl_len, &offset, &tag) || tag != 0x93 ||
            !ber_read_len(tpl, tpl_len, &offset, &q) || offset != tpl_len ||
            p != q || (p != 128 && p != 192 && p != 256) || e + p + q != data_len ||
            memcmp(key_data, (const uint8_t[]){0, 1, 0, 1} + 4 - e, e))
            return STEADKEY_APDU_SW_WRONG_DATA;
        *scalar = key_data + e;
        *length = p + q;
        return STEADKEY_APDU_SW_OK;
    }
    size_t tpos = 0, dpos = 0;
    *scalar = NULL;
    *length = 0;
    while (tpos < tpl_len) {
        uint16_t field_tag = 0;
        size_t field_len = 0;
        if (!ber_read_tag(tpl, tpl_len, &tpos, &field_tag) ||
            !ber_read_len(tpl, tpl_len, &tpos, &field_len) ||
            field_len > data_len - dpos)
            return STEADKEY_APDU_SW_WRONG_DATA;
        if (field_tag == 0x92) {
            if (*scalar || field_len > 66) return STEADKEY_APDU_SW_WRONG_DATA;
            *scalar = key_data + dpos;
            *length = field_len;
        }
        dpos += field_len;
    }
    if (dpos != data_len || !*scalar || !*length) return STEADKEY_APDU_SW_WRONG_DATA;
    return STEADKEY_APDU_SW_OK;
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

bool piv_wire_decode_import(const smartcard_apdu *apdu, uint8_t *scalar,
    uint8_t *pin_policy, uint8_t *touch_policy)
{
    const size_t rsa = piv_rsa_bytes(apdu->p1);
    const size_t width = rsa ? 5 * rsa / 2 : piv_private_bytes(apdu->p1);
    uint8_t components = 0;
    const uint8_t key_tag = (apdu->p1 == STEADKEY_PIV_P256 || apdu->p1 == STEADKEY_PIV_P384) ? 0x06 :
                            apdu->p1 == STEADKEY_PIV_ED25519 ? 0x07 :
                            apdu->p1 == STEADKEY_PIV_X25519 ? 0x08 : 0;
    if ((!rsa && !key_tag) || !apdu->data) return false;
    bool has_scalar = false, has_pin = false, has_touch = false;
    uint8_t pin = 0, touch = 0;
    memset(scalar, 0, width);
    size_t pos = 0;
    while (pos < apdu->length) {
        uint8_t tag;
        const uint8_t *value;
        size_t len;
        if (!ber_read_tlv(apdu->data, apdu->length, &pos, &tag, &value, &len)) return false;
        if (rsa && tag >= 1 && tag <= 5) {
            const unsigned mask = 1u << (tag - 1);
            const size_t half = rsa / 2;
            if (!len || (components & mask)) return false;
            /* Accept a single positive INTEGER sign byte beyond the unsigned width. */
            if (len > half) {
                if (len != half + 1 || value[0] != 0 || !(value[1] & 0x80)) return false;
                ++value;
                --len;
            }
            components |= mask;
            memcpy(scalar + tag * half - len, value, len);
        } else if (!rsa && tag == key_tag && !has_scalar) {
            if (!len || len > width || (key_tag != 0x06 && len != width)) return false;
            memcpy(scalar + width - len, value, len);
            has_scalar = true;
        } else if (tag == 0xaa && len == 1 && !has_pin) {
            pin = *value;
            has_pin = true;
        } else if (tag == 0xab && len == 1 && !has_touch) {
            touch = *value;
            has_touch = true;
        } else return false;
    }
    if ((rsa ? components != 31 : !has_scalar) || pin > 3 || touch > 3) return false;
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
    if (len) memmove(out + p, val, len);
    return p + len;
}

uint16_t piv_wire_decode_object(const smartcard_apdu *apdu, piv_wire_object *out)
{
    const uint8_t *data = apdu->data;
    if (apdu->p1 != 0x3f || apdu->p2 != 0xff) return STEADKEY_APDU_SW_INCORRECT_P1_P2;
    if (apdu->length < 3 || data[0] != 0x5c) return STEADKEY_APDU_SW_FILE_OR_APP_NOT_FOUND;
    const size_t width = data[1], header = 2 + width;
    if (apdu->length < header) return STEADKEY_APDU_SW_FILE_OR_APP_NOT_FOUND;
    *out = (piv_wire_object){.read = apdu->command == 0xcb, .body = data + header, .length = apdu->length - header};
    if (width == 1 && data[2] == 0x7e) {
        out->kind = PIV_WIRE_OBJECT_DISCOVERY;
    } else if (width == 3 && data[2] == 0x5f && data[3] == 0xff && data[4] == 0) {
        out->kind = PIV_WIRE_OBJECT_ADMIN;
    } else if (width == 3 && data[2] == 0x5f && data[3] == 0xff && data[4] == 1) {
        out->kind = PIV_WIRE_OBJECT_CERTIFICATE;
        out->number = STEADKEY_PIV_ATTESTATION;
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
            if (tag < 0x0d || tag > 0x20) return STEADKEY_APDU_SW_FILE_OR_APP_NOT_FOUND;
            out->number = (uint8_t)(0x82 + tag - 0x0d);
            break;
        }
    } else return STEADKEY_APDU_SW_FILE_OR_APP_NOT_FOUND;
    return STEADKEY_APDU_SW_OK;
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

static const uint8_t pgp_p256_oid[] = {0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7};
static const uint8_t pgp_p384_oid[] = {0x2b, 0x81, 4, 0, 0x22};
static const uint8_t pgp_p521_oid[] = {0x2b, 0x81, 4, 0, 0x23};
static const uint8_t pgp_ed25519_oid[] = {0x2b, 0x06, 0x01, 0x04, 0x01, 0xda, 0x47, 0x0f, 0x01};
static const uint8_t pgp_x25519_oid[] = {0x2b, 0x06, 0x01, 0x04, 0x01, 0x97, 0x55, 0x01, 0x05, 0x01};

static size_t write_pgp_alg_attr(uint8_t *out, size_t capacity, uint8_t tag, unsigned role, uint8_t alg)
{
    const unsigned rsa = pgp_rsa_bytes(alg);
    if (rsa) {
        const uint8_t attr[] = {tag, 6, 1, rsa >> 5, 0, 0, 17, 0};
        if (capacity < sizeof(attr)) return 0;
        memcpy(out, attr, sizeof(attr));
        return sizeof(attr);
    }
    const uint8_t *oid = pgp_p256_oid;
    size_t oid_len = sizeof(pgp_p256_oid);
    uint8_t alg_id = role == CARD_PGP_DECRYPTION ? 0x12 : 0x13;
    if (alg == PGP_ALG_P384 || alg == PGP_ALG_P521) {
        oid = alg == PGP_ALG_P384 ? pgp_p384_oid : pgp_p521_oid;
        oid_len = sizeof(pgp_p384_oid);
    } else if (alg == PGP_ALG_ED25519) {
        alg_id = 0x16;
        oid = pgp_ed25519_oid;
        oid_len = sizeof(pgp_ed25519_oid);
    } else if (alg == PGP_ALG_X25519) {
        alg_id = 0x12;
        oid = pgp_x25519_oid;
        oid_len = sizeof(pgp_x25519_oid);
    }
    if (capacity < 3 + oid_len) return 0;
    out[0] = tag;
    out[1] = (uint8_t)(1 + oid_len);
    out[2] = alg_id;
    memcpy(out + 3, oid, oid_len);
    return 3 + oid_len;
}

uint16_t pgp_wire_encode_data(const smartcard_apdu *request, uint32_t serial,
    const pgp_wire_data_view *view, uint8_t *output, size_t capacity, size_t *written)
{
    static const uint8_t historical[] = {0, 0x73, 0, 0, 0, 5, 0x90, 0};
    /* Byte 0: GET CHALLENGE (0x40) | Key Import (0x20) | PW1 status (0x10) | Alg attr change (0x04) | KDF (0x01). */
    static const uint8_t capabilities[] = {0xc0, 10, 0x75, 0, 0x01, 0x00, 0x00, 0x00, 0x00, PGP_SPECIAL_DO_MAX, 0, 0};
    uint8_t aid[16];
    pgp_wire_write_aid(aid, serial);
    uint8_t pin_status[] = {0xc4, 7, view->pw1_valid_once, 64, 64, 64, view->pw1_retries, view->rc_retries, view->pw3_retries};
    uint8_t counter[] = {0x93, 3, (uint8_t)(view->signatures >> 16), (uint8_t)(view->signatures >> 8), (uint8_t)view->signatures};
    if (request->length) return STEADKEY_APDU_SW_WRONG_DATA;
    uint16_t tag = pgp_wire_data_tag(request);
    switch (tag) {
        case 0x00c0:
            if (capacity < sizeof(capabilities) - 2) return STEADKEY_APDU_SW_WRONG_LENGTH;
            *written = sizeof(capabilities) - 2;
            memcpy(output, capabilities + 2, *written);
            return STEADKEY_APDU_SW_OK;
        case 0x00f9: {
            const uint8_t none[] = {0x81, 1, 0};
            *written = view->kdf_length ? view->kdf_length : sizeof(none);
            if (capacity < *written) { *written = 0; return STEADKEY_APDU_SW_WRONG_LENGTH; }
            memcpy(output, view->kdf_length ? view->kdf : none, *written);
            return STEADKEY_APDU_SW_OK;
        }
        case 0x00c1: case 0x00c2: case 0x00c3: {
            uint8_t attr[16];
            unsigned role = tag - 0xc1;
            size_t n = write_pgp_alg_attr(attr, sizeof(attr), tag, role, view->algorithm[role]);
            if (!n) return STEADKEY_APDU_SW_WRONG_LENGTH;
            n -= 2;
            if (capacity < n) return STEADKEY_APDU_SW_WRONG_LENGTH;
            memcpy(output, attr + 2, n);
            *written = n;
            return STEADKEY_APDU_SW_OK;
        }
        case 0x004f:
            if (capacity < sizeof(aid)) return STEADKEY_APDU_SW_WRONG_LENGTH;
            memcpy(output, aid, sizeof(aid)); *written = sizeof(aid); return STEADKEY_APDU_SW_OK;
        case 0x5f52:
            if (capacity < sizeof(historical)) return STEADKEY_APDU_SW_WRONG_LENGTH;
            memcpy(output, historical, sizeof(historical)); *written = sizeof(historical); return STEADKEY_APDU_SW_OK;
        case 0x00c4:
            if (capacity < 7) return STEADKEY_APDU_SW_WRONG_LENGTH;
            memcpy(output, pin_status + 2, 7); *written = 7; return STEADKEY_APDU_SW_OK;
        case 0x00d6: case 0x00d7: case 0x00d8:
            if (capacity < 2) return STEADKEY_APDU_SW_WRONG_LENGTH;
            output[0] = view->uif ? view->uif[tag - 0x00d6] : 0;
            output[1] = 0x20;
            *written = 2;
            return STEADKEY_APDU_SW_OK;
        case 0x007a: {
            if (capacity < 2 + sizeof(counter)) return STEADKEY_APDU_SW_WRONG_LENGTH;
            *written = pgp_wire_write_tlv(output, 0x7a, counter, sizeof(counter));
            return STEADKEY_APDU_SW_OK;
        }
        case 0x00f1:
            if (capacity < 3) return STEADKEY_APDU_SW_WRONG_LENGTH;
            memcpy(output, (const uint8_t[]){STEADKEY_CARD_VERSION_BYTES}, 3); *written = 3; return STEADKEY_APDU_SW_OK;
        case 0x00fa: {
            /* OpenPGP Card 3.4 §4.4.3.11 Algorithm Information. */
            uint8_t alg_info[256];
            size_t n = 0;
            static const uint8_t algorithms[] = {PGP_ALG_P256, PGP_ALG_P384, PGP_ALG_P521,
                PGP_ALG_ED25519, PGP_ALG_RSA2048, PGP_ALG_RSA3072, PGP_ALG_RSA4096};
            for (unsigned role = 0; role < CARD_PGP_KEY_COUNT; ++role) {
                for (size_t i = 0; i < sizeof(algorithms); ++i) {
                    uint8_t alg = algorithms[i];
                    if (role == CARD_PGP_DECRYPTION && alg == PGP_ALG_ED25519) alg = PGP_ALG_X25519;
                    size_t len = write_pgp_alg_attr(alg_info + n, sizeof(alg_info) - n, 0xc1 + role, role, alg);
                    if (!len) return STEADKEY_APDU_SW_WRONG_LENGTH;
                    n += len;
                }
            }
            if (capacity < n + (n < 128 ? 2 : n < 256 ? 3 : 4)) return STEADKEY_APDU_SW_WRONG_LENGTH;
            *written = pgp_wire_write_tlv(output, 0xfa, alg_info, n);
            return STEADKEY_APDU_SW_OK;
        }
        case 0x5f50:
            if (capacity < view->url_length) return STEADKEY_APDU_SW_WRONG_LENGTH;
            if (view->url_length) memcpy(output, view->url, view->url_length);
            *written = view->url_length; return STEADKEY_APDU_SW_OK;
        case 0x005e:
            if (capacity < view->login_length) return STEADKEY_APDU_SW_WRONG_LENGTH;
            if (view->login_length) memcpy(output, view->login, view->login_length);
            *written = view->login_length; return STEADKEY_APDU_SW_OK;
        case 0x0065: {
            uint8_t buf[64];
            size_t p = 0;
            p += pgp_wire_write_tlv(buf + p, 0x5b, view->name, view->name_length);
            buf[p++] = 0x5f; buf[p++] = 0x2d; buf[p++] = view->language_length;
            if (view->language_length) { memcpy(buf + p, view->language, view->language_length); p += view->language_length; }
            buf[p++] = 0x5f; buf[p++] = 0x35; buf[p++] = 1; buf[p++] = view->sex;
            if (capacity < p + 3) return STEADKEY_APDU_SW_WRONG_LENGTH;
            *written = pgp_wire_write_tlv(output, 0x65, buf, p);
            return STEADKEY_APDU_SW_OK;
        }
        case 0x006e: {
            uint8_t disc[256], inner[300];
            size_t d = 0;
            memcpy(disc + d, capabilities, sizeof(capabilities)); d += sizeof(capabilities);
            for (unsigned role = 0; role < CARD_PGP_KEY_COUNT; role++) {
                size_t len = write_pgp_alg_attr(disc + d, sizeof(disc) - d, 0xc1 + role, role,
                                                view->algorithm ? view->algorithm[role] : 0);
                if (!len) return STEADKEY_APDU_SW_WRONG_LENGTH;
                d += len;
            }
            memcpy(disc + d, pin_status, sizeof(pin_status)); d += sizeof(pin_status);
            disc[d++] = 0xc5; disc[d++] = 60;
            for (unsigned r = 0; r < CARD_PGP_KEY_COUNT; r++) { memcpy(disc + d, view->fingerprint[r], 20); d += 20; }
            disc[d++] = 0xc6; disc[d++] = 60;
            memset(disc + d, 0, 60); d += 60;
            disc[d++] = 0xcd; disc[d++] = 12;
            for (unsigned r = 0; r < CARD_PGP_KEY_COUNT; r++) { memcpy(disc + d, view->timestamp[r], 4); d += 4; }
            for (unsigned r = 0; r < CARD_PGP_KEY_COUNT; r++) {
                disc[d++] = (uint8_t)(0xd6 + r);
                disc[d++] = 2;
                disc[d++] = view->uif ? view->uif[r] : 0;
                disc[d++] = 0x20;
            }
            disc[d++] = 0xde; disc[d++] = 6;
            disc[d++] = 1; disc[d++] = view->key_origin[CARD_PGP_SIGNATURE];
            disc[d++] = 2; disc[d++] = view->key_origin[CARD_PGP_DECRYPTION];
            disc[d++] = 3; disc[d++] = view->key_origin[CARD_PGP_AUTHENTICATION];
            size_t p = 0;
            p += pgp_wire_write_tlv(inner + p, 0x4f, aid, sizeof(aid));
            inner[p++] = 0x5f; inner[p++] = 0x52; inner[p++] = sizeof(historical);
            memcpy(inner + p, historical, sizeof(historical)); p += sizeof(historical);
            p += pgp_wire_write_tlv(inner + p, 0x73, disc, d);
            if (capacity < p + 3) return STEADKEY_APDU_SW_WRONG_LENGTH;
            *written = pgp_wire_write_tlv(output, 0x6e, inner, p);
            return STEADKEY_APDU_SW_OK;
        }
        default: return STEADKEY_APDU_SW_REFERENCED_DATA_NOT_FOUND;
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

size_t piv_wire_finish_slot_metadata(uint8_t *out, uint8_t algorithm, uint8_t key_length,
    uint8_t pin_policy, uint8_t touch_policy, uint8_t origin)
{
    const uint8_t data[PIV_WIRE_SLOT_METADATA_PREFIX_BYTES] =
        {1, 1, algorithm, 2, 2, pin_policy, touch_policy, 3, 1, origin,
         4, (uint8_t)(key_length + 2), 0x86, key_length};
    memcpy(out, data, sizeof(data));
    return PIV_WIRE_SLOT_METADATA_PREFIX_BYTES + key_length;
}

/* Iterated and salted S2K uses one shared salt or three separate salts.
 * The terminal sends initial PW1 and PW3 hashes as the last two TLVs. */
static bool decode_kdf(const uint8_t *v, size_t n, pgp_kdf_initial *kdf)
{
    if (n == 3 && !memcmp(v, (const uint8_t[]){0x81, 1, 0}, 3)) return true;
    if (n < 22 || n > PGP_KDF_MAX || memcmp(v, (const uint8_t[]){0x81, 1, 3, 0x82, 1}, 5) ||
        (v[5] != 8 && v[5] != 10) || v[6] != 0x83 || v[7] != 4 ||
        !(v[8] | v[9] | v[10] | v[11]) || v[12] != 0x84 || v[13] != 8)
        return false;
    const size_t hash = v[5] == 8 ? 32 : 64;
    size_t pos = 22;
    if (n == 46 + 2 * hash) {
        if (v[22] != 0x85 || v[23] != 8 || v[32] != 0x86 || v[33] != 8) return false;
        pos = 42;
    }
    if (n != pos + 4 + 2 * hash || v[pos] != 0x87 || v[pos + 1] != hash ||
        v[pos + 2 + hash] != 0x88 || v[pos + 3 + hash] != hash) return false;
    kdf->hash_length = hash;
    kdf->initial_user = v + pos + 2;
    kdf->initial_admin = v + pos + 4 + hash;
    return true;
}

uint16_t pgp_wire_decode_data_write(const smartcard_apdu *apdu, pgp_wire_write *out)
{
    const uint16_t tag = pgp_wire_data_tag(apdu);
    const size_t length = apdu->length;
    *out = (pgp_wire_write){.data = apdu->data, .length = length};
    switch (tag) {
        case 0x00f9:
            if (!decode_kdf(apdu->data, length, &out->kdf)) return STEADKEY_APDU_SW_WRONG_DATA;
            out->kind = PGP_WRITE_KDF; break;
        case 0x005b:
            if (length > PGP_WIRE_NAME_MAX) return STEADKEY_APDU_SW_WRONG_LENGTH;
            out->kind = PGP_WRITE_NAME; break;
        case 0x5f2d:
            if (length > PGP_WIRE_LANGUAGE_MAX) return STEADKEY_APDU_SW_WRONG_LENGTH;
            out->kind = PGP_WRITE_LANGUAGE; break;
        case 0x5f35:
            if (length != 1) return STEADKEY_APDU_SW_WRONG_LENGTH;
            out->kind = PGP_WRITE_SEX; break;
        case 0x5f50:
            if (length > PGP_SPECIAL_DO_MAX) return STEADKEY_APDU_SW_WRONG_LENGTH;
            out->kind = PGP_WRITE_URL; break;
        case 0x005e:
            if (length > PGP_SPECIAL_DO_MAX) return STEADKEY_APDU_SW_WRONG_LENGTH;
            out->kind = PGP_WRITE_LOGIN; break;
        case 0x00c4:
            if (length != 1 || apdu->data[0] > 1) return STEADKEY_APDU_SW_WRONG_DATA;
            out->kind = PGP_WRITE_PIN_STATUS; break;
        case 0x00c7: case 0x00c8: case 0x00c9:
            if (length != 20) return STEADKEY_APDU_SW_WRONG_LENGTH;
            out->kind = PGP_WRITE_FINGERPRINT; out->role = tag - 0x00c7; break;
        case 0x00ce: case 0x00cf: case 0x00d0:
            if (length != 4) return STEADKEY_APDU_SW_WRONG_LENGTH;
            out->kind = PGP_WRITE_TIMESTAMP; out->role = tag - 0x00ce; break;
        case 0x00d3:
            if (length && (length < 8 || length > PGP_WIRE_RESET_CODE_MAX)) return STEADKEY_APDU_SW_WRONG_LENGTH;
            out->kind = PGP_WRITE_RESET_CODE; break;
        case 0x00c1: case 0x00c2: case 0x00c3: {
            const bool dec = tag == 0x00c2;
            out->kind = PGP_WRITE_ALGORITHM;
            out->role = tag - 0x00c1;
            if (length == 6 && apdu->data[0] == 1 && !apdu->data[2] && !apdu->data[3] &&
                (apdu->data[4] == 17 || apdu->data[4] == 32) && !apdu->data[5]) {
                const uint8_t bits = apdu->data[1];
                if (bits != 8 && bits != 12 && bits != 16) return STEADKEY_APDU_SW_WRONG_DATA;
                out->alg = bits == 8 ? PGP_ALG_RSA2048 : bits == 12 ? PGP_ALG_RSA3072 : PGP_ALG_RSA4096;
            } else if (length == 1 + sizeof(pgp_p256_oid) && apdu->data[0] == (dec ? 0x12 : 0x13) &&
                !memcmp(apdu->data + 1, pgp_p256_oid, sizeof(pgp_p256_oid))) {
                out->alg = PGP_ALG_P256;
            } else if (length == 1 + sizeof(pgp_p384_oid) && apdu->data[0] == (dec ? 0x12 : 0x13) &&
                       !memcmp(apdu->data + 1, pgp_p384_oid, sizeof(pgp_p384_oid))) {
                out->alg = PGP_ALG_P384;
            } else if (length == 1 + sizeof(pgp_p521_oid) && apdu->data[0] == (dec ? 0x12 : 0x13) &&
                       !memcmp(apdu->data + 1, pgp_p521_oid, sizeof(pgp_p521_oid))) {
                out->alg = PGP_ALG_P521;
            } else if (!dec && length == 1 + sizeof(pgp_ed25519_oid) && apdu->data[0] == 0x16 &&
                       !memcmp(apdu->data + 1, pgp_ed25519_oid, sizeof(pgp_ed25519_oid))) {
                out->alg = PGP_ALG_ED25519;
            } else if (dec && length == 1 + sizeof(pgp_x25519_oid) && apdu->data[0] == 0x12 &&
                       !memcmp(apdu->data + 1, pgp_x25519_oid, sizeof(pgp_x25519_oid))) {
                out->alg = PGP_ALG_X25519;
            } else {
                return STEADKEY_APDU_SW_WRONG_DATA;
            }
            break;
        }
        case 0x00d6: case 0x00d7: case 0x00d8:
            if (length != 2) return STEADKEY_APDU_SW_WRONG_LENGTH;
            if (apdu->data[0] > 4 || (apdu->data[1] != 0x20 && apdu->data[1] != 0x00))
                return STEADKEY_APDU_SW_WRONG_DATA;
            out->kind = PGP_WRITE_UIF;
            out->role = tag - 0x00d6;
            out->alg = apdu->data[0];
            break;
        default: return STEADKEY_APDU_SW_REFERENCED_DATA_NOT_FOUND;
    }
    return STEADKEY_APDU_SW_OK;
}
