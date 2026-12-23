#pragma once
#include "common/card_key.h"
#include "bluekey_errors.h"
#include "protocol/smartcard_apdu.h"

enum { BLUEKEY_PIV_WITNESS_REQUEST_BEGIN = 1, BLUEKEY_PIV_WITNESS_REQUEST_FINISH = 2 };
typedef bluekey_result piv_wire_witness;

enum { CARD_P256_POINT_BYTES = 65, CARD_KEY25519_BYTES = 32, CARD_PUBLIC_KEY_PREFIX_BYTES = 5,
       CARD_P256_REPLY_BYTES = CARD_PUBLIC_KEY_PREFIX_BYTES + CARD_P256_POINT_BYTES,
       CARD_KEY25519_REPLY_BYTES = CARD_PUBLIC_KEY_PREFIX_BYTES + CARD_KEY25519_BYTES,
       PIV_SIGNATURE_REPLY_MAX_BYTES = 76, PIV_AGREEMENT_PREFIX_BYTES = 4,
       PIV_AGREEMENT_REPLY_BYTES = PIV_AGREEMENT_PREFIX_BYTES + 32,
       PIV_WITNESS_PREFIX_BYTES = 4, PIV_WITNESS_REPLY_BYTES = PIV_WITNESS_PREFIX_BYTES + 16 };
typedef enum { CARD_PGP_SIGNATURE, CARD_PGP_DECRYPTION, CARD_PGP_AUTHENTICATION, CARD_PGP_KEY_COUNT } pgp_wire_role;

/* Borrowed APDU slices. These codecs never read card state or authorize an operation. */
const uint8_t *piv_wire_decode_sign(const smartcard_apdu *apdu);
const uint8_t *piv_wire_decode_sign_any(const smartcard_apdu *apdu, size_t *length);
size_t card_wire_rsa_public(uint8_t *out, const uint8_t *modulus, size_t bytes, bool metadata);
size_t piv_wire_p384_signature(uint8_t *out, const uint8_t raw[96]);
const uint8_t *piv_wire_decode_agree(const smartcard_apdu *apdu);
const uint8_t *piv_wire_decode_agree_x25519(const smartcard_apdu *apdu);
piv_wire_witness piv_wire_decode_witness(const smartcard_apdu *apdu,
    const uint8_t **witness, const uint8_t **challenge);
bool piv_wire_decode_management_key(const smartcard_apdu *apdu,
    uint8_t *algorithm, uint8_t *length, const uint8_t **key);
bool piv_wire_decode_generate(const smartcard_apdu *apdu, uint8_t *algorithm,
    uint8_t *pin_policy, uint8_t *touch_policy);
size_t piv_wire_write_signature(uint8_t *out, const uint8_t raw[64]);
size_t piv_wire_write_ed25519_signature(uint8_t *out, const uint8_t raw[64]);
size_t piv_wire_finish_agreement(uint8_t *out);
size_t piv_wire_finish_witness(uint8_t *out, bool begin);
size_t card_wire_write_p256_header(uint8_t *out);
size_t card_wire_write_key25519_header(uint8_t *out);
uint16_t pgp_wire_decode_key_request(const smartcard_apdu *apdu, pgp_wire_role *role, bool *generate);
const uint8_t *pgp_wire_decode_agree(const smartcard_apdu *apdu, size_t *length);
uint16_t pgp_wire_decode_import_key(const smartcard_apdu *apdu, pgp_wire_role *role,
    const uint8_t **scalar, size_t *length);
void pgp_wire_write_aid(uint8_t out[16], uint32_t serial);
bool pgp_wire_match_aid(const uint8_t *data, size_t length, uint32_t serial);

/* PIV scalar format, not key validity. Caller clears the scalar on every exit. */
bool piv_wire_decode_import(const smartcard_apdu *apdu, uint8_t *scalar,
    uint8_t *pin_policy, uint8_t *touch_policy);
uint16_t pgp_wire_data_tag(const smartcard_apdu *apdu);
size_t pgp_wire_write_tlv(uint8_t *output, uint8_t tag, const uint8_t *value, size_t length);

typedef enum { PIV_WIRE_OBJECT_CERTIFICATE, PIV_WIRE_OBJECT_DATA,
               PIV_WIRE_OBJECT_ADMIN, PIV_WIRE_OBJECT_DISCOVERY } piv_wire_object_kind;
typedef struct {
    piv_wire_object_kind kind;
    uint8_t number;
    bool read;
    const uint8_t *body;
    size_t length;
} piv_wire_object;
uint16_t piv_wire_decode_object(const smartcard_apdu *apdu, piv_wire_object *out);
size_t piv_wire_write_discovery(uint8_t *out, size_t capacity);
bool piv_wire_object_write_valid(const piv_wire_object *object, size_t max_length);
bool piv_wire_pin_reference(const smartcard_apdu *apdu, bool allow_puk);
bool piv_wire_pin_length(const smartcard_apdu *apdu, bool pair);

typedef enum { PGP_WIRE_PIN_SIGN, PGP_WIRE_PIN_USER, PGP_WIRE_PIN_ADMIN } pgp_wire_pin_reference;
bool pgp_wire_decode_verify(const smartcard_apdu *apdu, pgp_wire_pin_reference *reference, bool *revoke);
bool pgp_wire_decode_change(const smartcard_apdu *apdu, bool *admin);
bool pgp_wire_decode_reset(const smartcard_apdu *apdu, bool *admin);
typedef struct {
    const uint8_t *kdf;
    size_t kdf_length;
    const uint8_t *url, *login, *name, *language;
    size_t url_length, login_length, name_length, language_length;
    uint8_t sex, pw1_valid_once, pw1_retries, rc_retries, pw3_retries;
    uint32_t signatures;
    const uint8_t *key_origin, *algorithm, *uif;
    const uint8_t (*fingerprint)[20];
    const uint8_t (*timestamp)[4];
} pgp_wire_data_view;
uint16_t pgp_wire_encode_data(const smartcard_apdu *apdu, uint32_t serial,
    const pgp_wire_data_view *view, uint8_t *output, size_t capacity, size_t *written);

enum { PIV_WIRE_SLOT_METADATA_PREFIX_BYTES = 14,
       PIV_WIRE_SLOT_METADATA_BYTES = PIV_WIRE_SLOT_METADATA_PREFIX_BYTES + CARD_P256_POINT_BYTES };
size_t piv_wire_write_management_metadata(uint8_t *out, size_t capacity, uint8_t algorithm, uint8_t default_key);
size_t piv_wire_write_pin_metadata(uint8_t *out, size_t capacity, uint8_t default_pin, uint8_t limit, uint8_t retries);
size_t piv_wire_finish_slot_metadata(uint8_t *out, uint8_t algorithm, uint8_t key_length,
    uint8_t pin_policy, uint8_t touch_policy, uint8_t origin);

typedef enum {
    PGP_WRITE_NAME, PGP_WRITE_LANGUAGE, PGP_WRITE_SEX, PGP_WRITE_URL, PGP_WRITE_LOGIN,
    PGP_WRITE_PIN_STATUS, PGP_WRITE_FINGERPRINT, PGP_WRITE_TIMESTAMP, PGP_WRITE_RESET_CODE,
    PGP_WRITE_ALGORITHM, PGP_WRITE_UIF, PGP_WRITE_KDF
} pgp_wire_write_kind;
typedef struct { pgp_kdf_initial kdf; pgp_wire_write_kind kind; unsigned role; uint8_t alg; const uint8_t *data; size_t length; } pgp_wire_write;
enum { PGP_WIRE_NAME_MAX = 40, PGP_WIRE_LANGUAGE_MAX = 8, PGP_WIRE_URL_MAX = 64,
       PGP_WIRE_LOGIN_MAX = 40, PGP_WIRE_RESET_CODE_MAX = 64 };
uint16_t pgp_wire_decode_data_write(const smartcard_apdu *apdu, pgp_wire_write *out);
