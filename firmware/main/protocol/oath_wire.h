#pragma once
#include "hal/oath_crypto.h"
#include "record/totp_record.h"
#include "protocol/smartcard_apdu.h"

enum {
    OATH_WIRE_PUT = 0x01, OATH_WIRE_DELETE = 0x02, OATH_WIRE_SET_CODE = 0x03, OATH_WIRE_RESET = 0x04, OATH_WIRE_RENAME = 0x05,
    OATH_WIRE_SELECT = 0xa4, OATH_WIRE_VALIDATE = 0xa3, OATH_WIRE_LIST = 0xa1, OATH_WIRE_CALCULATE = 0xa2, OATH_WIRE_REMAINING = 0xa5,
    OATH_WIRE_NAME = 0x71, OATH_WIRE_LIST_NAME = 0x72, OATH_WIRE_KEY = 0x73, OATH_WIRE_CHALLENGE = 0x74, OATH_WIRE_RESPONSE = 0x75, OATH_WIRE_TRUNCATED = 0x76, OATH_WIRE_PROPERTY = 0x78,
    OATH_WIRE_VERSION = 0x79, OATH_WIRE_ALGORITHM = 0x7b, OATH_WIRE_NEED_TOUCH = 0x7c
};

enum { OATH_SEED_MAX = TOTP_SEED_MAX };
typedef struct { const uint8_t *data; size_t length; } oath_wire_bytes;
typedef struct { uint8_t *data; size_t capacity, used; } oath_wire_writer;
typedef struct {
    oath_wire_bytes name, seed;
    uint8_t algorithm, digits;
    bool touch;
} oath_wire_put;

size_t oath_wire_reply(oath_wire_writer *out, uint16_t status);
bool oath_wire_write(oath_wire_writer *out, uint8_t tag, const uint8_t *data, size_t length);
bool oath_wire_match_aid(oath_wire_bytes data);
bool oath_wire_write_select(oath_wire_writer *out, const uint8_t id[8], const uint8_t *challenge);
bool oath_wire_match_reset(const smartcard_apdu *apdu);
bool oath_wire_parameters_valid(const smartcard_apdu *apdu);
bool oath_wire_decode_validate(oath_wire_bytes data, oath_wire_bytes *proof, oath_wire_bytes *challenge);
bool oath_wire_decode_set_code(oath_wire_bytes data, const uint8_t **key,
    oath_wire_bytes *challenge, oath_wire_bytes *proof);
bool oath_wire_decode_put(oath_wire_bytes data, oath_wire_put *put);
bool oath_wire_decode_delete(oath_wire_bytes data, oath_wire_bytes *name);
bool oath_wire_decode_rename(oath_wire_bytes data, oath_wire_bytes *old_name, oath_wire_bytes *new_name);
bool oath_wire_decode_calculate(oath_wire_bytes data, oath_wire_bytes *name, oath_wire_bytes *counter);
bool oath_wire_decode_calculate_all(oath_wire_bytes data, oath_wire_bytes *counter);
