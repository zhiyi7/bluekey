#include "common/card_identity.h"
#include "common/utf8.h"
#include "protocol/oath_wire.h"

#include <string.h>

size_t oath_wire_reply(oath_wire_writer *out, uint16_t status)
{
    out->data[out->used++] = status >> 8;
    out->data[out->used++] = status;
    return out->used;
}

bool oath_wire_write(oath_wire_writer *out, uint8_t tag, const uint8_t *data, size_t length)
{
    if (length > 127 || length + 2 > out->capacity - out->used) return false;
    out->data[out->used++] = tag;
    out->data[out->used++] = length;
    if (length) memcpy(out->data + out->used, data, length);
    out->used += length;
    return true;
}

static bool take_tlv(oath_wire_bytes *input, uint8_t tag, oath_wire_bytes *value)
{
    if (input->length < 2 || input->data[0] != tag || input->data[1] > 127 ||
        input->data[1] > input->length - 2) return false;
    *value = (oath_wire_bytes){input->data + 2, input->data[1]};
    input->data += value->length + 2;
    input->length -= value->length + 2;
    return true;
}


bool oath_wire_match_aid(oath_wire_bytes data)
{
    static const uint8_t aid[] = {0xa0, 0, 0, 5, 0x27, 0x21, 1};
    return data.length == sizeof(aid) && !memcmp(data.data, aid, sizeof(aid));
}

bool oath_wire_write_select(oath_wire_writer *out, const uint8_t id[8], const uint8_t *challenge)
{
    static const uint8_t version[] = {STEADKEY_CARD_VERSION_BYTES};
    static const uint8_t sha1 = 1;
    return oath_wire_write(out, OATH_WIRE_VERSION, version, sizeof(version)) && oath_wire_write(out, OATH_WIRE_NAME, id, 8) &&
        (!challenge || (oath_wire_write(out, OATH_WIRE_CHALLENGE, challenge, OATH_CHALLENGE_BYTES) &&
                        oath_wire_write(out, OATH_WIRE_ALGORITHM, &sha1, 1)));
}

bool oath_wire_match_reset(const smartcard_apdu *apdu)
{
    return apdu->p1 == 0xde && apdu->p2 == 0xad && !apdu->length;
}

bool oath_wire_parameters_valid(const smartcard_apdu *apdu)
{
    return !apdu->p1 && (!apdu->p2 ||
        ((apdu->command == OATH_WIRE_SELECT || apdu->command == OATH_WIRE_CALCULATE) && apdu->p2 == 1));
}

static bool take_name(oath_wire_bytes *data, oath_wire_bytes *name, bool for_write)
{
    return take_tlv(data, OATH_WIRE_NAME, name) && name->length && name->length <= OATH_NAME_MAX &&
           (!for_write || steadkey_valid_printable_utf8(name->data, name->length));
}

static bool take_challenge(oath_wire_bytes *data, oath_wire_bytes *challenge)
{
    return take_tlv(data, OATH_WIRE_CHALLENGE, challenge) && challenge->length == OATH_CHALLENGE_BYTES;
}

static bool take_proof(oath_wire_bytes *data, oath_wire_bytes *proof)
{
    return take_tlv(data, OATH_WIRE_RESPONSE, proof) && proof->length == OATH_PROOF_BYTES;
}

bool oath_wire_decode_validate(oath_wire_bytes data, oath_wire_bytes *proof, oath_wire_bytes *challenge)
{
    return take_proof(&data, proof) && take_challenge(&data, challenge) && !data.length;
}

bool oath_wire_decode_set_code(oath_wire_bytes data, const uint8_t **key,
    oath_wire_bytes *challenge, oath_wire_bytes *proof)
{
    oath_wire_bytes encoded;
    if (!take_tlv(&data, OATH_WIRE_KEY, &encoded)) return false;
    if (!encoded.length && !data.length) { *key = NULL; return true; }
    if (encoded.length != 1 + OATH_AUTH_KEY_BYTES || (encoded.data[0] != 0x21 && encoded.data[0] != 1) ||
        !take_challenge(&data, challenge) || !take_proof(&data, proof) || data.length) return false;
    *key = encoded.data + 1;
    return true;
}

bool oath_wire_decode_put(oath_wire_bytes data, oath_wire_put *put)
{
    oath_wire_bytes name, key;
    if (!take_name(&data, &name, true) || !take_tlv(&data, OATH_WIRE_KEY, &key) ||
        key.length < 3 || key.length > 2 + OATH_SEED_MAX || (key.data[0] & 0xf0) != 0x20) return false;
    const bool has_property = data.length == 2 && data.data[0] == OATH_WIRE_PROPERTY &&
                              (data.data[1] == 0 || data.data[1] == 2);
    if (data.length && !has_property) return false;
    *put = (oath_wire_put){.name = name, .seed = {key.data + 2, key.length - 2},
        .algorithm = key.data[0] & 15, .digits = key.data[1], .touch = has_property && data.data[1] == 2};
    return true;
}

bool oath_wire_decode_delete(oath_wire_bytes data, oath_wire_bytes *name)
{
    return take_name(&data, name, true) && !data.length;
}

bool oath_wire_decode_rename(oath_wire_bytes data, oath_wire_bytes *old_name, oath_wire_bytes *new_name)
{
    return take_name(&data, old_name, true) && take_name(&data, new_name, true) && !data.length;
}

bool oath_wire_decode_calculate(oath_wire_bytes data, oath_wire_bytes *name, oath_wire_bytes *counter)
{
    return take_name(&data, name, false) && take_challenge(&data, counter) && !data.length;
}

bool oath_wire_decode_calculate_all(oath_wire_bytes data, oath_wire_bytes *counter)
{
    return take_challenge(&data, counter) && !data.length;
}
