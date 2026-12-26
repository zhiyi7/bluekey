#include "steadkey_errors.h"
#include "protocol/steadkey_status.h"
#include "protocol/oath_apdu.h"
#include "protocol/smartcard_apdu.h"
#include "usecase/oath.h"

#include "mbedtls/platform_util.h"

#include <string.h>

void smartcard_oath_reset(smartcard_oath_session *session)
{
    mbedtls_platform_zeroize(session, sizeof(*session));
}

static uint16_t select_oath(smartcard_oath_session *session, const smartcard_oath_storage *storage,
                            oath_wire_bytes data, oath_wire_writer *out)
{
    const uint32_t epoch = storage->auth_epoch ? storage->auth_epoch(storage->context) : 0;
    /* Reopening a credential node re-selects OATH on the same powered card.
     * Keep its verified grant, but start a fresh challenge and clear paging.
     * CCID power loss and application changes reset this state separately. */
    const bool already_granted = steadkey_oath_card_selected(&session->auth) &&
        steadkey_oath_card_granted(&session->auth) && steadkey_oath_card_epoch(&session->auth) == epoch;
    smartcard_oath_reset(session);
    if (!oath_wire_match_aid(data)) return STEADKEY_APDU_SW_FILE_OR_APP_NOT_FOUND;
    uint8_t id[8], key[OATH_AUTH_KEY_BYTES], challenge[OATH_CHALLENGE_BYTES];
    smartcard_oath_access_result access = storage->access(storage->context, id, key);
    mbedtls_platform_zeroize(key, sizeof(key));
    if (access == OATH_ACCESS_UNAVAILABLE ||
        (access == OATH_ACCESS_SET && !storage->challenge(storage->context, challenge))) return STEADKEY_APDU_SW_STORAGE_UNAVAILABLE;
    if (!oath_wire_write_select(out, id, access == OATH_ACCESS_SET ? challenge : NULL)) {
        out->used = 0;
        smartcard_oath_reset(session);
        return STEADKEY_APDU_SW_WRONG_LENGTH;
    }
    steadkey_oath_card_select(&session->auth, epoch, access == OATH_ACCESS_SET ? challenge : NULL);
    if (already_granted) steadkey_oath_card_grant(&session->auth);
    mbedtls_platform_zeroize(challenge, sizeof(challenge));
    return STEADKEY_APDU_SW_OK;
}

static uint16_t validate(smartcard_oath_session *session, const smartcard_oath_storage *storage,
                         oath_wire_bytes data, oath_wire_writer *out)
{
    oath_wire_bytes proof, challenge;
    if (!oath_wire_decode_validate(data, &proof, &challenge)) return STEADKEY_APDU_SW_WRONG_DATA;
    uint8_t device_challenge[OATH_CHALLENGE_BYTES];
    if (!steadkey_oath_card_take_challenge(&session->auth, device_challenge)) return STEADKEY_APDU_SW_SECURITY_STATUS_NOT_SATISFIED;
    uint16_t status = STEADKEY_APDU_SW_SECURITY_STATUS_NOT_SATISFIED;
    {
        uint8_t key[OATH_AUTH_KEY_BYTES], id[8], mac[OATH_PROOF_BYTES];
        if (storage->access(storage->context, id, key) == OATH_ACCESS_SET) {
            const steadkey_oath_exchange_result result = steadkey_oath_exchange(key, device_challenge,
                proof.data, challenge.data, mac);
            if (result == STEADKEY_OK) {
                status = STEADKEY_APDU_SW_STORAGE_UNAVAILABLE;
                if ((!storage->unlock || storage->unlock(storage->context)) &&
                    oath_wire_write(out, OATH_WIRE_RESPONSE, mac, sizeof(mac))) {
                    steadkey_oath_card_grant(&session->auth);
                    status = STEADKEY_APDU_SW_OK;
                }
            } else if (result == STEADKEY_ERR_OATH_PROOF_MISMATCH) {
                /* Authenticator retries VALIDATE without another SELECT. Only
                 * a wrong proof may retry the still-locked selection. */
                steadkey_oath_card_select(&session->auth, steadkey_oath_card_epoch(&session->auth),
                                         device_challenge);
            } else if (result == STEADKEY_ERR_OATH_REPLY_COMPUTATION_FAILED) {
                status = STEADKEY_APDU_SW_STORAGE_UNAVAILABLE;
            }
        }
        mbedtls_platform_zeroize(key, sizeof(key));
        mbedtls_platform_zeroize(mac, sizeof(mac));
    }
    mbedtls_platform_zeroize(device_challenge, sizeof(device_challenge));
    return status;
}

static bool valid_entry(const smartcard_oath_entry *entry)
{
    return entry->name_length && entry->name_length <= sizeof(entry->name) &&
           entry->seed_length && entry->seed_length <= sizeof(entry->seed) &&
           (entry->digits >= 6 && entry->digits <= 8) && oath_digest_size(entry->algorithm);
}

static uint16_t set_code(const smartcard_oath_storage *storage, oath_wire_bytes data)
{
    if (!storage->set_access) return STEADKEY_APDU_SW_INSTRUCTION_NOT_SUPPORTED;
    const uint8_t *key;
    oath_wire_bytes challenge, proof;
    if (!oath_wire_decode_set_code(data, &key, &challenge, &proof)) return STEADKEY_APDU_SW_WRONG_DATA;
    if (!key) return storage->set_access(storage->context, NULL) ? STEADKEY_APDU_SW_OK : STEADKEY_APDU_SW_STORAGE_UNAVAILABLE;
    steadkey_result verified = oath_verify_proof(key, challenge.data, proof.data);
    if (verified == STEADKEY_ERR_OATH_PROOF_MISMATCH) return STEADKEY_APDU_SW_REFERENCE_DATA_NOT_USABLE;
    return verified == STEADKEY_OK && storage->set_access(storage->context, key) ? STEADKEY_APDU_SW_OK : STEADKEY_APDU_SW_STORAGE_UNAVAILABLE;
}

static uint16_t write_status(smartcard_oath_write_result result)
{
    switch (result) {
        case OATH_WRITE_OK: return STEADKEY_APDU_SW_OK;
        case OATH_WRITE_FULL: return STEADKEY_APDU_SW_NOT_ENOUGH_SPACE;
        case OATH_WRITE_NOT_FOUND: return STEADKEY_APDU_SW_REFERENCE_DATA_NOT_USABLE;
        case OATH_WRITE_EXISTS: return STEADKEY_APDU_SW_WRONG_DATA;
        case OATH_WRITE_INVALID: return STEADKEY_APDU_SW_WRONG_DATA;
        default: return STEADKEY_APDU_SW_STORAGE_UNAVAILABLE;
    }
}

static uint16_t put_or_delete(const smartcard_oath_storage *storage, oath_wire_bytes data, bool put)
{
    if (put ? !storage->put : !storage->remove) return STEADKEY_APDU_SW_INSTRUCTION_NOT_SUPPORTED;
    if (!put) {
        oath_wire_bytes name;
        if (!oath_wire_decode_delete(data, &name)) return STEADKEY_APDU_SW_WRONG_DATA;
        return write_status(storage->remove(storage->context, name.data, name.length));
    }
    oath_wire_put request;
    if (!oath_wire_decode_put(data, &request)) return STEADKEY_APDU_SW_WRONG_DATA;
    smartcard_oath_entry entry = {.name_length = request.name.length, .seed_length = request.seed.length,
        .algorithm = request.algorithm, .digits = request.digits, .touch = request.touch};
    memcpy(entry.name, request.name.data, entry.name_length);
    memcpy(entry.seed, request.seed.data, entry.seed_length);
    uint16_t status = valid_entry(&entry) ? write_status(storage->put(storage->context, &entry)) : STEADKEY_APDU_SW_WRONG_DATA;
    mbedtls_platform_zeroize(&entry, sizeof(entry));
    return status;
}

static uint16_t rename_entry(const smartcard_oath_storage *storage, oath_wire_bytes data)
{
    if (!storage->rename) return STEADKEY_APDU_SW_INSTRUCTION_NOT_SUPPORTED;
    oath_wire_bytes old_name, new_name;
    if (!oath_wire_decode_rename(data, &old_name, &new_name)) return STEADKEY_APDU_SW_WRONG_DATA;
    return write_status(storage->rename(storage->context, old_name.data, old_name.length,
                                        new_name.data, new_name.length));
}

static oath_code_result calculation(oath_wire_writer *out, const smartcard_oath_entry *entry, bool confirmed,
                                    bool truncated, const uint8_t *counter)
{
    uint8_t value[1 + OATH_DIGEST_MAX] = {entry->digits};
    size_t length = sizeof(value) - 1;
    oath_code_result result = oath_execute_code(entry->touch, confirmed, entry->algorithm, entry->seed,
                                                entry->seed_length, counter, truncated, value + 1, &length);
    if (result == OATH_CODE_OK && !oath_wire_write(out, truncated ? OATH_WIRE_TRUNCATED : OATH_WIRE_RESPONSE, value, 1 + length))
        result = OATH_CODE_ERROR;
    mbedtls_platform_zeroize(value, sizeof(value));
    return result;
}

static uint16_t list_page(smartcard_oath_session *session, const smartcard_oath_storage *storage, oath_wire_writer *out)
{
    smartcard_oath_entry entry;
    const bool calculate = session->operation != OATH_WIRE_LIST;
    uint16_t status = STEADKEY_APDU_SW_STORAGE_UNAVAILABLE;
    for (;;) {
        vault_item_cursor next = session->cursor;
        const smartcard_oath_read_result result = storage->read(storage->context, &next, &entry);
        if (result == OATH_ENTRY_END) { status = STEADKEY_APDU_SW_OK; break; }
        if (result != OATH_ENTRY_OK || !valid_entry(&entry)) break;
        size_t required = entry.name_length + (calculate ? 2 : 3);
        if (calculate) required += entry.touch ? 2 :
                                   3 + (session->mode ? 4 : oath_digest_size(entry.algorithm));
        if (required > out->capacity - out->used) { status = out->used ? STEADKEY_APDU_SW_RESPONSE_MORE : STEADKEY_APDU_SW_WRONG_LENGTH; break; }
        if (calculate) {
            if (!oath_wire_write(out, OATH_WIRE_NAME, entry.name, entry.name_length)) break;
            oath_code_result code = calculation(out, &entry, false, session->mode, session->counter);
            if (code == OATH_CODE_ERROR || (code == OATH_CODE_NEEDS_TOUCH && !oath_wire_write(out, OATH_WIRE_NEED_TOUCH, NULL, 0))) break;
        } else {
            uint8_t name[1 + OATH_NAME_MAX] = {(uint8_t)(0x20 | entry.algorithm)};
            memcpy(name + 1, entry.name, entry.name_length);
            if (!oath_wire_write(out, OATH_WIRE_LIST_NAME, name, entry.name_length + 1)) break;
        }
        session->cursor = next;
    }
    mbedtls_platform_zeroize(&entry, sizeof(entry));
    if (status != STEADKEY_APDU_SW_RESPONSE_MORE) session->operation = 0;
    if (status != STEADKEY_APDU_SW_OK && status != STEADKEY_APDU_SW_RESPONSE_MORE) {
        mbedtls_platform_zeroize(out->data, out->used);
        out->used = 0;
    }
    return status;
}

static uint16_t calculate_one(const smartcard_oath_session *session, const smartcard_oath_storage *storage,
                              oath_wire_bytes data, bool truncated, oath_wire_writer *out)
{
    oath_wire_bytes name, counter;
    if (!oath_wire_decode_calculate(data, &name, &counter)) return STEADKEY_APDU_SW_WRONG_DATA;
    if (!storage->lookup) return STEADKEY_APDU_SW_INSTRUCTION_NOT_SUPPORTED;

    smartcard_oath_entry entry = {0};
    smartcard_oath_read_result result = storage->lookup(storage->context, name.data, name.length, &entry);
    uint16_t status = STEADKEY_APDU_SW_STORAGE_UNAVAILABLE;
    if (result == OATH_ENTRY_END) status = STEADKEY_APDU_SW_REFERENCE_DATA_NOT_USABLE;
    else if (result == OATH_ENTRY_AMBIGUOUS) status = STEADKEY_APDU_SW_WRONG_DATA;
    else if (result == OATH_ENTRY_OK && valid_entry(&entry)) {
        oath_code_result code = calculation(out, &entry, false, truncated, counter.data);
        if (code == OATH_CODE_NEEDS_TOUCH) {
            const uint32_t auth_epoch = steadkey_oath_card_epoch(&session->auth);
            if (!storage->confirm || !storage->confirm(storage->context) || !steadkey_oath_card_granted(&session->auth) ||
                (storage->auth_epoch && storage->auth_epoch(storage->context) != auth_epoch)) {
                status = STEADKEY_APDU_SW_SECURITY_STATUS_NOT_SATISFIED;
            } else {
                code = calculation(out, &entry, true, truncated, counter.data);
            }
        }
        if (code == OATH_CODE_OK) status = STEADKEY_APDU_SW_OK;
    }
    mbedtls_platform_zeroize(&entry, sizeof(entry));
    return status;
}

size_t smartcard_oath_run(smartcard_oath_session *session, const smartcard_oath_storage *storage,
                          const smartcard_apdu *request, uint8_t *output, size_t capacity)
{
    if (capacity < 2) return 0;
    oath_wire_writer out = {output, capacity > 258 ? 256 : capacity - 2, 0};
    if (request->length > 255) return oath_wire_reply(&out, STEADKEY_APDU_SW_WRONG_LENGTH);
    const smartcard_apdu apdu = *request;
    uint8_t command = apdu.command, p1 = apdu.p1, p2 = apdu.p2;
    if (apdu.cla) return oath_wire_reply(&out, STEADKEY_APDU_SW_CLASS_NOT_SUPPORTED);
    oath_wire_bytes data = {apdu.data, apdu.length};
    if (apdu.le && apdu.le < out.capacity) out.capacity = apdu.le;
    if (command == OATH_WIRE_SELECT && p1 == 4)
        return oath_wire_reply(&out, p2 ? STEADKEY_APDU_SW_INCORRECT_P1_P2 : select_oath(session, storage, data, &out));
    if (storage->auth_epoch && steadkey_oath_card_epoch(&session->auth) != storage->auth_epoch(storage->context))
        smartcard_oath_reset(session);
    if (!steadkey_oath_card_selected(&session->auth)) return oath_wire_reply(&out, STEADKEY_APDU_SW_SECURITY_STATUS_NOT_SATISFIED);
    if (command != OATH_WIRE_REMAINING) session->operation = 0;
    if (command == OATH_WIRE_RESET) {
        if (!oath_wire_match_reset(&apdu)) return oath_wire_reply(&out, STEADKEY_APDU_SW_INCORRECT_P1_P2);
        if (!storage->erase) return oath_wire_reply(&out, STEADKEY_APDU_SW_INSTRUCTION_NOT_SUPPORTED);
        if (!storage->erase(storage->context)) return oath_wire_reply(&out, STEADKEY_APDU_SW_STORAGE_UNAVAILABLE);
        smartcard_oath_reset(session);
        return oath_wire_reply(&out, STEADKEY_APDU_SW_OK);
    }
    if (!oath_wire_parameters_valid(&apdu)) return oath_wire_reply(&out, STEADKEY_APDU_SW_INCORRECT_P1_P2);
    if (command == OATH_WIRE_VALIDATE) return oath_wire_reply(&out, validate(session, storage, data, &out));
    if (!steadkey_oath_card_granted(&session->auth)) return oath_wire_reply(&out, STEADKEY_APDU_SW_SECURITY_STATUS_NOT_SATISFIED);
    if (command == OATH_WIRE_SET_CODE) {
        const uint16_t sw = set_code(storage, data);
        if (sw == STEADKEY_APDU_SW_OK && storage->auth_epoch) {
            steadkey_oath_card_select(&session->auth, storage->auth_epoch(storage->context), NULL);
            steadkey_oath_card_grant(&session->auth);
        }
        return oath_wire_reply(&out, sw);
    }
    if (command == OATH_WIRE_PUT || command == OATH_WIRE_DELETE)
        return oath_wire_reply(&out, put_or_delete(storage, data, command == OATH_WIRE_PUT));
    if (command == OATH_WIRE_RENAME) return oath_wire_reply(&out, rename_entry(storage, data));
    if (command == OATH_WIRE_CALCULATE) return oath_wire_reply(&out, calculate_one(session, storage, data, p2, &out));
    if (command == OATH_WIRE_REMAINING)
        return oath_wire_reply(&out, data.length || !session->operation ? STEADKEY_APDU_SW_WRONG_DATA : list_page(session, storage, &out));
    if (command == OATH_WIRE_LIST && data.length) return oath_wire_reply(&out, STEADKEY_APDU_SW_WRONG_DATA);
    if (command == OATH_WIRE_SELECT) {
        oath_wire_bytes counter;
        if (!oath_wire_decode_calculate_all(data, &counter))
            return oath_wire_reply(&out, STEADKEY_APDU_SW_WRONG_DATA);
        memcpy(session->counter, counter.data, sizeof(session->counter));
    } else if (command != OATH_WIRE_LIST) return oath_wire_reply(&out, STEADKEY_APDU_SW_INSTRUCTION_NOT_SUPPORTED);
    session->cursor = (vault_item_cursor){0};
    session->operation = command;
    session->mode = p2;
    return oath_wire_reply(&out, list_page(session, storage, &out));
}
