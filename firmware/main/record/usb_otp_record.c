#include "bluekey_record_namespace.h"
#include "usb_otp_record.h"
#include "record_utils.h"
#include "mbedtls/platform_util.h"
#include <string.h>

enum { SLOTS = 2, HEADER = 2, SCAN_AT = 5, SCAN_MAX = 38, KEY_AT = SCAN_AT + SCAN_MAX,
       SLOT_SIZE = KEY_AT + 20, WIRE_SIZE = HEADER + SLOTS * SLOT_SIZE };
static const char path[] = BLUEKEY_RECORD_NS_STATE "/otp_slots";

static uint8_t *select_slot(uint8_t wire[WIRE_SIZE], uint8_t slot)
{
    return wire + HEADER + slot * SLOT_SIZE;
}

static void encode_slot(uint8_t wire[SLOT_SIZE], const usb_otp_slot_config *slot)
{
    memset(wire, 0, SLOT_SIZE);
    if (!slot || !slot->mode) return;
    wire[0] = slot->mode;
    wire[1] = slot->ticket_flags;
    wire[2] = slot->config_flags;
    wire[3] = slot->extended_flags;
    wire[4] = slot->scan_length;
    memcpy(wire + SCAN_AT, slot->scan_codes, slot->scan_length);
    memcpy(wire + KEY_AT, slot->hmac_key, sizeof(slot->hmac_key));
}

static bluekey_result load(const vault_item_key *key, uint8_t wire[WIRE_SIZE])
{
    size_t length = 0;
    bluekey_result rc = vault_read_item(path, key, wire, WIRE_SIZE, &length);
    if (rc == BLUEKEY_ERR_VAULT_ITEM_NOT_FOUND) return BLUEKEY_ERR_USB_OTP_SLOTS_RECORD_NOT_FOUND;
    if (rc == BLUEKEY_ERR_BUFFER_TOO_SMALL) return BLUEKEY_ERR_RECORD_FORMAT_INVALID;
    if (rc != BLUEKEY_OK) return rc;
    if (length != WIRE_SIZE || wire[0] != 1 || !wire[1]) return BLUEKEY_ERR_RECORD_FORMAT_INVALID;
    static const uint8_t zero[SLOT_SIZE];
    for (uint8_t i = 0; i < SLOTS; ++i) {
        const uint8_t *slot = select_slot(wire, i);
        if (slot[4] > SCAN_MAX || (!slot[0] && memcmp(slot, zero, sizeof(zero))))
            return BLUEKEY_ERR_RECORD_FORMAT_INVALID;
    }
    return BLUEKEY_OK;
}

bluekey_result usb_otp_slots_load(usb_otp_slots_state *out)
{
    if (!out) return BLUEKEY_ERR_INVALID_ARGUMENT;
    uint8_t wire[WIRE_SIZE];
    vault_item_key key = {0};
    bluekey_result rc = record_prepare_root_key(BK_SCOPE_USB_OTP, NULL, &key);
    if (rc == BLUEKEY_OK) rc = load(&key, wire);
    if (rc == BLUEKEY_OK) {
        *out = (usb_otp_slots_state){.programming_sequence = wire[1]};
        for (size_t i = 0; i < SLOTS; ++i) {
            const uint8_t *p = select_slot(wire, i);
            usb_otp_slot_config *slot = &out->slots[i];
            slot->mode = p[0];
            slot->ticket_flags = p[1];
            slot->config_flags = p[2];
            slot->extended_flags = p[3];
            slot->scan_length = p[4];
            memcpy(slot->scan_codes, p + SCAN_AT, slot->scan_length);
            memcpy(slot->hmac_key, p + KEY_AT, sizeof(slot->hmac_key));
        }
    }
    mbedtls_platform_zeroize(wire, sizeof(wire));
    mbedtls_platform_zeroize(&key, sizeof(key));
    return rc;
}

bluekey_result usb_otp_slots_store(const usb_otp_slots_state *state)
{
    if (!state || !state->programming_sequence) return BLUEKEY_ERR_INVALID_ARGUMENT;
    for (size_t i = 0; i < SLOTS; ++i) {
        if (state->slots[i].scan_length > SCAN_MAX) return BLUEKEY_ERR_INVALID_ARGUMENT;
    }
    uint8_t wire[WIRE_SIZE] = {1, state->programming_sequence};
    for (size_t i = 0; i < SLOTS; ++i)
        encode_slot(select_slot(wire, i), &state->slots[i]);
    vault_item_key key = {0};
    bluekey_result rc = record_prepare_root_key(BK_SCOPE_USB_OTP, NULL, &key);
    if (rc == BLUEKEY_OK) rc = vault_write_item(path, &key, wire, sizeof(wire));
    mbedtls_platform_zeroize(wire, sizeof(wire));
    mbedtls_platform_zeroize(&key, sizeof(key));
    return rc;
}

bluekey_result usb_otp_slots_reset(void)
{
    const bluekey_result rc = vault_delete_item(path);
    return rc == BLUEKEY_ERR_VAULT_ITEM_NOT_FOUND ? BLUEKEY_OK : rc;
}
