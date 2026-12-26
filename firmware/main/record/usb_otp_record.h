#pragma once

#include "types_record.h"

typedef struct {
    uint8_t mode, ticket_flags, config_flags, extended_flags, scan_length;
    uint8_t scan_codes[38], hmac_key[20];
    uint8_t access_code[6];
} usb_otp_slot_config;
/* Both slots and their shared programming sequence are one atomic record. */
typedef struct {
    uint8_t programming_sequence;
    usb_otp_slot_config slots[2];
} usb_otp_slots_state;

steadkey_result usb_otp_slots_load(usb_otp_slots_state *out);
steadkey_result usb_otp_slots_store(const usb_otp_slots_state *state);
steadkey_result usb_otp_slots_reset(void);
