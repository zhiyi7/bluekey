#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* USB-only slot 2 follows the YubiKey OTP long-touch minimum. */
enum { STEADKEY_OTP_SLOT_2_HOLD_MS = 3000 };

typedef struct {
    bool erase;
    uint8_t ticket_flags, config_flags, extended_flags;
    uint8_t scan_codes[38], hmac_key[20];
    uint8_t current_access_code[6], new_access_code[6];
} steadkey_otp_slot_programming;

bool steadkey_otp_slot_prepare(void);
bool usb_otp_is_loaded(void);
bool steadkey_otp_slot_output_busy(void);
bool steadkey_otp_slot_queue_output(unsigned slot_index);
bool steadkey_otp_slot_queue_shortcut_output(uint16_t slot, uint32_t vault_grant, uint16_t key_ms);
bool steadkey_otp_slot_can_trigger(unsigned slot_index);
typedef enum { STEADKEY_OTP_OUTPUT_IDLE, STEADKEY_OTP_OUTPUT_KEY, STEADKEY_OTP_OUTPUT_RESET } steadkey_otp_output_event;
/* The adapter sends the report; confirm only a successful send. */
steadkey_otp_output_event steadkey_otp_slot_next_output(int64_t now, bool connected, uint8_t *scancode);
bool steadkey_otp_slot_output_sent(int64_t now);

bool steadkey_otp_slot_status(bool can_load, uint8_t *sequence, uint16_t *flags);
bool steadkey_otp_slot_program(unsigned index, const steadkey_otp_slot_programming *in, bool update);
bool steadkey_otp_slot_swap(void);
bool steadkey_otp_slot_note_device_config(void);
bool steadkey_otp_slot_challenge_policy(unsigned index, size_t short_length, size_t *length, bool *touch);
bool steadkey_otp_slot_compute_hmac(unsigned index, const uint8_t *data, size_t length, uint8_t digest[20]);
void steadkey_otp_slot_reset_output(void);
