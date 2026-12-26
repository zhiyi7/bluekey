#include "usecase/device_reset.h"
#include "usecase/otp_slot.h"
#include "record/usb_otp_record.h"
#include "usecase/shortcut.h"
#include "usecase/settings.h"
#include "protocol/hid_keyboard.h"
#include "state_machine/keyboard_output.h"
#include "hal/crypto.h"
#include "hal/platform_runtime.h"
#include "mbedtls/platform_util.h"
#include "mbedtls/constant_time.h"

#include <string.h>

enum {
    SLOT_MODE_EMPTY = 0,
    SLOT_MODE_STATIC = 1,
    SLOT_MODE_HMAC = 2,
    TKTFLAG_TAB_FIRST = 0x01,
    TKTFLAG_APPEND_TAB1 = 0x02,
    TKTFLAG_APPEND_CR = 0x20,
    TKTFLAG_CHAL_RESP = 0x40,
    TKTFLAG_UPDATE_MASK = 0x3f,
    CFGFLAG_SHORT_TICKET = 0x02,
    CFGFLAG_CHAL_HMAC = 0x22,
    CFGFLAG_HMAC_LT64 = 0x04,
    CFGFLAG_CHAL_BTN_TRIG = 0x08,
    CFGFLAG_KEYBOARD_UPDATE_MASK = 0x0c,
};

static usb_otp_slots_state state;
static bool state_loaded;

/* Keyboard output uses the shared state machine and the USB transport adapter. */
static uint8_t type_queue[STEADKEY_MACRO_MAX];
static size_t type_len;
static steadkey_keyboard_output output_state;
static uint32_t type_vault_grant;
static int64_t type_step_us = 6000;

static bool load_state(void)
{
    if (steadkey_device_data_erase_pending()) return false;
    if (state_loaded) return true;
    const steadkey_result rc = usb_otp_slots_load(&state);
    if (rc == STEADKEY_ERR_USB_OTP_SLOTS_RECORD_NOT_FOUND)
        state = (usb_otp_slots_state){.programming_sequence = 1};
    else if (rc != STEADKEY_OK)
        return false;
    state_loaded = true;
    return true;
}

bool steadkey_otp_slot_prepare(void) { return load_state(); }
bool usb_otp_is_loaded(void) { return state_loaded; }
bool steadkey_otp_slot_output_busy(void) { return type_len || output_state.key_down; }

void steadkey_otp_slot_reset_output(void)
{
    type_len = 0;
    output_state = (steadkey_keyboard_output){0};
    type_vault_grant = 0;
    mbedtls_platform_zeroize(type_queue, sizeof(type_queue));
}

static bool commit_state(usb_otp_slots_state *next)
{
    next->programming_sequence = state.programming_sequence + 1;
    if (!next->programming_sequence) next->programming_sequence = 1;
    const bool stored = usb_otp_slots_store(next) == STEADKEY_OK;
    if (stored) state = *next;
    mbedtls_platform_zeroize(next, sizeof(*next));
    return stored;
}

bool steadkey_otp_slot_status(bool can_load, uint8_t *sequence, uint16_t *flags)
{
    if (!sequence || !flags || steadkey_device_data_erase_pending() ||
        (can_load ? !load_state() : !state_loaded)) return false;
    *sequence = state.programming_sequence;
    *flags = 0;
    for (size_t i = 0; i < 2; ++i) {
        if (state.slots[i].mode != SLOT_MODE_EMPTY) *flags |= 1u << i;
        if (state.slots[i].mode == SLOT_MODE_STATIC ||
            (state.slots[i].mode == SLOT_MODE_HMAC && (state.slots[i].config_flags & CFGFLAG_CHAL_BTN_TRIG)))
            *flags |= 4u << i;
    }
    return true;
}

static bool protected_slot(const usb_otp_slot_config *slot)
{
    static const uint8_t unset[sizeof(slot->access_code)];
    return mbedtls_ct_memcmp(slot->access_code, unset, sizeof(unset)) != 0;
}

bool steadkey_otp_slot_program(unsigned index, const steadkey_otp_slot_programming *in, bool update)
{
    if (index >= 2 || !in || !load_state()) return false;
    const usb_otp_slot_config *current = &state.slots[index];
    if (protected_slot(current) && mbedtls_ct_memcmp(current->access_code,
        in->current_access_code, sizeof(current->access_code))) return false;
    if (update && (in->erase || state.slots[index].mode == SLOT_MODE_EMPTY)) return false;
    usb_otp_slots_state next = state;
    usb_otp_slot_config *slot = &next.slots[index];
    if (in->erase) {
        mbedtls_platform_zeroize(slot, sizeof(*slot));
        return commit_state(&next);
    }
    if (!update) memset(slot, 0, sizeof(*slot));
    memcpy(slot->access_code, in->new_access_code, sizeof(slot->access_code));
    if (update) {
        slot->ticket_flags = (slot->ticket_flags & ~TKTFLAG_UPDATE_MASK) |
                             (in->ticket_flags & TKTFLAG_UPDATE_MASK);
        /* These bits are keyboard pacing only in static mode. For HMAC
         * they are the input length and physical-presence policy. */
        if (slot->mode == SLOT_MODE_STATIC)
            slot->config_flags = (slot->config_flags & ~CFGFLAG_KEYBOARD_UPDATE_MASK) |
                                 (in->config_flags & CFGFLAG_KEYBOARD_UPDATE_MASK);
        slot->extended_flags = in->extended_flags;
        return commit_state(&next);
    }
    slot->ticket_flags = in->ticket_flags;
    slot->config_flags = in->config_flags;
    slot->extended_flags = in->extended_flags;
    if ((in->ticket_flags & TKTFLAG_CHAL_RESP) &&
        (in->config_flags & ~(CFGFLAG_HMAC_LT64 | CFGFLAG_CHAL_BTN_TRIG)) == CFGFLAG_CHAL_HMAC) {
        slot->mode = SLOT_MODE_HMAC;
        memcpy(slot->hmac_key, in->hmac_key, sizeof(slot->hmac_key));
    } else if (!(in->ticket_flags & TKTFLAG_CHAL_RESP) &&
               (in->config_flags & ~CFGFLAG_KEYBOARD_UPDATE_MASK) == CFGFLAG_SHORT_TICKET) {
        slot->mode = SLOT_MODE_STATIC;
        size_t n = 0;
        while (n < sizeof(slot->scan_codes) && in->scan_codes[n]) ++n;
        slot->scan_length = n;
        memcpy(slot->scan_codes, in->scan_codes, n);
    } else {
        mbedtls_platform_zeroize(&next, sizeof(next));
        return false;
    }
    return commit_state(&next);
}

bool steadkey_otp_slot_swap(void)
{
    if (!load_state() || protected_slot(&state.slots[0]) || protected_slot(&state.slots[1])) return false;
    usb_otp_slots_state next = state;
    next.slots[0] = state.slots[1];
    next.slots[1] = state.slots[0];
    return commit_state(&next);
}

bool steadkey_otp_slot_note_device_config(void)
{
    if (!load_state()) return false;
    usb_otp_slots_state next = state;
    return commit_state(&next);
}

bool steadkey_otp_slot_challenge_policy(unsigned index, size_t short_length, size_t *length, bool *touch)
{
    if (index >= 2 || !length || !touch || short_length > 64 ||
        !load_state() || state.slots[index].mode != SLOT_MODE_HMAC) return false;
    const uint8_t flags = state.slots[index].config_flags;
    *length = flags & CFGFLAG_HMAC_LT64 ? short_length : 64;
    *touch = (flags & CFGFLAG_CHAL_BTN_TRIG) != 0;
    return true;
}

bool steadkey_otp_slot_compute_hmac(unsigned index, const uint8_t *data, size_t length, uint8_t digest[20])
{
    if (index >= 2 || !data || !digest || length > 64 || !load_state() ||
        state.slots[index].mode != SLOT_MODE_HMAC) return false;
    return steadkey_hmac(STEADKEY_HASH_SHA1, state.slots[index].hmac_key,
        sizeof(state.slots[index].hmac_key), data, length, digest) == STEADKEY_OK;
}

static bool static_slot_ready(unsigned slot_index)
{
    if (steadkey_device_data_erase_pending() || !state_loaded || slot_index > 1 || steadkey_otp_slot_output_busy()) return false;
    const usb_otp_slot_config *s = &state.slots[slot_index];
    return s->mode == SLOT_MODE_STATIC && !(s->ticket_flags & TKTFLAG_CHAL_RESP) &&
           (s->config_flags & ~CFGFLAG_KEYBOARD_UPDATE_MASK) == CFGFLAG_SHORT_TICKET &&
           (s->scan_length || (s->ticket_flags & (TKTFLAG_TAB_FIRST | TKTFLAG_APPEND_TAB1 | TKTFLAG_APPEND_CR)));
}

bool steadkey_otp_slot_queue_output(unsigned slot_index)
{
    if (!steadkey_otp_slot_can_trigger(slot_index)) return false;
    const usb_otp_slot_config *s = &state.slots[slot_index];
    size_t p = 0;
    if (s->ticket_flags & TKTFLAG_TAB_FIRST) type_queue[p++] = 0x2b; // Tab
    for (size_t i = 0; i < s->scan_length && i < sizeof(s->scan_codes) && p < sizeof(type_queue) - 2; i++) {
        type_queue[p++] = s->scan_codes[i];
    }
    if (s->ticket_flags & TKTFLAG_APPEND_TAB1) type_queue[p++] = 0x2b; // Tab
    if (s->ticket_flags & TKTFLAG_APPEND_CR) type_queue[p++] = 0x28;   // Enter
    if (!p) return false;
    type_len = p;
    output_state = (steadkey_keyboard_output){0};
    type_vault_grant = 0;
    const uint8_t pacing = s->config_flags & CFGFLAG_KEYBOARD_UPDATE_MASK;
    type_step_us = pacing == 0x0c ? 40000 : pacing == 0x08 ? 20000 : pacing == 0x04 ? 10000 : 6000;
    output_state.next_at = platform_time_us();
    return true;
}

bool steadkey_otp_slot_can_trigger(unsigned slot_index)
{
    return (steadkey_settings_usb_enabled_apps() & 0x0001) && load_state() && static_slot_ready(slot_index);
}

bool steadkey_otp_slot_queue_shortcut_output(uint16_t slot, uint32_t vault_grant, uint16_t key_ms)
{
    if (steadkey_otp_slot_output_busy()) return false;
    steadkey_macro macro = {0};
    if (!steadkey_shortcut_output(slot, vault_grant, &macro)) return false;
    bool valid = true;
    for (size_t i = 0; i < macro.length; i++) {
        if (!steadkey_ascii_scancode(macro.text[i], &type_queue[i])) {
            valid = false;
            break;
        }
    }
    const size_t length = macro.length;
    mbedtls_platform_zeroize(&macro, sizeof(macro));
    if (!valid) {
        mbedtls_platform_zeroize(type_queue, sizeof(type_queue));
        return false;
    }
    type_len = length;
    output_state = (steadkey_keyboard_output){0};
    type_vault_grant = vault_grant;
    type_step_us = (int64_t)(key_ms ? key_ms : 12) * 1000;
    output_state.next_at = platform_time_us();
    return true;
}

static void forget_slots(void)
{
    steadkey_otp_slot_reset_output();
    if (state_loaded) mbedtls_platform_zeroize(&state, sizeof(state));
    state_loaded = false;
}

steadkey_otp_output_event steadkey_otp_slot_next_output(int64_t now, bool connected, uint8_t *scancode)
{
    if (steadkey_device_data_erase_pending()) {
        if (output_state.key_down && connected) {
            *scancode = 0;
            return STEADKEY_OTP_OUTPUT_KEY;
        }
        forget_slots();
        return STEADKEY_OTP_OUTPUT_RESET;
    }
    if (!connected) {
        steadkey_otp_slot_reset_output();
        return STEADKEY_OTP_OUTPUT_RESET;
    }
    if (type_vault_grant && !steadkey_shortcut_valid(type_vault_grant)) {
        mbedtls_platform_zeroize(type_queue, sizeof(type_queue));
        type_len = output_state.index = 0;
        type_vault_grant = 0;
    }
    if (!type_len) {
        /* Finish an already-sent key release, never keep or resume its text. */
        if (!output_state.key_down) return STEADKEY_OTP_OUTPUT_IDLE;
        *scancode = 0;
        return STEADKEY_OTP_OUTPUT_KEY;
    }
    if (now < output_state.next_at) return STEADKEY_OTP_OUTPUT_IDLE;
    if (now - output_state.next_at > INT64_C(2000000)) {
        const bool release = output_state.key_down;
        steadkey_otp_slot_reset_output();
        if (release) {
            output_state.key_down = true;
            *scancode = 0;
            return STEADKEY_OTP_OUTPUT_KEY;
        }
        return STEADKEY_OTP_OUTPUT_RESET;
    }
    *scancode = output_state.key_down ? 0 : type_queue[output_state.index];
    return STEADKEY_OTP_OUTPUT_KEY;
}

bool steadkey_otp_slot_output_sent(int64_t now)
{
    if (steadkey_device_data_erase_pending()) {
        forget_slots();
        return true;
    }
    if (!type_len) output_state.key_down = false;
    else if (steadkey_keyboard_output_sent(&output_state, type_len, now, type_step_us)) {
        type_len = output_state.index = 0;
        type_vault_grant = 0;
        mbedtls_platform_zeroize(type_queue, sizeof(type_queue));
    }
    return false;
}
