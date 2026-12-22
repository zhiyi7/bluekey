#pragma once
#include "bluekey_errors.h"
#include "auth/ctap_context.h"
#include "protocol/private_fields.h"
#include <stddef.h>

typedef bluekey_result bluekey_management_resume_result;
enum { BLUEKEY_CONFIRM_RUN_LOGIN = 7 };
typedef bluekey_result bluekey_confirmation_result;
enum { BLUEKEY_RESET_APPROVED = 2 };
typedef bluekey_result bluekey_reset_take_result;


void bluekey_management_clear(void);
void bluekey_management_bind(uint32_t owner, const uint8_t peer[CTAP_PEER_ID_SIZE],
    const uint8_t identity[BLUEKEY_MANAGEMENT_ID_BYTES], const uint8_t session[16],
    const uint8_t token[BLUEKEY_MANAGEMENT_TOKEN_BYTES], const uint8_t backup_key[32]);
uint32_t bluekey_management_owner(void);
bool bluekey_management_bound(void);
bool bluekey_management_session_matches(const uint8_t session[16]);
bool bluekey_management_session_live(void);
bool bluekey_management_authorized(const ctap_ui *ui, bool unlocked,
    const uint8_t proof[BLUEKEY_MANAGEMENT_TOKEN_BYTES], const uint8_t identity[BLUEKEY_MANAGEMENT_ID_BYTES]);
/* Borrow only within an already admitted management operation. */
const uint8_t *bluekey_management_backup_key(void);

typedef enum {
    BLUEKEY_CONFIRMATION_NONE, BLUEKEY_CONFIRMATION_PIN, BLUEKEY_CONFIRMATION_LOGIN,
    BLUEKEY_CONFIRMATION_OPERATION
} bluekey_confirmation_kind;



void bluekey_management_confirmation_clear(void);
int64_t bluekey_management_confirmation_waiting_since(void);
void bluekey_management_confirmation_note_touch(int64_t now);
bool bluekey_management_confirmation_owned(const ctap_ui *ui, const uint8_t id[16], int64_t now);
bool bluekey_management_confirmation_identity(const ctap_ui *ui, const uint8_t identity[BLUEKEY_MANAGEMENT_ID_BYTES]);
bluekey_management_resume_result bluekey_management_confirmation_consume(
    const ctap_ui *ui, bool unlocked, int64_t now,
    const uint8_t id[16], const uint8_t identity[BLUEKEY_MANAGEMENT_ID_BYTES],
    const uint8_t token[BLUEKEY_MANAGEMENT_TOKEN_BYTES], const uint8_t *binding, size_t length);

typedef enum {
    BLUEKEY_CONFIRM_OPEN, BLUEKEY_CONFIRM_POLL, BLUEKEY_CONFIRM_CANCEL, BLUEKEY_CONFIRM_LOGIN,
    BLUEKEY_CONFIRM_INVALID
} bluekey_confirmation_action;


typedef struct {
    uint8_t id[BLUEKEY_MANAGEMENT_ID_BYTES], identity[BLUEKEY_MANAGEMENT_ID_BYTES];
    int64_t remaining_ms;
    bool touched;
} bluekey_confirmation_status;

bluekey_confirmation_result bluekey_management_confirmation_begin(const ctap_ui *ui, bluekey_confirmation_kind type, int64_t deadline, int64_t now,
    const uint8_t *identity, const uint8_t *binding, size_t length);
bluekey_confirmation_result bluekey_management_confirmation_status(int64_t now, bluekey_confirmation_status *out);
bluekey_confirmation_result bluekey_management_confirmation_control(const ctap_ui *ui, bluekey_confirmation_action action, int64_t now, bool available, bool unlocked,
    const uint8_t *id, const uint8_t *identity, const uint8_t *token, bluekey_confirmation_status *out);

/* A first PIN or login proof is accepted only for the pending PIN-entry
 * challenge on this exact session. This does not grant private management. */
bool bluekey_management_pin_entry_authorized(const ctap_ui *ui, int64_t now,
    const uint8_t *id, const uint8_t *identity);
/* Rechecks the active management grant before binding the exact normalized PIN
 * change and starting its confirmation window. */
bluekey_confirmation_result bluekey_management_pin_change_begin(const ctap_ui *ui, bool unlocked,
    int64_t requested_at, int64_t now, const uint8_t *proof, const uint8_t *identity,
    const uint8_t *binding, size_t length,
    bluekey_confirmation_status *out);

/* Business PIN verification completes before handing its negotiated key here. */
bluekey_confirmation_result bluekey_management_pin_verified(int64_t now, const uint8_t session_key[32]);
/* Serialized with the other management actions. Only AEAD ciphertext leaves auth. */
bluekey_confirmation_result bluekey_management_finish_login(const ctap_ui *ui,
    uint8_t encrypted_token[BLUEKEY_MANAGEMENT_TOKEN_WIRE_BYTES]);

/* Pending management state belongs to the serialized authorization worker. */
bluekey_confirmation_kind bluekey_management_confirmation_kind(void);
void bluekey_management_confirmation_session_changed(bool ready, const uint8_t session[16]);
void bluekey_management_confirmation_expire(const ctap_pin_cache *links, size_t count, int64_t now);

enum { BLUEKEY_RESET_TOKEN_BYTES = 16, BLUEKEY_RESET_CODE_BYTES = 4 };
typedef struct {
    uint8_t token[BLUEKEY_RESET_TOKEN_BYTES];
    char digits[BLUEKEY_RESET_CODE_BYTES + 1];
    uint32_t remaining_ms;
} bluekey_reset_prompt;
typedef struct {
    uint8_t operation, token[BLUEKEY_RESET_TOKEN_BYTES];
} bluekey_reset_approval;
void bluekey_reset_confirmation_clear(void);
void bluekey_reset_confirmation_expire(int64_t now);
bool bluekey_reset_confirmation_armed(void);
int64_t bluekey_reset_confirmation_waiting_since(void);
bool bluekey_reset_confirmation_note_touch(int64_t now);
bluekey_confirmation_result bluekey_reset_confirmation_begin(const ctap_ui *ui, uint8_t operation,
    int64_t now, bluekey_reset_prompt *out);
bluekey_confirmation_result bluekey_reset_confirmation_update(const ctap_ui *ui, bool cancel,
    uint64_t operation, const uint8_t *token, const uint8_t *code, int64_t now, uint32_t *remaining_ms);
bluekey_reset_take_result bluekey_reset_confirmation_take(bluekey_reset_approval *out);
