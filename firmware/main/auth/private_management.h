#pragma once
#include "steadkey_errors.h"
#include "auth/ctap_context.h"
#include "protocol/private_fields.h"
#include <stddef.h>

typedef steadkey_result steadkey_management_resume_result;
enum { STEADKEY_CONFIRM_RUN_LOGIN = 7 };
typedef steadkey_result steadkey_confirmation_result;
enum { STEADKEY_RESET_APPROVED = 2 };
typedef steadkey_result steadkey_reset_take_result;


void steadkey_management_clear(void);
void steadkey_management_bind(uint32_t owner, const uint8_t peer[CTAP_PEER_ID_SIZE],
    const uint8_t identity[STEADKEY_MANAGEMENT_ID_BYTES], const uint8_t session[16],
    const uint8_t token[STEADKEY_MANAGEMENT_TOKEN_BYTES], const uint8_t backup_key[32]);
uint32_t steadkey_management_owner(void);
bool steadkey_management_bound(void);
bool steadkey_management_session_matches(const uint8_t session[16]);
bool steadkey_management_session_live(void);
bool steadkey_management_authorized(const ctap_ui *ui, bool unlocked,
    const uint8_t proof[STEADKEY_MANAGEMENT_TOKEN_BYTES], const uint8_t identity[STEADKEY_MANAGEMENT_ID_BYTES]);
/* Borrow only within an already admitted management operation. */
const uint8_t *steadkey_management_backup_key(void);

typedef enum {
    STEADKEY_CONFIRMATION_NONE, STEADKEY_CONFIRMATION_PIN, STEADKEY_CONFIRMATION_LOGIN,
    STEADKEY_CONFIRMATION_OPERATION
} steadkey_confirmation_kind;



void steadkey_management_confirmation_clear(void);
int64_t steadkey_management_confirmation_waiting_since(void);
void steadkey_management_confirmation_note_touch(int64_t now);
bool steadkey_management_confirmation_owned(const ctap_ui *ui, const uint8_t id[16], int64_t now);
bool steadkey_management_confirmation_identity(const ctap_ui *ui, const uint8_t identity[STEADKEY_MANAGEMENT_ID_BYTES]);
steadkey_management_resume_result steadkey_management_confirmation_consume(
    const ctap_ui *ui, bool unlocked, int64_t now,
    const uint8_t id[16], const uint8_t identity[STEADKEY_MANAGEMENT_ID_BYTES],
    const uint8_t token[STEADKEY_MANAGEMENT_TOKEN_BYTES], const uint8_t *binding, size_t length);

typedef enum {
    STEADKEY_CONFIRM_OPEN, STEADKEY_CONFIRM_POLL, STEADKEY_CONFIRM_CANCEL, STEADKEY_CONFIRM_LOGIN,
    STEADKEY_CONFIRM_INVALID
} steadkey_confirmation_action;


typedef struct {
    uint8_t id[STEADKEY_MANAGEMENT_ID_BYTES], identity[STEADKEY_MANAGEMENT_ID_BYTES];
    int64_t remaining_ms;
    bool touched;
} steadkey_confirmation_status;

steadkey_confirmation_result steadkey_management_confirmation_begin(const ctap_ui *ui, steadkey_confirmation_kind type, int64_t deadline, int64_t now,
    const uint8_t *identity, const uint8_t *binding, size_t length);
steadkey_confirmation_result steadkey_management_confirmation_status(int64_t now, steadkey_confirmation_status *out);
steadkey_confirmation_result steadkey_management_confirmation_control(const ctap_ui *ui, steadkey_confirmation_action action, int64_t now, bool available, bool unlocked,
    const uint8_t *id, const uint8_t *identity, const uint8_t *token, steadkey_confirmation_status *out);

/* A first PIN or login proof is accepted only for the pending PIN-entry
 * challenge on this exact session. This does not grant private management. */
bool steadkey_management_pin_entry_authorized(const ctap_ui *ui, int64_t now,
    const uint8_t *id, const uint8_t *identity);
/* Rechecks the active management grant before binding the exact normalized PIN
 * change and starting its confirmation window. */
steadkey_confirmation_result steadkey_management_pin_change_begin(const ctap_ui *ui, bool unlocked,
    int64_t requested_at, int64_t now, const uint8_t *proof, const uint8_t *identity,
    const uint8_t *binding, size_t length,
    steadkey_confirmation_status *out);

/* Business PIN verification completes before handing its negotiated key here. */
steadkey_confirmation_result steadkey_management_pin_verified(int64_t now, const uint8_t session_key[32]);
/* Serialized with the other management actions. Only AEAD ciphertext leaves auth. */
steadkey_confirmation_result steadkey_management_finish_login(const ctap_ui *ui,
    uint8_t encrypted_token[STEADKEY_MANAGEMENT_TOKEN_WIRE_BYTES]);

/* Pending management state belongs to the serialized authorization worker. */
steadkey_confirmation_kind steadkey_management_confirmation_kind(void);
void steadkey_management_confirmation_session_changed(bool ready, const uint8_t session[16]);
void steadkey_management_confirmation_expire(const ctap_pin_cache *links, size_t count, int64_t now);

enum { STEADKEY_RESET_TOKEN_BYTES = 16, STEADKEY_RESET_CODE_BYTES = 4 };
typedef struct {
    uint8_t token[STEADKEY_RESET_TOKEN_BYTES];
    char digits[STEADKEY_RESET_CODE_BYTES + 1];
    uint32_t remaining_ms;
} steadkey_reset_prompt;
typedef struct {
    uint8_t operation, token[STEADKEY_RESET_TOKEN_BYTES];
} steadkey_reset_approval;
void steadkey_reset_confirmation_clear(void);
void steadkey_reset_confirmation_expire(int64_t now);
bool steadkey_reset_confirmation_armed(void);
int64_t steadkey_reset_confirmation_waiting_since(void);
bool steadkey_reset_confirmation_note_touch(int64_t now);
steadkey_confirmation_result steadkey_reset_confirmation_begin(const ctap_ui *ui, uint8_t operation,
    int64_t now, steadkey_reset_prompt *out);
steadkey_confirmation_result steadkey_reset_confirmation_update(const ctap_ui *ui, bool cancel,
    uint64_t operation, const uint8_t *token, const uint8_t *code, int64_t now, uint32_t *remaining_ms);
steadkey_reset_take_result steadkey_reset_confirmation_take(steadkey_reset_approval *out);
