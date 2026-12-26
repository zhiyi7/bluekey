#include "private_management.h"
#include "private_session.h"
#include "hal/crypto.h"
#include "hal/random.h"
#include "hal/platform_runtime.h"
#include "input/local_buttons.h"
#include "mbedtls/constant_time.h"
#include "mbedtls/platform_util.h"
#include <string.h>
#include <stdio.h>

static struct {
    bool active;
    uint32_t owner;
    uint8_t peer[CTAP_PEER_ID_SIZE], identity[STEADKEY_MANAGEMENT_ID_BYTES], session[16];
    uint8_t token[STEADKEY_MANAGEMENT_TOKEN_BYTES], backup_key[32];
} management;

void steadkey_management_clear(void)
{
    mbedtls_platform_zeroize(&management, sizeof(management));
}

void steadkey_management_bind(uint32_t owner, const uint8_t peer[CTAP_PEER_ID_SIZE],
    const uint8_t identity[STEADKEY_MANAGEMENT_ID_BYTES], const uint8_t session[16],
    const uint8_t token[STEADKEY_MANAGEMENT_TOKEN_BYTES], const uint8_t backup_key[32])
{
    management.owner = owner;
    memcpy(management.peer, peer, sizeof(management.peer));
    memcpy(management.identity, identity, sizeof(management.identity));
    memcpy(management.session, session, sizeof(management.session));
    memcpy(management.token, token, sizeof(management.token));
    memcpy(management.backup_key, backup_key, sizeof(management.backup_key));
    management.active = true;
}

uint32_t steadkey_management_owner(void) { return management.owner; }
bool steadkey_management_bound(void) { return management.active; }

bool steadkey_management_session_matches(const uint8_t session[16])
{
    return management.active && session &&
        !mbedtls_ct_memcmp(management.session, session, sizeof(management.session));
}

bool steadkey_management_session_live(void)
{
    return management.active && steadkey_private_session_is_current(management.session);
}

bool steadkey_management_authorized(const ctap_ui *ui, bool unlocked,
    const uint8_t proof[STEADKEY_MANAGEMENT_TOKEN_BYTES], const uint8_t identity[STEADKEY_MANAGEMENT_ID_BYTES])
{
    return ui && ui->mac_peer_id && ui->private_session_ready && unlocked && proof && identity &&
        steadkey_management_session_matches(ui->private_session_id) &&
        steadkey_private_session_is_current(ui->private_session_id) &&
        steadkey_ctap_grant_owns(ui->pin_cache, management.owner) &&
        !memcmp(management.peer, ui->mac_peer_id, sizeof(management.peer)) &&
        !mbedtls_ct_memcmp(management.token, proof, sizeof(management.token)) &&
        !mbedtls_ct_memcmp(management.identity, identity, sizeof(management.identity));
}

const uint8_t *steadkey_management_backup_key(void) { return management.backup_key; }

typedef struct {
    steadkey_confirmation_kind type;
    uint8_t id[16], peer[CTAP_PEER_ID_SIZE], secret[32];
    uint8_t identity[STEADKEY_MANAGEMENT_ID_BYTES], session[16];
    bool session_bound;
    uint32_t owner;
    int64_t deadline, started;
    bool touched;
} steadkey_management_confirmation;
static steadkey_management_confirmation pending;
static struct {
    uint8_t token[STEADKEY_RESET_TOKEN_BYTES], operation, session[16];
    char digits[STEADKEY_RESET_CODE_BYTES + 1];
    uint32_t owner;
    int64_t issued_until, pressed_after, press_until;
    bool touched;
} reset_confirmation;

static void end_management_touch(int64_t now)
{
    if (!pending.started || pending.touched) return;
    const int64_t disconnected = steadkey_private_session_ended_at(pending.session);
    if (disconnected && disconnected < now) now = disconnected;
    local_buttons_end(LOCAL_BUTTONS_MANAGEMENT, pending.started,
                      pending.deadline < now ? pending.deadline : now);
}

void steadkey_management_confirmation_clear(void)
{
    end_management_touch(platform_time_us());
    mbedtls_platform_zeroize(&pending, sizeof(pending));
}

int64_t steadkey_management_confirmation_waiting_since(void)
{
    return pending.touched ? 0 : pending.started;
}

void steadkey_management_confirmation_note_touch(int64_t now)
{
    if (steadkey_management_confirmation_waiting_since() && now < pending.deadline &&
        pending.session_bound && steadkey_private_session_is_current(pending.session)) pending.touched = true;
}

bool steadkey_management_confirmation_owned(const ctap_ui *ui, const uint8_t id[16], int64_t now)
{
    return pending.type && now < pending.deadline && steadkey_ctap_grant_owns(ui->pin_cache, pending.owner) &&
           ui->mac_peer_id && !memcmp(pending.peer, ui->mac_peer_id, sizeof(pending.peer)) &&
           id && !mbedtls_ct_memcmp(pending.id, id, sizeof(pending.id));
}

bool steadkey_management_confirmation_identity(const ctap_ui *ui, const uint8_t identity[STEADKEY_MANAGEMENT_ID_BYTES])
{
    return pending.session_bound && ui && ui->private_session_ready &&
           steadkey_private_session_is_current(ui->private_session_id) && identity &&
           !mbedtls_ct_memcmp(pending.identity, identity, sizeof(pending.identity)) &&
           !mbedtls_ct_memcmp(pending.session, ui->private_session_id, sizeof(pending.session));
}

steadkey_management_resume_result steadkey_management_confirmation_consume(
    const ctap_ui *ui, bool unlocked, int64_t now,
    const uint8_t id[16], const uint8_t identity[STEADKEY_MANAGEMENT_ID_BYTES],
    const uint8_t token[STEADKEY_MANAGEMENT_TOKEN_BYTES], const uint8_t *binding, size_t length)
{
    if (!steadkey_management_confirmation_identity(ui, identity)) return STEADKEY_ERR_CONFIRMATION_SESSION_MISMATCH;
    if (!steadkey_management_authorized(ui, unlocked, token, identity)) return STEADKEY_ERR_CONFIRMATION_PIN_REQUIRED;
    if (pending.type != STEADKEY_CONFIRMATION_OPERATION ||
        !steadkey_management_confirmation_owned(ui, id, now)) return STEADKEY_ERR_CONFIRMATION_REQUEST_NOT_CURRENT;
    if (!pending.touched || ui->cancelled(ui->context)) return STEADKEY_ERR_CONFIRMATION_NOT_ALLOWED;
    if (!binding || length < 2) return STEADKEY_ERR_CONFIRMATION_OPERATION_MISMATCH;
    uint8_t digest[sizeof(pending.secret)];
    const bool matched = !steadkey_sha256(binding, length, digest) &&
                         !mbedtls_ct_memcmp(digest, pending.secret, sizeof(digest));
    mbedtls_platform_zeroize(digest, sizeof(digest));
    if (!matched) return STEADKEY_ERR_CONFIRMATION_OPERATION_MISMATCH;
    steadkey_management_confirmation_clear();
    return STEADKEY_OK;
}

steadkey_confirmation_result steadkey_management_confirmation_status(int64_t now, steadkey_confirmation_status *out)
{
    if (now >= pending.deadline) {
        steadkey_management_confirmation_clear();
        return STEADKEY_ERR_CONFIRMATION_EXPIRED;
    }
    if (out) {
        memcpy(out->id, pending.id, sizeof(out->id));
        memcpy(out->identity, pending.identity, sizeof(out->identity));
        out->remaining_ms = (pending.deadline - now + 999) / 1000;
        out->touched = pending.touched;
    }
    return STEADKEY_OK;
}

steadkey_confirmation_result steadkey_management_confirmation_begin(const ctap_ui *ui, steadkey_confirmation_kind type, int64_t deadline, int64_t now,
    const uint8_t *identity, const uint8_t *binding, size_t length)
{
    if (pending.type) return STEADKEY_ERR_CONFIRMATION_BUSY;
    if (deadline <= now) return STEADKEY_ERR_CONFIRMATION_EXPIRED;
    if (ui->cancelled(ui->context)) return STEADKEY_ERR_CONFIRMATION_CANCELLED;
    if (!ui->pin_cache || random_bytes(pending.id, sizeof(pending.id)) != STEADKEY_OK ||
        (binding && steadkey_sha256(binding, length, pending.secret))) {
        steadkey_management_confirmation_clear();
        return STEADKEY_ERR_CONFIRMATION_OPERATION_FAILED;
    }
    pending.type = type;
    pending.owner = ui->pin_cache->generation;
    memcpy(pending.peer, ui->mac_peer_id, sizeof(pending.peer));
    if (!ui->private_session_ready || !steadkey_private_session_is_current(ui->private_session_id)) {
        steadkey_management_confirmation_clear();
        return STEADKEY_ERR_CONFIRMATION_PIN_REQUIRED;
    }
    memcpy(pending.session, ui->private_session_id, sizeof(pending.session));
    pending.session_bound = true;
    if (type == STEADKEY_CONFIRMATION_PIN) {
        if (random_bytes(pending.identity, sizeof(pending.identity)) != STEADKEY_OK) {
            steadkey_management_confirmation_clear();
            return STEADKEY_ERR_CONFIRMATION_OPERATION_FAILED;
        }
    } else if (!identity) {
        steadkey_management_confirmation_clear();
        return STEADKEY_ERR_CONFIRMATION_PIN_REQUIRED;
    } else {
        memcpy(pending.identity, identity, sizeof(pending.identity));
    }
    pending.deadline = deadline;
    if (type == STEADKEY_CONFIRMATION_OPERATION) {
        const int64_t live_now = platform_time_us();
        const int64_t started = live_now > now ? live_now : now;
        if (!request_confirmation(LOCAL_BUTTONS_MANAGEMENT, started, deadline)) {
            steadkey_management_confirmation_clear();
            return STEADKEY_ERR_CONFIRMATION_BUSY;
        }
        pending.started = started;
    }
    return STEADKEY_OK;
}

steadkey_confirmation_result steadkey_management_confirmation_control(const ctap_ui *ui, steadkey_confirmation_action action, int64_t now, bool available, bool unlocked,
    const uint8_t *id, const uint8_t *identity, const uint8_t *token, steadkey_confirmation_status *out)
{
    if (ui->cancelled(ui->context)) return STEADKEY_ERR_CONFIRMATION_CANCELLED;
    if (!available) return STEADKEY_ERR_CONFIRMATION_OPERATION_FAILED;
    if (action == STEADKEY_CONFIRM_INVALID) return STEADKEY_ERR_CONFIRMATION_NOT_ALLOWED;
    if (action == STEADKEY_CONFIRM_OPEN) {
        if (pending.type == STEADKEY_CONFIRMATION_PIN &&
            steadkey_ctap_grant_owns(ui->pin_cache, pending.owner) &&
            !memcmp(pending.peer, ui->mac_peer_id, sizeof(pending.peer)))
            steadkey_management_confirmation_clear();
        steadkey_confirmation_result result = steadkey_management_confirmation_begin(ui,
            STEADKEY_CONFIRMATION_PIN, ui->management_until, now, NULL, NULL, 0);
        if (result != STEADKEY_OK) return result;
        return steadkey_management_confirmation_status(now, out);
    }
    if (!steadkey_management_confirmation_owned(ui, id, now) ||
        !steadkey_management_confirmation_identity(ui, identity)) return STEADKEY_ERR_CONFIRMATION_REQUEST_NOT_CURRENT;
    if (pending.type == STEADKEY_CONFIRMATION_OPERATION &&
        !steadkey_management_authorized(ui, unlocked, token, identity)) return STEADKEY_ERR_CONFIRMATION_PIN_REQUIRED;
    if (action == STEADKEY_CONFIRM_POLL) return steadkey_management_confirmation_status(now, out);
    if (action == STEADKEY_CONFIRM_CANCEL) {
        steadkey_management_confirmation_clear();
        return STEADKEY_OK;
    }
    return action == STEADKEY_CONFIRM_LOGIN && pending.type == STEADKEY_CONFIRMATION_LOGIN &&
           pending.touched && unlocked ? STEADKEY_CONFIRM_RUN_LOGIN : STEADKEY_ERR_CONFIRMATION_NOT_ALLOWED;
}

bool steadkey_management_pin_entry_authorized(const ctap_ui *ui, int64_t now,
    const uint8_t *id, const uint8_t *identity)
{
    return pending.type == STEADKEY_CONFIRMATION_PIN &&
        steadkey_management_confirmation_identity(ui, identity) &&
        steadkey_management_confirmation_owned(ui, id, now);
}

steadkey_confirmation_result steadkey_management_pin_change_begin(const ctap_ui *ui, bool unlocked,
    int64_t requested_at, int64_t now, const uint8_t *proof, const uint8_t *identity,
    const uint8_t *binding, size_t length,
    steadkey_confirmation_status *out)
{
    const int64_t window_us = INT64_C(90000000);
    if (!steadkey_management_authorized(ui, unlocked, proof, identity))
        return STEADKEY_ERR_CONFIRMATION_PIN_REQUIRED;
    const steadkey_confirmation_result result = steadkey_management_confirmation_begin(ui,
        STEADKEY_CONFIRMATION_OPERATION, requested_at + window_us, now, identity, binding, length);
    return result == STEADKEY_OK ? steadkey_management_confirmation_status(now, out) : result;
}

steadkey_confirmation_result steadkey_management_pin_verified(int64_t now, const uint8_t session_key[32])
{
    if (now >= pending.deadline) {
        steadkey_management_confirmation_clear();
        return STEADKEY_ERR_CONFIRMATION_EXPIRED;
    }
    if (pending.type != STEADKEY_CONFIRMATION_PIN) return STEADKEY_ERR_CONFIRMATION_NOT_ALLOWED;
    const int64_t live_now = platform_time_us();
    const int64_t started = live_now > now ? live_now : now;
    if (!request_confirmation(LOCAL_BUTTONS_MANAGEMENT, started, pending.deadline))
        return STEADKEY_ERR_CONFIRMATION_BUSY;
    memcpy(pending.secret, session_key, sizeof(pending.secret));
    pending.type = STEADKEY_CONFIRMATION_LOGIN;
    pending.started = started;
    return STEADKEY_OK;
}

steadkey_confirmation_result steadkey_management_finish_login(const ctap_ui *ui,
    uint8_t encrypted_token[STEADKEY_MANAGEMENT_TOKEN_WIRE_BYTES])
{
    if (pending.type != STEADKEY_CONFIRMATION_LOGIN || !pending.touched) return STEADKEY_ERR_CONFIRMATION_NOT_ALLOWED;

    static const uint8_t label[] = "SteadKey backup transport v1";
    static const uint8_t wrap_label[] = "SteadKey management token wrap v1";
    uint8_t next_token[STEADKEY_MANAGEMENT_TOKEN_BYTES], next_transport[32], wrap_key[32];
    uint8_t aad[sizeof(wrap_label) - 1 + sizeof(pending.session) + sizeof(pending.identity)];
    memcpy(aad, wrap_label, sizeof(wrap_label) - 1);
    memcpy(aad + sizeof(wrap_label) - 1, pending.session, sizeof(pending.session));
    memcpy(aad + sizeof(wrap_label) - 1 + sizeof(pending.session), pending.identity, sizeof(pending.identity));
    steadkey_confirmation_result result;
    if (steadkey_hmac(STEADKEY_HASH_SHA256, pending.secret, sizeof(pending.secret),
                     label, sizeof(label) - 1, next_transport) ||
        steadkey_hmac(STEADKEY_HASH_SHA256, pending.secret, sizeof(pending.secret),
                     wrap_label, sizeof(wrap_label) - 1, wrap_key) ||
        random_bytes(next_token, sizeof(next_token)) != STEADKEY_OK ||
        random_bytes(encrypted_token, STEADKEY_MANAGEMENT_TOKEN_NONCE_BYTES) != STEADKEY_OK ||
        steadkey_gcm_key(true, wrap_key, sizeof(wrap_key), encrypted_token, aad, sizeof(aad),
                        next_token, sizeof(next_token),
                        encrypted_token + STEADKEY_MANAGEMENT_TOKEN_NONCE_BYTES,
                        STEADKEY_MANAGEMENT_TOKEN_BYTES + STEADKEY_MANAGEMENT_TOKEN_TAG_BYTES)) {
        result = STEADKEY_ERR_CONFIRMATION_OPERATION_FAILED;
    } else if (!pending.session_bound || !ui->private_session_ready ||
               !steadkey_private_session_is_current(ui->private_session_id) ||
               mbedtls_ct_memcmp(ui->private_session_id, pending.session, sizeof(pending.session))) {
        result = STEADKEY_ERR_CONFIRMATION_SESSION_MISMATCH;
    } else if (ui->cancelled(ui->context) || platform_time_us() >= pending.deadline) {
        result = STEADKEY_ERR_CONFIRMATION_CANCELLED;
    } else {
        steadkey_management_clear();
        steadkey_management_bind(pending.owner, pending.peer, pending.identity,
            pending.session, next_token, next_transport);
        result = STEADKEY_OK;
    }
    if (result != STEADKEY_OK) mbedtls_platform_zeroize(encrypted_token, STEADKEY_MANAGEMENT_TOKEN_WIRE_BYTES);
    mbedtls_platform_zeroize(next_token, sizeof(next_token));
    mbedtls_platform_zeroize(next_transport, sizeof(next_transport));
    mbedtls_platform_zeroize(wrap_key, sizeof(wrap_key));
    mbedtls_platform_zeroize(aad, sizeof(aad));
    steadkey_management_confirmation_clear();
    return result;
}

steadkey_confirmation_kind steadkey_management_confirmation_kind(void) { return pending.type; }

void steadkey_management_confirmation_session_changed(bool ready, const uint8_t session[16])
{
    const bool matches = ready && session && pending.session_bound &&
        !mbedtls_ct_memcmp(pending.session, session, sizeof(pending.session));
    if (pending.session_bound && !matches) steadkey_management_confirmation_clear();
}

void steadkey_management_confirmation_expire(const ctap_pin_cache *links, size_t count, int64_t now)
{
    if (!pending.type) return;
    if (pending.owner && now < pending.deadline) {
        for (size_t i = 0; i < count; ++i)
            if (links[i].relay_active && links[i].generation == pending.owner) return;
    }
    steadkey_management_confirmation_clear();
}

enum { RESET_ISSUED_US = 90000000, RESET_TOUCH_US = 30000000 };

void steadkey_reset_confirmation_clear(void)
{
    if (reset_confirmation.pressed_after && !reset_confirmation.touched) {
        int64_t at = platform_time_us();
        const int64_t disconnected = steadkey_private_session_ended_at(reset_confirmation.session);
        if (disconnected && disconnected < at) at = disconnected;
        if (reset_confirmation.press_until < at) at = reset_confirmation.press_until;
        local_buttons_end(LOCAL_BUTTONS_MANAGEMENT, reset_confirmation.pressed_after, at);
    }
    mbedtls_platform_zeroize(&reset_confirmation, sizeof(reset_confirmation));
}

static int64_t reset_confirmation_deadline(void)
{
    return reset_confirmation.press_until ? reset_confirmation.press_until : reset_confirmation.issued_until;
}

void steadkey_reset_confirmation_expire(int64_t now)
{
    if (reset_confirmation.owner && !reset_confirmation.touched && now >= reset_confirmation_deadline())
        steadkey_reset_confirmation_clear();
}

bool steadkey_reset_confirmation_armed(void) { return reset_confirmation.pressed_after != 0; }

int64_t steadkey_reset_confirmation_waiting_since(void)
{
    return reset_confirmation.touched ? 0 : reset_confirmation.pressed_after;
}

bool steadkey_reset_confirmation_note_touch(int64_t now)
{
    if (!steadkey_reset_confirmation_waiting_since()) return false;
    if (now < reset_confirmation.press_until && steadkey_management_session_live()) reset_confirmation.touched = true;
    return true;
}

steadkey_confirmation_result steadkey_reset_confirmation_begin(const ctap_ui *ui, uint8_t operation,
    int64_t now, steadkey_reset_prompt *out)
{
    uint8_t fresh_token[STEADKEY_RESET_TOKEN_BYTES];
    uint32_t digits;
    if (!ui->pin_cache || RANDOM_ARRAY(fresh_token) != STEADKEY_OK || random_bytes(&digits, sizeof(digits)) != STEADKEY_OK) {
        mbedtls_platform_zeroize(fresh_token, sizeof(fresh_token));
        return STEADKEY_ERR_CONFIRMATION_OPERATION_FAILED;
    }
    steadkey_reset_confirmation_clear();
    memcpy(reset_confirmation.token, fresh_token, sizeof(fresh_token));
    mbedtls_platform_zeroize(fresh_token, sizeof(fresh_token));
    reset_confirmation.operation = operation;
    reset_confirmation.owner = ui->pin_cache->generation;
    reset_confirmation.issued_until = now + RESET_ISSUED_US;
    snprintf(reset_confirmation.digits, sizeof(reset_confirmation.digits), "%04u", (unsigned)(digits % 10000));
    memcpy(out->digits, reset_confirmation.digits, sizeof(out->digits));
    memcpy(out->token, reset_confirmation.token, sizeof(out->token));
    out->remaining_ms = RESET_ISSUED_US / 1000;
    return STEADKEY_OK;
}

steadkey_confirmation_result steadkey_reset_confirmation_update(const ctap_ui *ui, bool cancel,
    uint64_t operation, const uint8_t *token, const uint8_t *code, int64_t now, uint32_t *remaining_ms)
{
    if (!steadkey_ctap_grant_owns(ui->pin_cache, reset_confirmation.owner) ||
        now >= reset_confirmation_deadline() || reset_confirmation.touched || !token ||
        mbedtls_ct_memcmp(token, reset_confirmation.token, sizeof(reset_confirmation.token)))
        return STEADKEY_ERR_RESET_CHALLENGE_NOT_CURRENT;
    if (cancel) {
        steadkey_reset_confirmation_clear();
        return STEADKEY_OK;
    }
    if (operation != reset_confirmation.operation || !code ||
        memcmp(code, reset_confirmation.digits, STEADKEY_RESET_CODE_BYTES))
        return STEADKEY_ERR_CONFIRMATION_PARAMETER_INVALID;
    if (steadkey_reset_confirmation_armed()) return STEADKEY_ERR_CONFIRMATION_BUSY;
    const int64_t live_now = platform_time_us();
    const int64_t started = live_now > now ? live_now : now;
    const int64_t until = started + RESET_TOUCH_US;
    if (!request_confirmation(LOCAL_BUTTONS_MANAGEMENT, started, until))
        return STEADKEY_ERR_CONFIRMATION_BUSY;
    memcpy(reset_confirmation.session, management.session, sizeof(reset_confirmation.session));
    reset_confirmation.pressed_after = started;
    reset_confirmation.press_until = until;
    *remaining_ms = RESET_TOUCH_US / 1000;
    return STEADKEY_OK;
}

steadkey_reset_take_result steadkey_reset_confirmation_take(steadkey_reset_approval *out)
{
    if (!reset_confirmation.touched) return STEADKEY_ERR_RESET_APPROVAL_MISSING;
    const bool live = steadkey_management_session_live();
    if (live) {
        out->operation = reset_confirmation.operation;
        memcpy(out->token, reset_confirmation.token, sizeof(out->token));
    }
    steadkey_reset_confirmation_clear();
    return live ? STEADKEY_RESET_APPROVED : STEADKEY_ERR_RESET_APPROVAL_SESSION_GONE;
}
