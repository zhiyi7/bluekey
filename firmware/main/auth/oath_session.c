#include "oath_session.h"
#include "hal/random.h"
#include "mbedtls/constant_time.h"
#include "mbedtls/platform_util.h"
#include <string.h>

void bluekey_oath_card_select(bluekey_oath_card_auth *state, uint32_t epoch,
                              const uint8_t *challenge)
{
    *state = (bluekey_oath_card_auth){.selected = true, .pending = challenge != NULL,
        .authenticated = challenge == NULL, .epoch = epoch};
    if (challenge) memcpy(state->challenge, challenge, sizeof(state->challenge));
}

bool bluekey_oath_card_selected(const bluekey_oath_card_auth *state) { return state->selected; }
bool bluekey_oath_card_granted(const bluekey_oath_card_auth *state) { return state->authenticated; }
uint32_t bluekey_oath_card_epoch(const bluekey_oath_card_auth *state) { return state->epoch; }
void bluekey_oath_card_grant(bluekey_oath_card_auth *state) { state->authenticated = true; }

bool bluekey_oath_card_take_challenge(bluekey_oath_card_auth *state, uint8_t out[OATH_CHALLENGE_BYTES])
{
    if (!state->pending) return false;
    state->pending = state->authenticated = false;
    memcpy(out, state->challenge, sizeof(state->challenge));
    mbedtls_platform_zeroize(state->challenge, sizeof(state->challenge));
    return true;
}

bluekey_oath_exchange_result bluekey_oath_exchange(const uint8_t key[OATH_AUTH_KEY_BYTES],
    const uint8_t device_challenge[OATH_CHALLENGE_BYTES], const uint8_t proof[OATH_PROOF_BYTES],
    const uint8_t client_challenge[OATH_CHALLENGE_BYTES], uint8_t reply[OATH_PROOF_BYTES])
{
    const bluekey_result result = oath_verify_proof(key, device_challenge, proof);
    if (result != BLUEKEY_OK) return result;
    if (!oath_make_proof(key, client_challenge, reply)) return BLUEKEY_ERR_OATH_REPLY_COMPUTATION_FAILED;
    return BLUEKEY_OK;
}

static struct {
    bool open, pending;
    uint8_t token[BLUEKEY_OATH_VIEW_BYTES], challenge[OATH_CHALLENGE_BYTES];
    uint32_t epoch;
} web;

static void clear_view(void)
{
    web.open = false;
    mbedtls_platform_zeroize(web.token, sizeof(web.token));
}

static void clear_challenge(void)
{
    web.pending = false;
    mbedtls_platform_zeroize(web.challenge, sizeof(web.challenge));
}

void bluekey_oath_web_clear(void)
{
    clear_view();
    clear_challenge();
}

void bluekey_oath_web_epoch(uint32_t epoch)
{
    if (web.epoch == epoch) return;
    bluekey_oath_web_clear();
    web.epoch = epoch;
}

bool bluekey_oath_web_granted(const uint8_t token[BLUEKEY_OATH_VIEW_BYTES])
{
    return token && web.open && !mbedtls_ct_memcmp(token, web.token, sizeof(web.token));
}

void bluekey_oath_web_close(const uint8_t token[BLUEKEY_OATH_VIEW_BYTES])
{
    if (bluekey_oath_web_granted(token)) clear_view();
    clear_challenge();
}

bluekey_oath_web_result bluekey_oath_web_open(bool has_password, const uint8_t key[OATH_AUTH_KEY_BYTES],
    bool fields_present, const uint8_t *proof, const uint8_t *client_challenge, bluekey_oath_web_reply *out)
{
    if (!has_password) {
        if (fields_present) return BLUEKEY_ERR_OATH_WEB_EXCHANGE_INPUT_INVALID;
        clear_challenge();
        web.open = random_bytes(web.token, sizeof(web.token)) == BLUEKEY_OK;
        if (!web.open) return BLUEKEY_ERR_OATH_WEB_EXCHANGE_FAILED;
        memcpy(out->token, web.token, sizeof(web.token));
        return BLUEKEY_OATH_WEB_PUBLIC;
    }
    if (!fields_present) {
        clear_view();
        web.pending = random_bytes(web.challenge, sizeof(web.challenge)) == BLUEKEY_OK;
        if (!web.pending) return BLUEKEY_ERR_OATH_WEB_EXCHANGE_FAILED;
        memcpy(out->challenge, web.challenge, sizeof(web.challenge));
        return BLUEKEY_OATH_WEB_CHALLENGE;
    }
    if (!web.pending || !proof || !client_challenge) {
        clear_challenge();
        return BLUEKEY_ERR_OATH_WEB_EXCHANGE_INPUT_INVALID;
    }
    clear_view();
    const bluekey_oath_exchange_result result = bluekey_oath_exchange(
        key, web.challenge, proof, client_challenge, out->proof);
    clear_challenge();
    if (result == BLUEKEY_ERR_OATH_PROOF_MISMATCH) return BLUEKEY_ERR_OATH_PROOF_MISMATCH;
    if (result != BLUEKEY_OK || random_bytes(web.token, sizeof(web.token)) != BLUEKEY_OK)
        return BLUEKEY_ERR_OATH_WEB_EXCHANGE_FAILED;
    web.open = true;
    memcpy(out->token, web.token, sizeof(web.token));
    return BLUEKEY_OATH_WEB_GRANTED;
}
