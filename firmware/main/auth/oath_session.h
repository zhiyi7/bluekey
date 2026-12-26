#pragma once
#include "steadkey_errors.h"
#include "hal/oath_crypto.h"
#include <stdint.h>

typedef steadkey_result steadkey_oath_exchange_result;
enum { STEADKEY_OATH_WEB_PUBLIC = 0, STEADKEY_OATH_WEB_CHALLENGE = 1, STEADKEY_OATH_WEB_GRANTED = 2 };
typedef steadkey_result steadkey_oath_web_result;

typedef struct {
    bool selected, pending, authenticated;
    uint32_t epoch;
    uint8_t challenge[OATH_CHALLENGE_BYTES];
} steadkey_oath_card_auth;

void steadkey_oath_card_select(steadkey_oath_card_auth *state, uint32_t epoch,
                              const uint8_t *challenge);
bool steadkey_oath_card_selected(const steadkey_oath_card_auth *state);
bool steadkey_oath_card_granted(const steadkey_oath_card_auth *state);
uint32_t steadkey_oath_card_epoch(const steadkey_oath_card_auth *state);
bool steadkey_oath_card_take_challenge(steadkey_oath_card_auth *state, uint8_t out[OATH_CHALLENGE_BYTES]);
void steadkey_oath_card_grant(steadkey_oath_card_auth *state);

steadkey_oath_exchange_result steadkey_oath_exchange(const uint8_t key[OATH_AUTH_KEY_BYTES],
    const uint8_t device_challenge[OATH_CHALLENGE_BYTES], const uint8_t proof[OATH_PROOF_BYTES],
    const uint8_t client_challenge[OATH_CHALLENGE_BYTES], uint8_t reply[OATH_PROOF_BYTES]);

enum { STEADKEY_OATH_VIEW_BYTES = 16 };
typedef struct {
    uint8_t token[STEADKEY_OATH_VIEW_BYTES], challenge[OATH_CHALLENGE_BYTES], proof[OATH_PROOF_BYTES];
} steadkey_oath_web_reply;

void steadkey_oath_web_clear(void);
void steadkey_oath_web_epoch(uint32_t epoch);
bool steadkey_oath_web_granted(const uint8_t token[STEADKEY_OATH_VIEW_BYTES]);
void steadkey_oath_web_close(const uint8_t token[STEADKEY_OATH_VIEW_BYTES]);
steadkey_oath_web_result steadkey_oath_web_open(bool has_password, const uint8_t key[OATH_AUTH_KEY_BYTES],
    bool fields_present, const uint8_t *proof, const uint8_t *client_challenge, steadkey_oath_web_reply *out);
