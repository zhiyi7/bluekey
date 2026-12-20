#pragma once
#include "bluekey_errors.h"
#include "hal/oath_crypto.h"
#include <stdint.h>

typedef bluekey_result bluekey_oath_exchange_result;
enum { BLUEKEY_OATH_WEB_PUBLIC = 0, BLUEKEY_OATH_WEB_CHALLENGE = 1, BLUEKEY_OATH_WEB_GRANTED = 2 };
typedef bluekey_result bluekey_oath_web_result;

typedef struct {
    bool selected, pending, authenticated;
    uint32_t epoch;
    uint8_t challenge[OATH_CHALLENGE_BYTES];
} bluekey_oath_card_auth;

void bluekey_oath_card_select(bluekey_oath_card_auth *state, uint32_t epoch,
                              const uint8_t *challenge);
bool bluekey_oath_card_selected(const bluekey_oath_card_auth *state);
bool bluekey_oath_card_granted(const bluekey_oath_card_auth *state);
uint32_t bluekey_oath_card_epoch(const bluekey_oath_card_auth *state);
bool bluekey_oath_card_take_challenge(bluekey_oath_card_auth *state, uint8_t out[OATH_CHALLENGE_BYTES]);
void bluekey_oath_card_grant(bluekey_oath_card_auth *state);

bluekey_oath_exchange_result bluekey_oath_exchange(const uint8_t key[OATH_AUTH_KEY_BYTES],
    const uint8_t device_challenge[OATH_CHALLENGE_BYTES], const uint8_t proof[OATH_PROOF_BYTES],
    const uint8_t client_challenge[OATH_CHALLENGE_BYTES], uint8_t reply[OATH_PROOF_BYTES]);

enum { BLUEKEY_OATH_VIEW_BYTES = 16 };
typedef struct {
    uint8_t token[BLUEKEY_OATH_VIEW_BYTES], challenge[OATH_CHALLENGE_BYTES], proof[OATH_PROOF_BYTES];
} bluekey_oath_web_reply;

void bluekey_oath_web_clear(void);
void bluekey_oath_web_epoch(uint32_t epoch);
bool bluekey_oath_web_granted(const uint8_t token[BLUEKEY_OATH_VIEW_BYTES]);
void bluekey_oath_web_close(const uint8_t token[BLUEKEY_OATH_VIEW_BYTES]);
bluekey_oath_web_result bluekey_oath_web_open(bool has_password, const uint8_t key[OATH_AUTH_KEY_BYTES],
    bool fields_present, const uint8_t *proof, const uint8_t *client_challenge, bluekey_oath_web_reply *out);
