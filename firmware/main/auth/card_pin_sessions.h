#pragma once
#include "bluekey_errors.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef bluekey_result bluekey_piv_witness_result;

void bluekey_piv_session_reset(void);
uint32_t bluekey_piv_session_epoch(void);
void bluekey_piv_pin_result(bool verified, bool fresh);
bool bluekey_piv_pin_granted(bool fresh_required);
void bluekey_piv_consume_fresh_pin(void);
bool bluekey_piv_touch_cached(int64_t now);
void bluekey_piv_cache_touch(int64_t now);
bool bluekey_piv_admin_granted(void);
void bluekey_piv_admin_revoke(void);
bool bluekey_piv_issue_witness(const uint8_t *key, size_t key_length, uint8_t out[16]);
bluekey_piv_witness_result bluekey_piv_finish_witness(const uint8_t *proof, const uint8_t *challenge,
    const uint8_t *key, size_t key_length, uint8_t out[16]);

typedef enum { BLUEKEY_PGP_SIGN, BLUEKEY_PGP_USER, BLUEKEY_PGP_ADMIN } bluekey_openpgp_grant;
void bluekey_openpgp_session_reset(void);
uint32_t bluekey_openpgp_session_epoch(void);
bool bluekey_openpgp_touch_cached(int64_t now);
void bluekey_openpgp_cache_touch(int64_t now);
bool bluekey_openpgp_pin_granted(bluekey_openpgp_grant grant);
void bluekey_openpgp_pin_set(bluekey_openpgp_grant grant, bool verified);
void bluekey_openpgp_pin_failed(bluekey_openpgp_grant grant);
