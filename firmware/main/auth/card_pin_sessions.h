#pragma once
#include "steadkey_errors.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef steadkey_result steadkey_piv_witness_result;

void steadkey_piv_session_reset(void);
uint32_t steadkey_piv_session_epoch(void);
void steadkey_piv_pin_result(bool verified, bool fresh);
bool steadkey_piv_pin_granted(bool fresh_required);
void steadkey_piv_consume_fresh_pin(void);
bool steadkey_piv_touch_cached(int64_t now);
void steadkey_piv_cache_touch(int64_t now);
bool steadkey_piv_admin_granted(void);
void steadkey_piv_admin_revoke(void);
bool steadkey_piv_issue_witness(const uint8_t *key, size_t key_length, uint8_t out[16]);
steadkey_piv_witness_result steadkey_piv_finish_witness(const uint8_t *proof, const uint8_t *challenge,
    const uint8_t *key, size_t key_length, uint8_t out[16]);

typedef enum { STEADKEY_PGP_SIGN, STEADKEY_PGP_USER, STEADKEY_PGP_ADMIN } steadkey_openpgp_grant;
void steadkey_openpgp_session_reset(void);
uint32_t steadkey_openpgp_session_epoch(void);
bool steadkey_openpgp_touch_cached(int64_t now);
void steadkey_openpgp_cache_touch(int64_t now);
bool steadkey_openpgp_pin_granted(steadkey_openpgp_grant grant);
void steadkey_openpgp_pin_set(steadkey_openpgp_grant grant, bool verified);
void steadkey_openpgp_pin_failed(steadkey_openpgp_grant grant);
