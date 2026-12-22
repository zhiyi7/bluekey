#pragma once
#include "auth/ctap_grants.h"
#include "bluekey_errors.h"
#include <stddef.h>

enum { BLUEKEY_CTAP_TOKEN_BYTES = 32, BLUEKEY_CTAP_ENCRYPTED_TOKEN_MAX = 48 };
enum {
    PERMISSION_MC = 1, PERMISSION_GA = 2, PERMISSION_CM = 4,
    PERMISSION_LBW = 0x10, PERMISSION_ACFG = 0x20, PERMISSION_PCMR = 0x40
};
void bluekey_ctap_token_clear(void);
void bluekey_ctap_token_revoke_grants(void);
uint32_t bluekey_ctap_token_revision(void);
uint32_t bluekey_ctap_token_owner(void);
int64_t bluekey_ctap_token_deadline(void);
bool bluekey_ctap_token_is_mac(void);
bool bluekey_ctap_token_owner_expired(bool owner_grant_live, int64_t now);
bool bluekey_ctap_token_grant_valid(const ctap_pin_cache *cache, int32_t seconds, int64_t now);
void bluekey_ctap_token_mark_grant(ctap_pin_cache *cache, int64_t now);
void bluekey_ctap_token_bind(const ctap_pin_cache *cache);
/* Called after PIN admission. Only encrypted token bytes leave this module. */
bluekey_result bluekey_ctap_token_issue(uint8_t protocol, const uint8_t *key, bool mac,
    bool resumed, uint8_t permissions, const uint8_t *rp, uint8_t encrypted[BLUEKEY_CTAP_ENCRYPTED_TOKEN_MAX]);
bool bluekey_ctap_token_matches_rp(const uint8_t *rp, bool has_rp);
bool bluekey_ctap_token_standard(const ctap_pin_cache *cache, int32_t seconds, uint8_t permission, int64_t now);
bool bluekey_ctap_token_catalog(const ctap_pin_cache *cache, int32_t seconds, int64_t now);
bool bluekey_ctap_token_protocol_is(uint64_t protocol);
size_t bluekey_ctap_token_proof_size(void);
bool bluekey_ctap_token_verify(const uint8_t *data, size_t length, const uint8_t *proof, size_t proof_length);
bool bluekey_ctap_token_verify_catalog(const uint8_t *data, size_t length, const uint8_t *proof, size_t proof_length);
bluekey_result bluekey_ctap_token_authorize(const ctap_pin_cache *cache, int32_t seconds, int64_t now,
    bool mac_peer, uint8_t permission, const uint8_t rp[32], uint64_t protocol,
    const uint8_t *data, size_t length, const uint8_t *proof, size_t proof_length);
