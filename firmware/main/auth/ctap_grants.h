#pragma once
#include <stdbool.h>
#include <stdint.h>

typedef struct {
    int64_t verified_at;
    uint32_t epoch;
    uint32_t generation;
    bool relay_active;
} ctap_pin_cache;

bool steadkey_ctap_grant_valid(const ctap_pin_cache *cache, uint32_t epoch, int32_t seconds, int64_t now);
bool steadkey_ctap_grant_owns(const ctap_pin_cache *cache, uint32_t owner);
void steadkey_ctap_grant_mark(ctap_pin_cache *cache, uint32_t epoch, int64_t now);

/* A standard privileged command cannot consume a Mac relay token. */
bool steadkey_ctap_standard_token_allowed(const ctap_pin_cache *cache, uint32_t epoch, int32_t seconds,
    uint32_t owner, int64_t expires, int64_t now, bool permitted, bool mac_token);

/* Authorization for paginated CTAP operations. Payload/cursor data stays in CTAP. */
void steadkey_ctap_cm_clear(void);
void steadkey_ctap_cm_start(const ctap_pin_cache *cache, uint32_t revision, bool ppuat, int64_t now);
void steadkey_ctap_cm_set_next(uint8_t command);
bool steadkey_ctap_cm_check_next(uint8_t command, uint32_t revision);
bool steadkey_ctap_cm_uses_ppuat(void);
bool steadkey_ctap_cm_same_link(const ctap_pin_cache *cache);
bool steadkey_ctap_cm_ppuat_live(const ctap_pin_cache *cache, int64_t now);
void steadkey_ctap_cm_interrupt(const ctap_pin_cache *cache, uint32_t token_owner);

void steadkey_ctap_assertion_clear(void);
void steadkey_ctap_assertion_start(const ctap_pin_cache *cache, uint32_t revision, int64_t now,
    bool token_limited, int64_t token_expires);
bool steadkey_ctap_assertion_same_link(const ctap_pin_cache *cache);
bool steadkey_ctap_assertion_matches(const ctap_pin_cache *cache, uint32_t revision);
bool steadkey_ctap_assertion_live(int64_t now);
bool steadkey_ctap_assertion_should_expire(bool owner_grant_live, int64_t now);
