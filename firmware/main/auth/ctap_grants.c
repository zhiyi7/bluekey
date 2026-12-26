#include "ctap_grants.h"

bool steadkey_ctap_grant_valid(const ctap_pin_cache *cache, uint32_t epoch, int32_t seconds, int64_t now)
{
    if (!cache || cache->epoch != epoch) return false;
    const int64_t verified_at = cache->verified_at;
    /* Even with caching disabled a freshly verified PIN can finish its exchange. */
    if (!seconds) seconds = 30;
    return verified_at > 0 && (seconds == -1 || now - verified_at < seconds * INT64_C(1000000));
}

bool steadkey_ctap_grant_owns(const ctap_pin_cache *cache, uint32_t owner)
{
    return owner && cache && cache->generation == owner;
}

void steadkey_ctap_grant_mark(ctap_pin_cache *cache, uint32_t epoch, int64_t now)
{
    cache->epoch = epoch;
    cache->verified_at = now;
}

bool steadkey_ctap_standard_token_allowed(const ctap_pin_cache *cache, uint32_t epoch, int32_t seconds,
    uint32_t owner, int64_t expires, int64_t now, bool permitted, bool mac_token)
{
    return permitted && !mac_token && expires > now && steadkey_ctap_grant_owns(cache, owner) &&
           steadkey_ctap_grant_valid(cache, epoch, seconds, now);
}

static const int64_t continuation_us = INT64_C(30000000);
static struct {
    uint32_t owner, revision;
    uint8_t command;
    bool ppuat;
    int64_t expires;
} cm;

static struct {
    bool active;
    uint32_t owner, revision;
    int64_t expires;
} assertion;

void steadkey_ctap_cm_clear(void)
{
    cm.command = 0;
    cm.ppuat = false;
    cm.owner = 0;
    cm.expires = 0;
}

void steadkey_ctap_cm_start(const ctap_pin_cache *cache, uint32_t revision, bool ppuat, int64_t now)
{
    cm.owner = cache ? cache->generation : 0;
    cm.revision = revision;
    cm.ppuat = ppuat;
    cm.expires = ppuat ? now + continuation_us : 0;
}

void steadkey_ctap_cm_set_next(uint8_t command)
{
    cm.command = command;
}

bool steadkey_ctap_cm_check_next(uint8_t command, uint32_t revision)
{
    if (command && command == cm.command && revision == cm.revision) return true;
    steadkey_ctap_cm_clear();
    return false;
}

bool steadkey_ctap_cm_uses_ppuat(void) { return cm.ppuat; }

bool steadkey_ctap_cm_same_link(const ctap_pin_cache *cache)
{
    return cache ? steadkey_ctap_grant_owns(cache, cm.owner) : cm.owner == 0;
}

bool steadkey_ctap_cm_ppuat_live(const ctap_pin_cache *cache, int64_t now)
{
    return cm.ppuat && cm.expires > now && steadkey_ctap_cm_same_link(cache);
}

void steadkey_ctap_cm_interrupt(const ctap_pin_cache *cache, uint32_t token_owner)
{
    if (steadkey_ctap_grant_owns(cache, token_owner) ||
        (cm.ppuat && (!cm.owner || steadkey_ctap_grant_owns(cache, cm.owner)))) steadkey_ctap_cm_clear();
}

void steadkey_ctap_assertion_clear(void)
{
    assertion.active = false;
    assertion.owner = assertion.revision = 0;
    assertion.expires = 0;
}

void steadkey_ctap_assertion_start(const ctap_pin_cache *cache, uint32_t revision, int64_t now,
    bool token_limited, int64_t token_expires)
{
    assertion.active = true;
    assertion.owner = cache ? cache->generation : 0;
    assertion.revision = revision;
    assertion.expires = now + continuation_us;
    if (token_limited && token_expires < assertion.expires) assertion.expires = token_expires;
}

bool steadkey_ctap_assertion_same_link(const ctap_pin_cache *cache)
{
    return assertion.active && steadkey_ctap_grant_owns(cache, assertion.owner);
}

bool steadkey_ctap_assertion_matches(const ctap_pin_cache *cache, uint32_t revision)
{
    return assertion.revision == revision && steadkey_ctap_assertion_same_link(cache);
}

bool steadkey_ctap_assertion_live(int64_t now)
{
    return assertion.active && now < assertion.expires;
}

bool steadkey_ctap_assertion_should_expire(bool owner_grant_live, int64_t now)
{
    return assertion.active && (!owner_grant_live || !steadkey_ctap_assertion_live(now));
}
