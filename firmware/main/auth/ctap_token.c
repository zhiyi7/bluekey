#include "auth/ctap_token.h"
#include "auth/ctap_pin_protocol.h"
#include "mbedtls/constant_time.h"
#include "mbedtls/platform_util.h"
#include "hal/platform_runtime.h"
#include "hal/random.h"
#include <string.h>

static struct {
    uint8_t value[BLUEKEY_CTAP_TOKEN_BYTES], protocol, permissions, rp[32];
    int64_t expires;
    uint32_t owner;
    bool mac, resumed, has_rp;
} token_state;
static uint32_t pin_epoch, token_revision;
uint32_t bluekey_ctap_token_revision(void) { return token_revision; }

void bluekey_ctap_token_clear(void)
{
    ++token_revision;
    mbedtls_platform_zeroize(&token_state, sizeof(token_state));
    if (!bluekey_ctap_cm_uses_ppuat()) bluekey_ctap_cm_clear();
}

void bluekey_ctap_token_revoke_grants(void)
{
    ++pin_epoch;
    bluekey_ctap_cm_clear();
    bluekey_ctap_token_clear();
}

uint32_t bluekey_ctap_token_owner(void) { return token_state.owner; }
int64_t bluekey_ctap_token_deadline(void) { return token_state.expires; }
bool bluekey_ctap_token_is_mac(void) { return token_state.mac; }

bool bluekey_ctap_token_owner_expired(bool owner_grant_live, int64_t now)
{
    return token_state.owner && (!owner_grant_live || now >= token_state.expires);
}

bool bluekey_ctap_token_grant_valid(const ctap_pin_cache *cache, int32_t seconds, int64_t now)
{
    return bluekey_ctap_grant_valid(cache, pin_epoch, seconds, now);
}

void bluekey_ctap_token_mark_grant(ctap_pin_cache *cache, int64_t now)
{
    bluekey_ctap_grant_mark(cache, pin_epoch, now);
}

void bluekey_ctap_token_bind(const ctap_pin_cache *cache) { token_state.owner = cache->generation; }

bluekey_result bluekey_ctap_token_issue(uint8_t protocol, const uint8_t *key, bool mac, bool resumed,
    uint8_t permissions, const uint8_t *rp, uint8_t encrypted[BLUEKEY_CTAP_ENCRYPTED_TOKEN_MAX])
{
    bluekey_ctap_token_clear();
    if (random_bytes(token_state.value, sizeof(token_state.value)) != BLUEKEY_OK) {
        mbedtls_platform_zeroize(token_state.value, sizeof(token_state.value));
        return BLUEKEY_ERR_RANDOM_GENERATION_FAILED;
    }
    if (bluekey_ctap_pin_cipher(protocol, true, key, token_state.value, encrypted, sizeof(token_state.value))) {
        mbedtls_platform_zeroize(token_state.value, sizeof(token_state.value));
        return BLUEKEY_ERR_CRYPTO_OPERATION_FAILED;
    }
    token_state.protocol = protocol;
    token_state.mac = mac;
    token_state.resumed = resumed;
    token_state.permissions = permissions;
    token_state.has_rp = rp != NULL;
    if (rp) memcpy(token_state.rp, rp, sizeof(token_state.rp));
    token_state.expires = platform_time_us() + INT64_C(30000000);
    return BLUEKEY_OK;
}

bool bluekey_ctap_token_matches_rp(const uint8_t *rp, bool has_rp)
{
    return !token_state.has_rp ||
           (has_rp && rp && !mbedtls_ct_memcmp(rp, token_state.rp, sizeof(token_state.rp)));
}

bool bluekey_ctap_token_standard(const ctap_pin_cache *cache, int32_t seconds, uint8_t permission, int64_t now)
{
    return bluekey_ctap_standard_token_allowed(cache, pin_epoch, seconds, token_state.owner,
        token_state.expires, now, (token_state.permissions & permission) != 0, token_state.mac);
}

bool bluekey_ctap_token_catalog(const ctap_pin_cache *cache, int32_t seconds, int64_t now)
{
    return bluekey_ctap_grant_owns(cache, token_state.owner) &&
           bluekey_ctap_token_grant_valid(cache, seconds, now) && now < token_state.expires &&
           !token_state.has_rp && (!token_state.resumed || seconds != 0);
}

bool bluekey_ctap_token_protocol_is(uint64_t protocol) { return protocol == token_state.protocol; }
size_t bluekey_ctap_token_proof_size(void) { return token_state.protocol == 2 ? 32 : 16; }

bool bluekey_ctap_token_verify(const uint8_t *data, size_t length, const uint8_t *proof, size_t proof_length)
{
    return bluekey_ctap_pin_verify_proof(token_state.protocol, token_state.value, data, length, proof, proof_length);
}

bool bluekey_ctap_token_verify_catalog(const uint8_t *data, size_t length, const uint8_t *proof, size_t proof_length)
{
    return bluekey_ctap_pin_verify_proof(1, token_state.value, data, length, proof, proof_length);
}

bluekey_result bluekey_ctap_token_authorize(const ctap_pin_cache *cache, int32_t seconds, int64_t now,
    bool mac_peer, uint8_t permission, const uint8_t rp[32], uint64_t protocol,
    const uint8_t *data, size_t length, const uint8_t *proof, size_t proof_length)
{
    if (!bluekey_ctap_token_grant_valid(cache, seconds, now) ||
        !bluekey_ctap_grant_owns(cache, token_state.owner) || (token_state.resumed && !seconds))
        return BLUEKEY_ERR_CTAP_TOKEN_GRANT_REQUIRED;
    if ((token_state.mac && !mac_peer) || !(token_state.permissions & permission) ||
        !bluekey_ctap_token_matches_rp(rp, true))
        return BLUEKEY_ERR_CTAP_TOKEN_SCOPE_MISMATCH;
    if (!bluekey_ctap_token_protocol_is(protocol)) return BLUEKEY_ERR_CTAP_TOKEN_PROTOCOL_MISMATCH;
    if (now >= token_state.expires) return BLUEKEY_ERR_CTAP_TOKEN_EXPIRED;
    if (!bluekey_ctap_token_verify(data, length, proof, proof_length)) return BLUEKEY_ERR_CTAP_TOKEN_PROOF_INVALID;
    return BLUEKEY_OK;
}
