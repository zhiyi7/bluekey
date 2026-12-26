#include "card_pin_sessions.h"
#include "hal/crypto.h"
#include "hal/random.h"
#include "mbedtls/constant_time.h"
#include "mbedtls/platform_util.h"

static struct {
    uint32_t epoch;
    bool verified, pin_fresh, admin, witness_issued;
    int64_t touch_cached_until;
    uint8_t witness[16];
} piv;

static unsigned openpgp_grants;
static uint32_t openpgp_epoch;
static int64_t openpgp_touch_cached_until;

void steadkey_piv_session_reset(void)
{
    const uint32_t next_epoch = piv.epoch + 1;
    mbedtls_platform_zeroize(&piv, sizeof(piv));
    piv.epoch = next_epoch;
}

uint32_t steadkey_piv_session_epoch(void) { return piv.epoch; }

void steadkey_piv_pin_result(bool verified, bool fresh)
{
    piv.verified = verified;
    piv.pin_fresh = verified && fresh;
}

bool steadkey_piv_pin_granted(bool fresh_required)
{
    return piv.verified && (!fresh_required || piv.pin_fresh);
}

void steadkey_piv_consume_fresh_pin(void) { piv.pin_fresh = false; }
bool steadkey_piv_touch_cached(int64_t now) { return piv.touch_cached_until && now < piv.touch_cached_until; }
void steadkey_piv_cache_touch(int64_t now) { piv.touch_cached_until = now + INT64_C(15000000); }
bool steadkey_piv_admin_granted(void) { return piv.admin; }
void steadkey_piv_admin_revoke(void) { piv.admin = false; }

bool steadkey_piv_issue_witness(const uint8_t *key, size_t key_length, uint8_t out[16])
{
    piv.witness_issued = random_bytes(piv.witness, sizeof(piv.witness)) == STEADKEY_OK &&
        !steadkey_aes_block(key, key_length, piv.witness, out);
    return piv.witness_issued;
}

steadkey_piv_witness_result steadkey_piv_finish_witness(const uint8_t *proof, const uint8_t *challenge,
    const uint8_t *key, size_t key_length, uint8_t out[16])
{
    const bool accepted = piv.witness_issued && proof && challenge &&
        !mbedtls_ct_memcmp(proof, piv.witness, sizeof(piv.witness));
    piv.witness_issued = false;
    mbedtls_platform_zeroize(piv.witness, sizeof(piv.witness));
    if (!accepted) return STEADKEY_ERR_PIV_WITNESS_DENIED;
    if (steadkey_aes_block(key, key_length, challenge, out)) return STEADKEY_ERR_PIV_WITNESS_COMPUTATION_FAILED;
    piv.admin = true;
    return STEADKEY_OK;
}

void steadkey_openpgp_session_reset(void)
{
    openpgp_grants = 0;
    openpgp_touch_cached_until = 0;
    ++openpgp_epoch;
}

uint32_t steadkey_openpgp_session_epoch(void) { return openpgp_epoch; }
bool steadkey_openpgp_touch_cached(int64_t now) { return openpgp_touch_cached_until && now < openpgp_touch_cached_until; }
void steadkey_openpgp_cache_touch(int64_t now) { openpgp_touch_cached_until = now + INT64_C(15000000); }

bool steadkey_openpgp_pin_granted(steadkey_openpgp_grant grant)
{
    return (openpgp_grants & (1u << grant)) != 0;
}

void steadkey_openpgp_pin_set(steadkey_openpgp_grant grant, bool verified)
{
    if (verified) openpgp_grants |= 1u << grant;
    else openpgp_grants &= ~(1u << grant);
}

void steadkey_openpgp_pin_failed(steadkey_openpgp_grant grant)
{
    if (grant == STEADKEY_PGP_ADMIN) steadkey_openpgp_pin_set(STEADKEY_PGP_ADMIN, false);
    else openpgp_grants &= ~((1u << STEADKEY_PGP_SIGN) | (1u << STEADKEY_PGP_USER));
}
