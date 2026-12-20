#include "auth/item_view_grants.h"
#include "hal/random.h"

#include <string.h>
#include "mbedtls/constant_time.h"
#include "mbedtls/platform_util.h"

static bool valid_kind(uint8_t kind)
{
    return kind >= BLUEKEY_ITEM_VIEW_KIND_MIN && kind <= BLUEKEY_ITEM_VIEW_KIND_MAX;
}

void bluekey_item_view_clear_all(bluekey_item_view_grant_set *grants)
{
    if (!grants) return;
    mbedtls_platform_zeroize(grants, sizeof(*grants));
}

void bluekey_item_view_clear_kind(bluekey_item_view_grant_set *grants, uint8_t kind)
{
    if (!grants || !valid_kind(kind)) return;
    mbedtls_platform_zeroize(grants->tokens[kind - 1], BLUEKEY_ITEM_VIEW_TOKEN_BYTES);
    grants->valid_mask &= (uint8_t)~(1u << (kind - 1));
}

bool bluekey_item_view_set(bluekey_item_view_grant_set *grants, uint8_t kind,
                           const uint8_t token[BLUEKEY_ITEM_VIEW_TOKEN_BYTES])
{
    if (!grants || !valid_kind(kind) || !token) return false;
    memcpy(grants->tokens[kind - 1], token, BLUEKEY_ITEM_VIEW_TOKEN_BYTES);
    grants->valid_mask |= (uint8_t)(1u << (kind - 1));
    return true;
}

bool bluekey_item_view_issue(bluekey_item_view_grant_set *grants, uint8_t kind,
                            uint8_t token[BLUEKEY_ITEM_VIEW_TOKEN_BYTES])
{
    if (!grants || !valid_kind(kind) || !token) return false;
    bluekey_item_view_clear_kind(grants, kind);
    if (random_bytes(token, BLUEKEY_ITEM_VIEW_TOKEN_BYTES) != BLUEKEY_OK) {
        mbedtls_platform_zeroize(token, BLUEKEY_ITEM_VIEW_TOKEN_BYTES);
        return false;
    }
    return bluekey_item_view_set(grants, kind, token);
}

bool bluekey_item_view_authorized(const bluekey_item_view_grant_set *grants, uint8_t kind,
                                  const uint8_t token[BLUEKEY_ITEM_VIEW_TOKEN_BYTES])
{
    return grants && valid_kind(kind) && token &&
           (grants->valid_mask & (1u << (kind - 1))) &&
           !mbedtls_ct_memcmp(grants->tokens[kind - 1], token, BLUEKEY_ITEM_VIEW_TOKEN_BYTES);
}
