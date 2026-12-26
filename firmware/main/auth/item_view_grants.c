#include "auth/item_view_grants.h"
#include "hal/random.h"

#include <string.h>
#include "mbedtls/constant_time.h"
#include "mbedtls/platform_util.h"

static bool valid_kind(uint8_t kind)
{
    return kind >= STEADKEY_ITEM_VIEW_KIND_MIN && kind <= STEADKEY_ITEM_VIEW_KIND_MAX;
}

void steadkey_item_view_clear_all(steadkey_item_view_grant_set *grants)
{
    if (!grants) return;
    mbedtls_platform_zeroize(grants, sizeof(*grants));
}

void steadkey_item_view_clear_kind(steadkey_item_view_grant_set *grants, uint8_t kind)
{
    if (!grants || !valid_kind(kind)) return;
    mbedtls_platform_zeroize(grants->tokens[kind - 1], STEADKEY_ITEM_VIEW_TOKEN_BYTES);
    grants->valid_mask &= (uint8_t)~(1u << (kind - 1));
}

bool steadkey_item_view_set(steadkey_item_view_grant_set *grants, uint8_t kind,
                           const uint8_t token[STEADKEY_ITEM_VIEW_TOKEN_BYTES])
{
    if (!grants || !valid_kind(kind) || !token) return false;
    memcpy(grants->tokens[kind - 1], token, STEADKEY_ITEM_VIEW_TOKEN_BYTES);
    grants->valid_mask |= (uint8_t)(1u << (kind - 1));
    return true;
}

bool steadkey_item_view_issue(steadkey_item_view_grant_set *grants, uint8_t kind,
                            uint8_t token[STEADKEY_ITEM_VIEW_TOKEN_BYTES])
{
    if (!grants || !valid_kind(kind) || !token) return false;
    steadkey_item_view_clear_kind(grants, kind);
    if (random_bytes(token, STEADKEY_ITEM_VIEW_TOKEN_BYTES) != STEADKEY_OK) {
        mbedtls_platform_zeroize(token, STEADKEY_ITEM_VIEW_TOKEN_BYTES);
        return false;
    }
    return steadkey_item_view_set(grants, kind, token);
}

bool steadkey_item_view_authorized(const steadkey_item_view_grant_set *grants, uint8_t kind,
                                  const uint8_t token[STEADKEY_ITEM_VIEW_TOKEN_BYTES])
{
    return grants && valid_kind(kind) && token &&
           (grants->valid_mask & (1u << (kind - 1))) &&
           !mbedtls_ct_memcmp(grants->tokens[kind - 1], token, STEADKEY_ITEM_VIEW_TOKEN_BYTES);
}
