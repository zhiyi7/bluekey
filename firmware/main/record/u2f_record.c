#include "common/byte_order.h"
#include "steadkey_record_namespace.h"
#include "u2f_record.h"
#include "record_utils.h"
#include "mbedtls/platform_util.h"
#include <string.h>

enum { KEY_POS = 1, SCALAR_POS = 33, COUNT_POS = 65, WIRE_SIZE = 69 };
static const char path[] = STEADKEY_RECORD_NS_STATE "/fido_u2f";

steadkey_result u2f_state_find_unique(u2f_storage_state *out)
{
    if (!out) return STEADKEY_ERR_INVALID_ARGUMENT;
    uint8_t wire[WIRE_SIZE];
    vault_item_key key = {0};
    steadkey_result rc = record_prepare_root_key(STEADKEY_SCOPE_FIDO, NULL, &key);
    if (rc == STEADKEY_OK) rc = record_read_exact(path, &key, wire, sizeof(wire), STEADKEY_ERR_U2F_STATE_NOT_FOUND);
    mbedtls_platform_zeroize(&key, sizeof(key));
    if (rc == STEADKEY_OK && wire[0] != 1) rc = STEADKEY_ERR_RECORD_FORMAT_INVALID;
    if (rc == STEADKEY_OK) {
        memcpy(out->wrapping_key, wire + KEY_POS, sizeof(out->wrapping_key));
        memcpy(out->attestation_scalar, wire + SCALAR_POS, sizeof(out->attestation_scalar));
        out->counter = steadkey_read_be32(wire + COUNT_POS);
    }
    mbedtls_platform_zeroize(wire, sizeof(wire));
    return rc;
}

steadkey_result u2f_state_upsert(const u2f_storage_state *state)
{
    if (!state) return STEADKEY_ERR_INVALID_ARGUMENT;
    uint8_t wire[WIRE_SIZE] = {1};
    memcpy(wire + KEY_POS, state->wrapping_key, sizeof(state->wrapping_key));
    memcpy(wire + SCALAR_POS, state->attestation_scalar, sizeof(state->attestation_scalar));
    steadkey_write_be32(wire + COUNT_POS, state->counter);
    vault_item_key key = {0};
    steadkey_result rc = record_prepare_root_key(STEADKEY_SCOPE_FIDO, NULL, &key);
    if (rc == STEADKEY_OK) rc = vault_write_item(path, &key, wire, sizeof(wire));
    mbedtls_platform_zeroize(&key, sizeof(key));
    mbedtls_platform_zeroize(wire, sizeof(wire));
    return rc;
}

steadkey_result u2f_increment_counter(uint32_t *out_counter)
{
    if (!out_counter) return STEADKEY_ERR_INVALID_ARGUMENT;
    u2f_storage_state state;
    steadkey_result rc = u2f_state_find_unique(&state);
    if (rc == STEADKEY_OK) {
        if (state.counter == UINT32_MAX) rc = STEADKEY_ERR_U2F_COUNTER_LIMIT_REACHED;
        else {
            ++state.counter;
            rc = u2f_state_upsert(&state);
            if (rc == STEADKEY_OK) *out_counter = state.counter;
        }
    }
    mbedtls_platform_zeroize(&state, sizeof(state));
    return rc;
}

steadkey_result u2f_state_delete(void)
{
    const steadkey_result rc = vault_delete_item(path);
    return rc == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND ? STEADKEY_ERR_U2F_STATE_NOT_FOUND : rc;
}
