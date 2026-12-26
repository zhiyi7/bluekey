#pragma once
#include "record/record_crypto.h"

typedef enum {
    BK_SCOPE_VAULT = 1, BK_SCOPE_DEVICE, BK_SCOPE_OATH, BK_SCOPE_FIDO,
    BK_SCOPE_PIV, BK_SCOPE_OPENPGP, BK_SCOPE_USB_OTP, BK_SCOPE_BOND, BK_SCOPE_COUNT
} bk_scope;

/* Vault PIN state and its current record layer use this internal primitive.
 * Do not expose it from a protocol or use it to replace app-purpose keys. */
typedef enum {
    BK_MAC_PIN_PREKEY,
    BK_MAC_FIDO_PREFLIGHT, BK_MAC_FIDO_UV_PREFLIGHT, BK_MAC_ENTROPY_FALLBACK, BK_MAC_COUNT
} bk_mac_purpose;
steadkey_result root_service_mac(bk_mac_purpose purpose, const void *data, size_t length, uint8_t out[KEY_SIZE]);
steadkey_result root_service_named_record_key(bk_scope scope, const char *name, uint8_t out[KEY_SIZE]);
steadkey_result root_service_scope_enc_key(bk_scope scope, uint8_t out[KEY_SIZE]);
