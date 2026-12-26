#pragma once
#include "record/record_crypto.h"

typedef enum {
    STEADKEY_SCOPE_VAULT = 1, STEADKEY_SCOPE_DEVICE, STEADKEY_SCOPE_OATH, STEADKEY_SCOPE_FIDO,
    STEADKEY_SCOPE_PIV, STEADKEY_SCOPE_OPENPGP, STEADKEY_SCOPE_USB_OTP, STEADKEY_SCOPE_BOND, STEADKEY_SCOPE_COUNT
} steadkey_scope;

/* Vault PIN state and its current record layer use this internal primitive.
 * Do not expose it from a protocol or use it to replace app-purpose keys. */
typedef enum {
    STEADKEY_MAC_PIN_PREKEY,
    STEADKEY_MAC_FIDO_PREFLIGHT, STEADKEY_MAC_FIDO_UV_PREFLIGHT, STEADKEY_MAC_ENTROPY_FALLBACK, STEADKEY_MAC_COUNT
} steadkey_mac_purpose;
steadkey_result root_service_mac(steadkey_mac_purpose purpose, const void *data, size_t length, uint8_t out[KEY_SIZE]);
steadkey_result root_service_named_record_key(steadkey_scope scope, const char *name, uint8_t out[KEY_SIZE]);
steadkey_result root_service_scope_enc_key(steadkey_scope scope, uint8_t out[KEY_SIZE]);
