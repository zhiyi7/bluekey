#pragma once

/* Root of the record tree (LittleFS); Vault APIs take relative paths. */
#define STEADKEY_RECORD_VAULT_DIR "/vault"

/* Fixed namespaces. Do not change their values without changing the disk format. */
#define STEADKEY_RECORD_NS_STATE "state"
#define STEADKEY_RECORD_KEY_FILL_CLIENTS "fill_clients"
#define STEADKEY_RECORD_NS_SETTINGS "settings"
#define STEADKEY_RECORD_NS_PIV "piv"

/* Banked directory names. The Vault-relative namespace is a/<name> or b/<name>. */
#define STEADKEY_RECORD_AREA_A_PREFIX "a/"
#define STEADKEY_RECORD_AREA_B_PREFIX "b/"
#define STEADKEY_RECORD_NS_PASSKEY "passkey"
#define STEADKEY_RECORD_NS_PASSKEY_META "passkeymeta"
#define STEADKEY_RECORD_NS_TOTP "totp"
#define STEADKEY_RECORD_NS_LOGIN "login"
#define STEADKEY_RECORD_NS_CARD "card"
#define STEADKEY_RECORD_NS_NOTE "note"
#define STEADKEY_RECORD_NS_SHORTCUT "shortcut"
#define STEADKEY_RECORD_NS_LOGIN_INDEX_WEB "loginidxweb"
#define STEADKEY_RECORD_NS_LOGIN_INDEX_ANDROID "loginidxand"
#define STEADKEY_RECORD_NS_LOGIN_INDEX_IOS "loginidxios"
