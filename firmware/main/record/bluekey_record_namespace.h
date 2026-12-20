#pragma once

/* Root of the record tree (LittleFS); Vault APIs take relative paths. */
#define BLUEKEY_RECORD_VAULT_DIR "/vault"

/* Fixed namespaces. Do not change their values without changing the disk format. */
#define BLUEKEY_RECORD_NS_STATE "state"
#define BLUEKEY_RECORD_KEY_FILL_CLIENTS "fill_clients"
#define BLUEKEY_RECORD_NS_SETTINGS "settings"
#define BLUEKEY_RECORD_NS_PIV "piv"

/* Banked directory names. The Vault-relative namespace is a/<name> or b/<name>. */
#define BLUEKEY_RECORD_AREA_A_PREFIX "a/"
#define BLUEKEY_RECORD_AREA_B_PREFIX "b/"
#define BLUEKEY_RECORD_NS_PASSKEY "passkey"
#define BLUEKEY_RECORD_NS_PASSKEY_META "passkeymeta"
#define BLUEKEY_RECORD_NS_TOTP "totp"
#define BLUEKEY_RECORD_NS_LOGIN "login"
#define BLUEKEY_RECORD_NS_CARD "card"
#define BLUEKEY_RECORD_NS_NOTE "note"
#define BLUEKEY_RECORD_NS_SHORTCUT "shortcut"
#define BLUEKEY_RECORD_NS_LOGIN_INDEX_WEB "loginidxweb"
#define BLUEKEY_RECORD_NS_LOGIN_INDEX_ANDROID "loginidxand"
#define BLUEKEY_RECORD_NS_LOGIN_INDEX_IOS "loginidxios"
