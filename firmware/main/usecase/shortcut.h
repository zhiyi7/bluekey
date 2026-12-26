#pragma once
#include "steadkey_errors.h"
#include "settings.h"
#include "record/shortcut_record.h"

steadkey_result steadkey_shortcut_read(uint16_t binding, steadkey_macro *out);
steadkey_result steadkey_shortcut_save(uint16_t binding, const uint8_t *text, size_t length);
steadkey_result steadkey_shortcut_clear_all(void);
steadkey_result steadkey_shortcut_count(uint32_t *count);
steadkey_result steadkey_shortcut_export(vault_item_cursor *cursor, vault_entry_id *id, shortcut_item_data *out);
steadkey_result steadkey_shortcut_import(const vault_entry_id *id, const shortcut_item_data *data);
steadkey_result steadkey_shortcut_bind_keyboard(bool enabled, const uint8_t peer[7]);
/* A queued Vault shortcut may only finish in the grant that opened it.
 * Standalone USB OTP slots never use this grant. */
uint32_t steadkey_shortcut_grant(void);
bool steadkey_shortcut_valid(uint32_t grant);
void steadkey_shortcut_revoke(void);
static inline bool steadkey_shortcut_binding_supported(uint16_t id) { return id < 3 || id == STEADKEY_SHORTCUT_LONG; }
bool steadkey_shortcut_output(uint16_t binding, uint32_t grant, steadkey_macro *out);

#ifdef STEADKEY_APP_BLE
void steadkey_ble_shortcut_forget(void);
void steadkey_ble_shortcut_cancel(void);
void steadkey_ble_shortcut_begin(uint16_t binding);
bool steadkey_ble_shortcut_report(int64_t now, uint8_t report[8]);
void steadkey_ble_shortcut_report_sent(int64_t now, bool sent);
#endif
