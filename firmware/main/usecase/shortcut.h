#pragma once
#include "bluekey_errors.h"
#include "settings.h"
#include "record/shortcut_record.h"

bluekey_result bluekey_shortcut_read(uint16_t binding, bluekey_macro *out);
bluekey_result bluekey_shortcut_save(uint16_t binding, const uint8_t *text, size_t length);
bluekey_result bluekey_shortcut_clear_all(void);
bluekey_result bluekey_shortcut_count(uint32_t *count);
bluekey_result bluekey_shortcut_export(vault_item_cursor *cursor, vault_entry_id *id, shortcut_item_data *out);
bluekey_result bluekey_shortcut_import(const vault_entry_id *id, const shortcut_item_data *data);
bluekey_result bluekey_shortcut_bind_keyboard(bool enabled, const uint8_t peer[7]);
/* A queued Vault shortcut may only finish in the grant that opened it.
 * Standalone USB OTP slots never use this grant. */
uint32_t bluekey_shortcut_grant(void);
bool bluekey_shortcut_valid(uint32_t grant);
void bluekey_shortcut_revoke(void);
static inline bool bluekey_shortcut_binding_supported(uint16_t id) { return id < 3 || id == BLUEKEY_SHORTCUT_LONG; }
bool bluekey_shortcut_output(uint16_t binding, uint32_t grant, bluekey_macro *out);

#ifdef BLUEKEY_APP_BLE
void bluekey_ble_shortcut_forget(void);
void bluekey_ble_shortcut_cancel(void);
void bluekey_ble_shortcut_begin(uint16_t binding);
bool bluekey_ble_shortcut_report(int64_t now, uint8_t report[8]);
void bluekey_ble_shortcut_report_sent(int64_t now, bool sent);
#endif
