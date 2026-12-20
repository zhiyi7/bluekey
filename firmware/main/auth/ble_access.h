#pragma once

#include <stdbool.h>
#include <stdint.h>

#define BLUEKEY_BLE_NO_COMPARE UINT16_MAX

/* Connection adapter serializes all access using its existing link lock.
 * These clocks are independent: a management advertisement is not a grant. */
typedef struct {
    int64_t pairing_until, management_until, compare_started;
    uint16_t compare_connection;
    bool compare_accepted;
} bluekey_ble_access;

void bluekey_ble_access_open_pairing(bluekey_ble_access *access, int64_t now);
bool bluekey_ble_access_pairing_open(const bluekey_ble_access *access, int64_t now);
bool bluekey_ble_access_close_pairing(bluekey_ble_access *access);
bool bluekey_ble_access_expire_pairing(bluekey_ble_access *access, int64_t now);

bool bluekey_ble_access_management_open(const bluekey_ble_access *access);
void bluekey_ble_access_open_management(bluekey_ble_access *access, int64_t now);
bool bluekey_ble_access_close_management(bluekey_ble_access *access);
bool bluekey_ble_access_expire_management(bluekey_ble_access *access, int64_t now);

bool bluekey_ble_access_request_compare(bluekey_ble_access *access, uint16_t connection, int64_t now,
    bool storage_ready, bool capacity, bool tracked, bool numeric_comparison);
bool bluekey_ble_access_complete_compare(bluekey_ble_access *access, uint16_t connection, bool secure);
bool bluekey_ble_access_may_retry_pairing(const bluekey_ble_access *access, int64_t now, bool storage_ready);
bool bluekey_ble_access_allow_bond_replacement(bool tracked, bool authenticated,
    bool encrypted, bool bonding, bool secure_connections);
bool bluekey_ble_access_close_insecure_link(bool pairing_window, bool encrypted,
    bool failed, bool missing_key);
bool bluekey_ble_access_accept_compare(bluekey_ble_access *access, uint16_t connection, int64_t started, int64_t now);
void bluekey_ble_access_clear_compare(bluekey_ble_access *access);


/* Link security timeouts are independent of carrier framing and advertising. */
int64_t bluekey_ble_access_initial_link_deadline(const bluekey_ble_access *access, int64_t now);
void bluekey_ble_access_restart_link_deadline(int64_t *deadline, int64_t now);
bool bluekey_ble_access_expire_link(int64_t *deadline, int64_t now);

bool bluekey_ble_access_bond_ready(bool connected, bool encrypted, bool bonded, bool known_bond);
bool bluekey_ble_access_private_ready(bool authenticated, bool relay_ready);
bool bluekey_ble_access_fido_ready(bool authenticated, bool subscribed);
bool bluekey_ble_access_fido_write_ready(bool subscribed, bool version_selected);


#ifdef BLUEKEY_APP_BLE
#include "auth/ctap_context.h"
void bluekey_ble_auth_step(int64_t now);
ctap_touch bluekey_ble_auth_wait_touch(bool (*service)(void *), void (*pause)(void *), void *context);
/* Commit outside the application gate; the controller transition is already complete. */
bool bluekey_ble_auth_commit_radio_state(bool enabled);
/* Apply the requested window and lamp effect only under the application gate. */
void bluekey_ble_auth_radio_finished(bool enabled, bool success, bool bond_ready, int64_t now);
bool bluekey_ble_auth_keyboard_peer(bool active, bool authenticated, bool subscribed, const uint8_t peer[7]);
void bluekey_ble_auth_expire_grants(int64_t now);
ctap_pin_cache bluekey_ble_auth_get_pin_cache(uint16_t connection, uint32_t generation);
void bluekey_ble_auth_save_pin_cache(uint16_t connection, uint32_t generation, const ctap_pin_cache *cache);
#endif
