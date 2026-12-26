#include "ble_access.h"

static const int64_t window_us = INT64_C(60000000);

void steadkey_ble_access_open_pairing(steadkey_ble_access *access, int64_t now)
{
    access->pairing_until = now + window_us;
}

bool steadkey_ble_access_pairing_open(const steadkey_ble_access *access, int64_t now)
{
    return access->pairing_until > now;
}

bool steadkey_ble_access_close_pairing(steadkey_ble_access *access)
{
    const bool was_open = access->pairing_until != 0;
    access->pairing_until = 0;
    return was_open;
}

bool steadkey_ble_access_expire_pairing(steadkey_ble_access *access, int64_t now)
{
    if (!access->pairing_until || now < access->pairing_until) return false;
    steadkey_ble_access_close_pairing(access);
    steadkey_ble_access_clear_compare(access);
    return true;
}

bool steadkey_ble_access_management_open(const steadkey_ble_access *access)
{
    return access->management_until != 0;
}

void steadkey_ble_access_open_management(steadkey_ble_access *access, int64_t now)
{
    access->management_until = now + window_us;
}

bool steadkey_ble_access_close_management(steadkey_ble_access *access)
{
    const bool was_open = access->management_until != 0;
    access->management_until = 0;
    return was_open;
}

bool steadkey_ble_access_expire_management(steadkey_ble_access *access, int64_t now)
{
    return access->management_until && now >= access->management_until &&
           steadkey_ble_access_close_management(access);
}

bool steadkey_ble_access_request_compare(steadkey_ble_access *access, uint16_t connection, int64_t now,
    bool storage_ready, bool capacity, bool tracked, bool numeric_comparison)
{
    if (!storage_ready || !capacity || !tracked ||
        !steadkey_ble_access_pairing_open(access, now) || !numeric_comparison) return false;
    if (access->compare_connection != STEADKEY_BLE_NO_COMPARE)
        return access->compare_connection == connection && !access->compare_accepted;
    access->compare_connection = connection;
    access->compare_started = now;
    access->compare_accepted = false;
    return true;
}

bool steadkey_ble_access_accept_compare(steadkey_ble_access *access, uint16_t connection, int64_t started, int64_t now)
{
    if (access->compare_connection != connection || access->compare_started != started ||
        (access->pairing_until && now >= access->pairing_until) ||
        access->compare_accepted || access->compare_connection == STEADKEY_BLE_NO_COMPARE) return false;
    access->compare_accepted = true;
    return true;
}

void steadkey_ble_access_clear_compare(steadkey_ble_access *access)
{
    access->compare_connection = STEADKEY_BLE_NO_COMPARE;
    access->compare_started = 0;
    access->compare_accepted = false;
}

bool steadkey_ble_access_complete_compare(steadkey_ble_access *access, uint16_t connection, bool secure)
{
    if (access->compare_connection != connection) return false;
    const bool paired = secure && access->compare_accepted;
    steadkey_ble_access_clear_compare(access);
    if (paired) steadkey_ble_access_close_pairing(access);
    return paired;
}

bool steadkey_ble_access_may_retry_pairing(const steadkey_ble_access *access, int64_t now, bool storage_ready)
{
    return storage_ready && steadkey_ble_access_pairing_open(access, now);
}

bool steadkey_ble_access_allow_bond_replacement(bool tracked, bool authenticated,
                                               bool encrypted, bool bonding, bool secure_connections)
{
    return tracked && !authenticated && !encrypted && bonding && secure_connections;
}

bool steadkey_ble_access_close_insecure_link(bool pairing_window, bool encrypted,
                                           bool failed, bool missing_key)
{
    return !pairing_window || encrypted || (failed && !missing_key);
}


int64_t steadkey_ble_access_initial_link_deadline(const steadkey_ble_access *access, int64_t now)
{
    if (steadkey_ble_access_management_open(access)) return now + INT64_C(35000000);
    if (steadkey_ble_access_pairing_open(access, now)) return access->pairing_until;
    return now + INT64_C(10000000);
}

void steadkey_ble_access_restart_link_deadline(int64_t *deadline, int64_t now)
{
    if (!*deadline) *deadline = now + INT64_C(10000000);
}

bool steadkey_ble_access_expire_link(int64_t *deadline, int64_t now)
{
    if (!*deadline || *deadline > now) return false;
    *deadline = 0;
    return true;
}

bool steadkey_ble_access_bond_ready(bool connected, bool encrypted, bool bonded, bool known_bond)
{
    return connected && encrypted && bonded && known_bond;
}

bool steadkey_ble_access_private_ready(bool authenticated, bool relay_ready)
{
    return authenticated && relay_ready;
}

bool steadkey_ble_access_fido_ready(bool authenticated, bool subscribed)
{
    return authenticated && subscribed;
}

bool steadkey_ble_access_fido_write_ready(bool subscribed, bool version_selected)
{
    return subscribed && version_selected;
}
