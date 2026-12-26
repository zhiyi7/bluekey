#include "transport/ble.h"
#include "host/ble_hs.h"

int steadkey_ble_notify(uint16_t connection, uint16_t attribute, const void *data, size_t length)
{
    struct os_mbuf *buffer = ble_hs_mbuf_from_flat(data, length);
    if (!buffer) return STEADKEY_BLE_TX_BUSY;
    const int rc = ble_gatts_notify_custom(connection, attribute, buffer);
    if (rc == 0) return STEADKEY_BLE_TX_OK;
    return rc == BLE_HS_ENOMEM ? STEADKEY_BLE_TX_BUSY : STEADKEY_BLE_TX_ERROR;
}

uint16_t steadkey_ble_mtu(uint16_t connection) { return ble_att_mtu(connection); }
