#include "transport/ble.h"
#include "hal/ble_platform.h"
#include "hal/platform_runtime.h"

bool steadkey_ble_send_frame(uint16_t connection, uint32_t generation, bool fido,
                            const uint8_t *frame, size_t frame_size, bool retry, uint32_t *backpressure)
{
    if (!frame || !frame_size) return false;
    const uint16_t attribute = ble_platform_attribute_handle(fido);
    int rc = STEADKEY_BLE_TX_BUSY;
    const int64_t retry_until = retry ? platform_time_us() + (fido ? 250000 : 2000000) : 0;
    for (unsigned attempt = 0; rc == STEADKEY_BLE_TX_BUSY &&
         ble_platform_link_live(connection, generation, fido, fido); ++attempt) {
        if (attempt && platform_time_us() >= retry_until) break;
        rc = steadkey_ble_notify(connection, attribute, frame, frame_size);
        if (rc == STEADKEY_BLE_TX_BUSY) {
            if (backpressure) (*backpressure)++;
            /* Periodic status must never block the next GPIO sample. */
            if (!retry) break;
            ble_platform_delay_ms(fido ? 20 : 1);
        }
    }
    return rc == STEADKEY_BLE_TX_OK;
}
