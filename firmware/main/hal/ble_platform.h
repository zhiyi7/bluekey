#pragma once
#include "hal/button_event.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Board-specific BLE NimBLE/radio transport primitives. */
bool ble_platform_enter_application(void);
void ble_platform_leave_application(void);
void ble_platform_service_busy(void);
void ble_platform_wait_activity(int64_t until_us);
void ble_platform_notify_input(void);
bool ble_platform_take_radio_toggle(void);
void ble_platform_toggle_radio(void);

typedef struct {
    bool radio_switch;
    bool radio_live;
    bool bond_ready;
    uint16_t keyboard_connection;
    uint16_t compare_connection;
    int64_t compare_started, compare_until, input_through;
    int64_t compare_ended_request, compare_ended_at;
    bool pairing_succeeded;
    bool keyboard_disconnected;
} steadkey_ble_input_snapshot;

steadkey_ble_input_snapshot ble_platform_take_input_events(void);

bool ble_platform_pairing_open(int64_t now);
bool ble_platform_management_open(void);
int64_t ble_platform_management_until(void);
bool ble_platform_accept_compare(uint16_t connection, int64_t started, int64_t now);
bool ble_platform_expire_pairing(int64_t now);
void ble_platform_open_pairing(int64_t now);
void ble_platform_open_management(void);
bool ble_platform_close_management(void);
bool ble_platform_expire_management(int64_t now);

void ble_platform_request_radio(void);
void ble_platform_wake_radio_worker(void);
void ble_platform_refresh_discovery(void);
void ble_platform_reject_compare(uint16_t connection, int64_t started);
void ble_platform_accept_pairing(uint16_t connection);
void ble_platform_report_press(button_gesture gesture);
bool ble_platform_keyboard_notify(uint16_t connection, const uint8_t report[8]);

typedef struct {
    uint16_t connection;
    uint32_t generation;
    bool authenticated;
    bool fido_subscribed;
    bool mac_relay_ready;
} steadkey_ble_link_info;

size_t ble_platform_active_links(steadkey_ble_link_info *out, size_t capacity);
size_t ble_platform_link_capacity(void);

typedef struct {
    uint16_t connection;
    uint32_t generation;
    uint32_t id;
    uint8_t fido_command;
    uint8_t peer_id[7];
    uint16_t mtu;
    size_t length;
} steadkey_ble_rx_request;

bool ble_platform_take_rx(steadkey_ble_rx_request *out, uint8_t *buffer, size_t capacity,
                          uint16_t *timeout_handles, size_t *timeout_count, size_t max_timeouts);
void ble_platform_complete_rx(uint16_t connection, uint32_t generation);
bool ble_platform_link_live(uint16_t connection, uint32_t generation, bool fido, bool allow_cancelled);
bool ble_platform_send_message(uint16_t connection, uint32_t generation, uint8_t fido_command,
                               uint8_t type, uint32_t id, const uint8_t *data, size_t size,
                               bool observe, uint32_t *tx_bytes, uint32_t *tx_frames,
                               uint32_t *tx_backpressure, int64_t *tx_us);
void ble_platform_send_fido_error(uint16_t connection, uint8_t error_code);
void ble_platform_trace_bulk_tx(uint16_t connection, const char *operation, size_t result, size_t capacity);
void ble_platform_trace_bulk_finish(void);
void ble_platform_log_bulk_tx(uint16_t connection, uint16_t mtu, uint32_t bytes,
                              uint32_t frames, uint32_t backpressure, int64_t send_us);
void ble_platform_sync_device_name(const char *name);
void ble_platform_set_touch_waiting(bool waiting);
void ble_platform_touch_pause(void);
void ble_platform_delay_ms(uint32_t ms);
uint16_t ble_platform_attribute_handle(bool fido);
