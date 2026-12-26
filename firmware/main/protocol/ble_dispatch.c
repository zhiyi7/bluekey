#include "protocol/ble_dispatch.h"
#include "auth/ble_access.h"
#include "hal/ble_platform.h"
#include "hal/platform_runtime.h"
#include "protocol/ble_frames.h"
#include "protocol/steadkey_private_protocol.generated.h"
#include "protocol/steadkey_status.h"
#include "protocol/fido_cbor.h"
#include "protocol/private_confirmation.h"
#include "protocol/private_dispatch.h"
#include "protocol/private_record.h"
#include "usecase/settings.h"
#include "mbedtls/platform_util.h"
#include <string.h>

enum {
    BLE_FRAME_RESPONSE = 3,
    BLE_FRAME_KEEPALIVE = 4,
    BLE_FIDO_PING = 0x81,
};

static uint8_t rx_buffer[CTAP_LIMIT];
static uint8_t tx_buffer[CTAP_LIMIT];

typedef struct {
    steadkey_ble_rx_request request;
    const ctap_ui *ui;
    bool trace_credits;
    uint32_t tx_bytes;
    uint32_t tx_frames;
    uint32_t tx_backpressure;
    int64_t tx_us;
} private_ble_context;

typedef struct {
    const steadkey_ble_rx_request *request;
    int64_t next_keepalive;
} ble_touch_wait;

static bool is_cancelled(void *context)
{
    const steadkey_ble_rx_request *request = context;
    return !ble_platform_link_live(request->connection, request->generation,
                                   request->fido_command != 0, false);
}

static bool ble_touch_service(void *context)
{
    ble_touch_wait *wait = context;
    if (is_cancelled((void *)wait->request)) return false;
    const int64_t now = platform_time_us();
    steadkey_ble_auth_expire_grants(now);
    if (now >= wait->next_keepalive) {
        const uint8_t up_needed = 2;
        ble_platform_send_message(wait->request->connection, wait->request->generation,
                                  wait->request->fido_command, BLE_FRAME_KEEPALIVE,
                                  wait->request->id, &up_needed, 1, false, NULL, NULL, NULL, NULL);
        wait->next_keepalive = now + 90000;
    }
    return !is_cancelled((void *)wait->request);
}

static void ble_touch_pause(void *context)
{
    (void)context;
    ble_platform_touch_pause();
}

static ctap_touch wait_touch(void *context)
{
    ble_touch_wait wait = {.request = context};
    return steadkey_ble_auth_wait_touch(ble_touch_service, ble_touch_pause, &wait);
}

static size_t dispatch_private_message(void *context, const steadkey_private_link *transport,
                                       bool encrypted, const char *operation, const uint8_t *message,
                                       size_t length, uint8_t *response, size_t capacity)
{
    private_ble_context *ble = context;
    const size_t result = steadkey_private_dispatch_message(transport, encrypted, operation, message, length,
                                                           response, capacity, ble->ui);
    if (result >= 16384 && result <= capacity && !strcmp(operation, STEADKEY_PRIVATE_OP_ITEM_READ)) {
        ble_platform_trace_bulk_tx(ble->request.connection, operation, result, capacity);
        ble->trace_credits = true;
    }
    return result;
}

static bool send_private_record(void *context, const uint8_t *record, size_t length)
{
    private_ble_context *ble = context;
    return ble_platform_send_message(ble->request.connection, ble->request.generation,
                                     ble->request.fido_command, BLE_FRAME_RESPONSE,
                                     ble->request.id, record, length, true,
                                     &ble->tx_bytes, &ble->tx_frames,
                                     &ble->tx_backpressure, &ble->tx_us);
}

bool steadkey_ble_dispatch_poll(void (*auth_succeeded)(void))
{
    const size_t max_timeouts = ble_platform_link_capacity();
    uint16_t timeout_handles[max_timeouts ? max_timeouts : 1];
    size_t timeout_count = 0;
    steadkey_ble_rx_request request = {0};
    const bool work = ble_platform_take_rx(&request, rx_buffer, sizeof(rx_buffer),
                                           timeout_handles, &timeout_count, max_timeouts);
    for (size_t i = 0; i < timeout_count; i++) {
        ble_platform_send_fido_error(timeout_handles[i], STEADKEY_FIDO_TRANSPORT_ERR_MESSAGE_TIMEOUT);
    }
    if (!work) return false;

    ctap_pin_cache pin_cache = steadkey_ble_auth_get_pin_cache(request.connection, request.generation);
    const ctap_ui ui = {
        .context = &request,
        .touch = wait_touch,
        .cancelled = is_cancelled,
        .succeeded = auth_succeeded,
        .open_management = request.fido_command ? NULL : ble_platform_open_management,
        .mac_peer_id = request.fido_command ? NULL : request.peer_id,
        .standard_fido = request.fido_command != 0,
        .pin_cache = &pin_cache,
        .management_until = request.fido_command ? 0 : ble_platform_management_until(),
        .max_frame = steadkey_ble_reply_value_limit(request.mtu, request.fido_command != 0),
    };
    const uint8_t *reply = tx_buffer;
    size_t result = 0;
    bool auth_failed = false;
    if (request.fido_command == BLE_FIDO_PING) {
        reply = rx_buffer;
        result = request.length;
    } else if (is_cancelled(&request)) {
        tx_buffer[0] = STEADKEY_CTAP_STATUS_CANCELLED;
        result = request.fido_command ? 1 : 0;
    } else {
        if (request.fido_command) {
            const uint8_t processing = 1;
            ble_platform_send_message(request.connection, request.generation, request.fido_command,
                                      BLE_FRAME_KEEPALIVE, request.id, &processing, 1,
                                      false, NULL, NULL, NULL, NULL);
            result = steadkey_fido_cbor_request(rx_buffer, request.length, tx_buffer, &ui);
        } else {
            steadkey_private_link transport_link = {
                .connection = request.connection,
                .generation = request.generation,
                .carrier = STEADKEY_PRIVATE_CARRIER_BLE,
                .record_limit = STEADKEY_PRIVATE_MAX_RECORD_BYTES,
            };
            memcpy(transport_link.peer, request.peer_id, sizeof(transport_link.peer));
            private_ble_context context = {.request = request, .ui = &ui};
            steadkey_private_receive(&transport_link, rx_buffer, request.length,
                                    dispatch_private_message, send_private_record, &context);
            if (context.trace_credits) ble_platform_trace_bulk_finish();
            if (context.tx_bytes >= 8192) {
                ble_platform_log_bulk_tx(request.connection, request.mtu, context.tx_bytes,
                                         context.tx_frames, context.tx_backpressure, context.tx_us);
            }
        }
        auth_failed = request.fido_command && result && tx_buffer[0] != STEADKEY_CTAP_STATUS_OK;
        if (steadkey_private_confirmation_take_login() && ble_platform_close_management()) {
            ble_platform_refresh_discovery();
        }
        ble_platform_sync_device_name(steadkey_config.name);
    }

    steadkey_ble_auth_save_pin_cache(request.connection, request.generation, &pin_cache);
    if (is_cancelled(&request)) {
        tx_buffer[0] = STEADKEY_CTAP_STATUS_CANCELLED;
        result = request.fido_command ? 1 : 0;
    }
    ble_platform_complete_rx(request.connection, request.generation);
    steadkey_ble_auth_expire_grants(platform_time_us());
    if (result || request.fido_command == BLE_FIDO_PING) {
        ble_platform_send_message(request.connection, request.generation, request.fido_command,
                                  BLE_FRAME_RESPONSE, request.id, reply, result,
                                  false, NULL, NULL, NULL, NULL);
    }
    mbedtls_platform_zeroize(rx_buffer, sizeof(rx_buffer));
    mbedtls_platform_zeroize(tx_buffer, sizeof(tx_buffer));
    return auth_failed;
}
