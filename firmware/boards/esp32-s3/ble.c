#include "esp_err.h"
#include "protocol/steadkey_status.h"
#include "common/fido_limits.h"
#include "common/settings_state.h"
#include "hal/ble_platform.h"
#include "app.h"
#include "protocol/ble_frames.h"
#include "auth/ble_access.h"
#include "auth/private_session.h"
#include "protocol/steadkey_private_protocol.generated.h"
#include "protocol/ctap_wire.h"
#if STEADKEY_BLE_CREDIT_TRACE
#include "ble_credit_trace.h"
#endif
#include "state_machine/light_state.h"
#include "ble_hid.h"
#include "hal/protection_bonds.h"
#include "root_key/root_service.h"
#include "usecase/settings.h"
#include "board_radio_switch.h"
#if STEADKEY_BOARD_RADIO_SWITCH
#include "s3_radio_entropy.h"
#include "nvs_flash.h"
#include <stdatomic.h>
#endif

#include "transport/ble.h"
#include <inttypes.h>
#include <string.h>
#include "esp_log.h"
#include "esp_app_desc.h"
#include "esp_timer.h"
#include "esp_system.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "host/ble_hs.h"
#include "host/ble_sm.h"
#include "host/ble_store.h"
#include "mbedtls/platform_util.h"
#if CONFIG_STEADKEY_BLE_REGRESSION
#include "esp_mac.h"
#endif
#include "nimble/nimble_port.h"
#include "nimble/nimble_port_freertos.h"
#include "services/gap/ble_svc_gap.h"
#include "services/gatt/ble_svc_gatt.h"

enum { RESPONSE = 3, KEEPALIVE = 4,
       FIDO_PING = 0x81, FIDO_MSG = 0x83, FIDO_ERROR = 0xbf,
       FIDO_REVISION = 0x20, FIDO_PAIRING_MODE = 0x80, BLE_VALUE_LIMIT = STEADKEY_BLE_FIDO_VALUE_LIMIT,
       PRIVATE_BLE_VALUE_LIMIT = STEADKEY_BLE_PRIVATE_VALUE_LIMIT,
       HEADER = STEADKEY_PRIVATE_FRAME_HEADER_BYTES, NO_CONNECTION = UINT16_MAX,
       RELAY_TASK_STACK = 16384 };
static const int64_t fast_advertising_us = 30000000;
static const char *tag = "steadkey";
static ble_uuid128_t service_uuid = STEADKEY_PRIVATE_SERVICE_UUID_INIT;
static const ble_uuid128_t request_uuid = STEADKEY_PRIVATE_REQUEST_UUID_INIT;
static const ble_uuid128_t response_uuid = STEADKEY_PRIVATE_RESPONSE_UUID_INIT;
static const ble_uuid128_t status_uuid = STEADKEY_PRIVATE_STATUS_UUID_INIT;
static ble_uuid16_t fido_uuid = BLE_UUID16_INIT(0xfffd);
static ble_uuid16_t advertised_services[] = {BLE_UUID16_INIT(0xfffd), BLE_UUID16_INIT(0x1812)};
static const ble_uuid128_t fido_control_uuid = BLE_UUID128_INIT(
    0xbb, 0x23, 0xd6, 0x7e, 0xba, 0xc9, 0x2f, 0xb4, 0xee, 0xec, 0xaa, 0xde, 0xf1, 0xff, 0xd0, 0xf1);
static const ble_uuid128_t fido_status_uuid = BLE_UUID128_INIT(
    0xbb, 0x23, 0xd6, 0x7e, 0xba, 0xc9, 0x2f, 0xb4, 0xee, 0xec, 0xaa, 0xde, 0xf2, 0xff, 0xd0, 0xf1);
static const ble_uuid128_t fido_length_uuid = BLE_UUID128_INIT(
    0xbb, 0x23, 0xd6, 0x7e, 0xba, 0xc9, 0x2f, 0xb4, 0xee, 0xec, 0xaa, 0xde, 0xf3, 0xff, 0xd0, 0xf1);
static const ble_uuid128_t fido_revision_uuid = BLE_UUID128_INIT(
    0xbb, 0x23, 0xd6, 0x7e, 0xba, 0xc9, 0x2f, 0xb4, 0xee, 0xec, 0xaa, 0xde, 0xf4, 0xff, 0xd0, 0xf1);

typedef struct {
    uint16_t connection;
    uint32_t generation;
    uint32_t id;
    uint8_t fido_command;
    uint8_t peer_id[7];
} request_context;

// Reserve a controller slot for management discovery while both hosts are
// connected. Each link carries its own CTAP reassembly and PIN cache state.
enum { MAX_HOST_LINKS = 2, MAX_LINKS = MAX_HOST_LINKS + 1 };
_Static_assert(CONFIG_BT_NIMBLE_MAX_CONNECTIONS >= MAX_LINKS, "NimBLE needs a management connection slot");

typedef struct {
    bool active;
    uint16_t handle;
    uint32_t generation;
    bool authenticated;
    bool known_bond;
    bool phy_requested;
    bool parameters_checked;
    bool mac_relay_subscribed;
    bool mac_relay_ready;
    bool fido_subscribed;
    bool fido_version_selected;
    bool keyboard_subscribed;
    uint8_t peer_id[7];
    int64_t connect_until;
    steadkey_ble_rx rx;
} link;

static link links[MAX_LINKS];
static int executing_link = -1;

static SemaphoreHandle_t lock;
static SemaphoreHandle_t bond_lock;
static ble_store_write_fn *write_bond;
static ble_store_delete_fn *delete_bond;
static TaskHandle_t worker;
static int64_t compare_ended_request, compare_ended_at;

/* Caller owns the BLE lock. The application consumes this with the request snapshot. */
static void note_compare_ended(int64_t started, int64_t at)
{
    if (started) {
        compare_ended_request = started;
        compare_ended_at = at;
    }
}
static uint8_t address_type;
static uint16_t response_handle, fido_handle;
static bool synced;
static bool bond_storage_ready;
static steadkey_ble_access access_window = {.compare_connection = STEADKEY_BLE_NO_COMPARE};
static bool pairing_succeeded;
static bool keyboard_disconnected;
static uint32_t generation;
static struct ble_npl_event advertising_event;
static struct ble_npl_callout advertising_timer;
static struct ble_npl_callout security_timer;
static int64_t fast_advertising_until;
static char device_name[STEADKEY_NAME_MAX + 1];

#if STEADKEY_BOARD_RADIO_SWITCH
static uint8_t input[CTAP_LIMIT];
static atomic_bool radio_host_live;
static atomic_bool radio_off;
static bool radio_fault;
static bool radio_toggle_requested;
static StaticSemaphore_t radio_host_exit_storage;
static SemaphoreHandle_t radio_host_exit;
static esp_err_t relay_host_start(void);
static void toggle_radio(void);
#endif

void ble_store_config_init(void);

static int locked_write_bond(int type, const union ble_store_value *value)
{
    xSemaphoreTake(bond_lock, portMAX_DELAY);
    int rc = write_bond(type, value);
    xSemaphoreGive(bond_lock);
    return rc;
}

static int locked_delete_bond(int type, const union ble_store_key *key)
{
    xSemaphoreTake(bond_lock, portMAX_DELAY);
    int rc = delete_bond(type, key);
    xSemaphoreGive(bond_lock);
    return rc;
}
static int gap_event(struct ble_gap_event *event, void *arg);

static void refresh_advertising(void)
{
#if STEADKEY_BOARD_RADIO_SWITCH
    if (!atomic_load(&radio_host_live)) return;
#endif
    ble_npl_eventq_put(nimble_port_get_dflt_eventq(), &advertising_event);
}

static link *link_at(uint16_t handle)
{
    for (int i = 0; i < MAX_LINKS; i++) {
        if (links[i].active && links[i].handle == handle) return &links[i];
    }
    return NULL;
}

static link *link_free(void)
{
    for (int i = 0; i < MAX_LINKS; i++) {
        if (!links[i].active) return &links[i];
    }
    return NULL;
}

static int link_count(void)
{
    int count = 0;
    for (int i = 0; i < MAX_LINKS; i++) count += links[i].active ? 1 : 0;
    return count;
}

static bool stored_bond(const ble_addr_t *peer)
{
    struct ble_store_key_sec key = {.peer_addr = *peer};
    key.peer_addr.type &= 1;
    struct ble_store_value_sec value;
    bool found = !ble_store_read_our_sec(&key, &value) && value.ltk_present;
    mbedtls_platform_zeroize(&value, sizeof(value));
    return found;
}

static bool live_bond_ready(bool connected, const struct ble_gap_conn_desc *desc)
{
    const bool encrypted = connected && desc->sec_state.encrypted;
    const bool bonded = connected && desc->sec_state.bonded;
    const bool known = encrypted && bonded && stored_bond(&desc->peer_id_addr);
    return steadkey_ble_access_bond_ready(connected, encrypted, bonded, known);
}

static link *link_add(uint16_t handle)
{
    link *l = link_free();
    if (!l) return NULL;
    memset(l, 0, sizeof(*l));
    l->active = true;
    l->handle = handle;
#if STEADKEY_BOARD_RADIO_SWITCH
    generation = (generation + 1) & UINT32_C(0x7fffffff);
    if (!generation) generation = 1;
    l->generation = generation;
#else
    l->generation = ++generation;
#endif
    struct ble_gap_conn_desc desc;
    l->known_bond = !ble_gap_conn_find(handle, &desc) && stored_bond(&desc.peer_id_addr);
    l->connect_until = steadkey_ble_access_initial_link_deadline(&access_window, esp_timer_get_time());
    return l;
}

static void link_remove(link *l)
{
    bool keyboard_active = l->keyboard_subscribed;
    steadkey_private_disconnect(STEADKEY_PRIVATE_CARRIER_BLE, l->handle, l->generation);
    l->active = false;
    l->handle = NO_CONNECTION;
    l->authenticated = l->mac_relay_ready = l->fido_subscribed = l->fido_version_selected =
        l->keyboard_subscribed = false;
    memset(l->peer_id, 0, sizeof(l->peer_id));
    steadkey_ble_clear_request(&l->rx);
    if (executing_link == (int)(l - links)) executing_link = -1;
    if (keyboard_active) keyboard_disconnected = true;
}

static void mark_encrypted_bond(link *l, const struct ble_gap_conn_desc *desc)
{
    // A different, already bonded host may reconnect during the pairing window.
    if (!l->known_bond && steadkey_ble_access_close_pairing(&access_window)) {
        pairing_succeeded = true;
        refresh_advertising();
    }
    l->known_bond = true;
    l->authenticated = true;
    l->connect_until = 0;
    l->peer_id[0] = desc->peer_id_addr.type & 1;
    memcpy(l->peer_id + 1, desc->peer_id_addr.val, sizeof(desc->peer_id_addr.val));
}

static int bond_count(void)
{
    int local = 0, peer = 0;
    ble_store_util_count(BLE_STORE_OBJ_TYPE_OUR_SEC, &local);
    ble_store_util_count(BLE_STORE_OBJ_TYPE_PEER_SEC, &peer);
    return local > peer ? local : peer;
}

// Caller holds lock. An encryption event can arrive before the connect callback.
static link *link_track(uint16_t handle)
{
    link *l = link_at(handle);
    if (l) return l;
    int limit = steadkey_ble_access_management_open(&access_window) ? MAX_LINKS : MAX_HOST_LINKS;
    if (link_count() >= limit) return NULL;
    if (steadkey_ble_access_management_open(&access_window) || steadkey_ble_access_pairing_open(&access_window, esp_timer_get_time()) || bond_count() > 0)
        return link_add(handle);
    return NULL;
}

int protection_bonds_count(void)
{
#if STEADKEY_BOARD_RADIO_SWITCH
    if (!atomic_load(&radio_host_live)) return 0;
#endif
    return bond_count();
}
int protection_bonds_capacity(void) { return CONFIG_BT_NIMBLE_MAX_BONDS; }

int protection_bonds_list(uint8_t *out, int max)
{
    ble_addr_t peers[CONFIG_BT_NIMBLE_MAX_BONDS];
    if (max > CONFIG_BT_NIMBLE_MAX_BONDS) max = CONFIG_BT_NIMBLE_MAX_BONDS;
    if (max <= 0) return 0;
    int count = 0;
    if (ble_store_util_bonded_peers(peers, &count, max) || count <= 0) return 0;
    if (count > max) count = max;
    for (int i = 0; i < count; i++) {
        out[i * 7] = peers[i].type & 1;
        memcpy(out + i * 7 + 1, peers[i].val, 6);
    }
    return count;
}

bool protection_bonds_delete(const uint8_t *id)
{
    ble_addr_t peer = {.type = id[0] & 1};
    memcpy(peer.val, id + 1, 6);
    xSemaphoreTake(lock, portMAX_DELAY);
    for (int i = 0; i < MAX_LINKS; i++) {
        if (links[i].active && !memcmp(links[i].peer_id, id, sizeof(links[i].peer_id))) {
            ble_gap_terminate(links[i].handle, BLE_ERR_REM_USER_CONN_TERM);
        }
    }
    xSemaphoreGive(lock);
    bool deleted = ble_store_util_delete_peer(&peer) == 0;
    if (deleted) refresh_advertising();
    return deleted;
}

steadkey_result protection_bonds_reset(bool erase_root, bool preserve_bonds)
{
#if STEADKEY_BOARD_RADIO_SWITCH
    if (!atomic_load(&radio_host_live)) {
        if (!preserve_bonds && !(erase_root && root_service_is_software()) &&
            nvs_flash_erase() != ESP_OK) return STEADKEY_ERR_IO_FAILURE;
        return protection_bonds_prepare_reset(preserve_bonds, erase_root);
    }
#endif
    if (!preserve_bonds && ble_store_clear() != 0) return STEADKEY_ERR_IO_FAILURE;
    steadkey_result result = protection_bonds_prepare_reset(preserve_bonds, erase_root);
    if (result != STEADKEY_OK) ESP_LOGE(tag, "Reset bond preparation failed: %ld", (long)result);
    return result;
}

static void advertise(struct ble_npl_event *event)
{
    (void)event;
#if STEADKEY_BOARD_RADIO_SWITCH
    if (!atomic_load(&radio_host_live)) return;
#endif
    int64_t now = esp_timer_get_time();
    xSemaphoreTake(lock, portMAX_DELAY);
    int64_t pair_until = access_window.pairing_until;
    bool pairing = pair_until > now;
    bool management = steadkey_ble_access_management_open(&access_window);
    int connected = link_count();
    bool host_ready = synced;
    int64_t fast_until = fast_advertising_until;
    bool can_advertise = connected < (management ? MAX_LINKS : MAX_HOST_LINKS);
    char name[sizeof(device_name)];
    memcpy(name, device_name, sizeof(name));
    xSemaphoreGive(lock);
    if (!host_ready) return;
    ble_npl_callout_stop(&advertising_timer);
    if (ble_gap_adv_active()) {
        int rc = ble_gap_adv_stop();
        // NimBLE requires advertise-start to run in a separate host event.
        if (!rc || rc == BLE_HS_EALREADY) refresh_advertising();
        else ble_npl_callout_reset(&advertising_timer, ble_npl_time_ms_to_ticks32(250));
        return;
    }
    if (!can_advertise) return;
    bool discoverable = pairing || management;
    if (!discoverable) {
        ble_addr_t peers[CONFIG_BT_NIMBLE_MAX_BONDS];
        int count = 0;
        int rc = ble_store_util_bonded_peers(peers, &count, CONFIG_BT_NIMBLE_MAX_BONDS);
        if (!rc && !count) return;
        if (!rc) {
            int waiting = 0;
            for (int i = 0; i < count; i++) {
                peers[i].type &= 1;
                struct ble_gap_conn_desc desc;
                if (ble_gap_conn_find_by_addr(&peers[i], &desc)) peers[waiting++] = peers[i];
            }
            if (!waiting) return;
            rc = ble_gap_wl_set(peers, waiting);
        }
        if (rc) {
            ESP_LOGW(tag, "Could not advertise for bonded peers: %d", rc);
            ble_npl_callout_reset(&advertising_timer, ble_npl_time_ms_to_ticks32(2000));
            return;
        }
    }
    struct ble_hs_adv_fields fields = {
        .flags = BLE_HS_ADV_F_BREDR_UNSUP | (discoverable ? BLE_HS_ADV_F_DISC_GEN : 0),
        .uuids16 = advertised_services, .num_uuids16 = management ? 1 : 2, .uuids16_is_complete = !management,
        .uuids128 = &service_uuid, .num_uuids128 = 1, .uuids128_is_complete = 1,
        .appearance = 0x03c1, .appearance_is_present = !management,
    };
    // Keep the legacy Windows discovery hint in both discoverable windows.
    // Only the physical pairing window authorizes a new bond.
    const uint8_t fido_service_data[] = {0xfd, 0xff, discoverable ? FIDO_PAIRING_MODE : 0};
    struct ble_hs_adv_fields scan_response = {
        .name = (const uint8_t *)name, .name_len = strlen(name), .name_is_complete = 1,
        .svc_data_uuid16 = fido_service_data, .svc_data_uuid16_len = sizeof(fido_service_data),
    };
    bool fast = now < fast_until;
    // Exact Apple accessory intervals in 0.625 ms units: 20, 152.5, 318.75 ms.
    uint16_t interval = fast ? 32 : discoverable ? 244 : 510;
    struct ble_gap_adv_params params = {
        .conn_mode = BLE_GAP_CONN_MODE_UND,
        .disc_mode = discoverable ? BLE_GAP_DISC_MODE_GEN : BLE_GAP_DISC_MODE_NON,
        .filter_policy = discoverable ? BLE_HCI_ADV_FILT_NONE : BLE_HCI_ADV_FILT_CONN,
        .itvl_min = interval,
        .itvl_max = interval,
    };
    int rc = ble_gap_adv_set_fields(&fields);
    if (!rc) rc = ble_gap_adv_rsp_set_fields(&scan_response);
    if (!rc) rc = ble_gap_adv_start(address_type, NULL, BLE_HS_FOREVER, &params, gap_event, NULL);
    if (!rc) {
        ESP_LOGI(tag, "Advertising started (%s, %s)", management ? "management window" :
                 pairing ? "pairing window" : "bonded peers", fast ? "fast" : "idle");
        int64_t next = fast ? fast_until : INT64_MAX;
        if (pairing && !management && pair_until < next) next = pair_until;
        if (next != INT64_MAX) {
            uint32_t delay = (next - now + 999) / 1000;
            ble_npl_callout_reset(&advertising_timer, ble_npl_time_ms_to_ticks32(delay));
        }
    } else if (rc != BLE_HS_EALREADY) {
        ESP_LOGW(tag, "Advertising failed: %d", rc);
        ble_npl_callout_reset(&advertising_timer, ble_npl_time_ms_to_ticks32(2000));
    }
}

static void request_link_parameters(const struct ble_gap_conn_desc *desc)
{
    // Request once. The central can keep its own parameters. A peripheral may
    // skip idle connection events and can still attend the next event for data.
    const struct ble_gap_upd_params params = {
        .itvl_min = 24, .itvl_max = 36, .latency = 4, .supervision_timeout = 600,
    };
    /* Keep a responsive interval selected by the central. Starting another
     * LL procedure here delays the first GATT exchange on some hosts. */
    if (desc->conn_itvl >= 12 && desc->conn_itvl <= params.itvl_max) return;
#if STEADKEY_BLE_CREDIT_TRACE
    ESP_LOGI(tag, "BLE parameter request: current interval %u latency %u; requested %u-%u latency %u",
             desc->conn_itvl, desc->conn_latency, params.itvl_min, params.itvl_max, params.latency);
#endif
    int rc = ble_gap_update_params(desc->conn_handle, &params);
    if (rc && rc != BLE_HS_EALREADY && rc != BLE_HS_ENOTCONN) {
        ESP_LOGI(tag, "Could not request BLE connection parameters: %d", rc);
    }
}

static void request_link_data_length(uint16_t handle)
{
    /* ATT MTU 247 does not set the Link Layer packet length. At 251
     * octets a full notification plus ATT/L2CAP headers fits one LL PDU.
     * This negotiation is optional and never gates the authenticated link. */
    int rc = ble_gap_set_data_len(handle, 251, 2120);
    if (rc && rc != BLE_HS_ENOTCONN) {
        ESP_LOGD(tag, "BLE data length request not accepted: %d", rc);
    }
}

static void check_link_security(struct ble_npl_event *event)
{
    (void)event;
#if STEADKEY_BOARD_RADIO_SWITCH
    if (!atomic_load(&radio_host_live)) return;
#endif
    int64_t now = esp_timer_get_time();
    int64_t next = INT64_MAX;
    uint16_t stalled[MAX_LINKS];
    size_t count = 0;
    xSemaphoreTake(lock, portMAX_DELAY);
    for (size_t i = 0; i < MAX_LINKS; i++) {
        link *l = &links[i];
        if (!l->active) continue;
        if (steadkey_ble_access_expire_link(&l->connect_until, now)) {
            stalled[count++] = l->handle;
        } else if (l->connect_until && l->connect_until < next) {
            next = l->connect_until;
        }
    }
    xSemaphoreGive(lock);
    for (size_t i = 0; i < count; i++) {
        ESP_LOGW(tag, "BLE security timed out for handle %u", stalled[i]);
        ble_gap_terminate(stalled[i], BLE_ERR_REM_USER_CONN_TERM);
    }
    if (next == INT64_MAX) ble_npl_callout_stop(&security_timer);
    else ble_npl_callout_reset(&security_timer, ble_npl_time_ms_to_ticks32((next - now + 999) / 1000));
}

static int gap_event(struct ble_gap_event *event, void *arg)
{
    (void)arg;
    switch (event->type) {
        case BLE_GAP_EVENT_CONNECT: {
            uint16_t handle = event->connect.conn_handle;
            int status = event->connect.status;
            struct ble_gap_conn_desc desc;
            bool connected = !ble_gap_conn_find(handle, &desc);
            // NimBLE reports the LE Read Remote Features result in this event.
            // A peer may reject that procedure while its BLE link stays up.
            if (!status || (status == BLE_ERR_UNSUPP_REM_FEATURE && connected)) {
                xSemaphoreTake(lock, portMAX_DELAY);
                bool discoverable = steadkey_ble_access_management_open(&access_window);
                link *l = link_track(handle);
                if (l && live_bond_ready(connected, &desc))
                    mark_encrypted_bond(l, &desc);
                bool secure = l && l->authenticated;
                xSemaphoreGive(lock);
                if (secure) request_link_data_length(handle);
                refresh_advertising();
                if (l) {
                    if (status) ESP_LOGI(tag, "Peer declined LE Read Remote Features; keeping handle %u", handle);
                    ESP_LOGI(tag, "BLE connected: handle %u%s, known bond %d", handle,
                             discoverable ? ", management window" : "", l->known_bond);
                    if (!secure && bond_storage_ready) {
                        int rc = ble_gap_security_initiate(handle);
                        if (rc && rc != BLE_HS_EALREADY)
                            ESP_LOGW(tag, "Could not request BLE security for handle %u: %d", handle, rc);
                    }
                    check_link_security(NULL);
                } else {
                    ESP_LOGW(tag, "BLE connect rejected: no free link");
                    ble_gap_terminate(handle, BLE_ERR_REM_USER_CONN_TERM);
                }
            } else {
                ESP_LOGW(tag, "BLE connect failed: %d", status);
                refresh_advertising();
            }
            break;
        }
        case BLE_GAP_EVENT_DISCONNECT: {
            uint16_t handle = event->disconnect.conn.conn_handle;
            int reason = event->disconnect.reason;
            xSemaphoreTake(lock, portMAX_DELAY);
            link *l = link_at(handle);
            if (l && l->authenticated) fast_advertising_until = esp_timer_get_time() + fast_advertising_us;
            if (l) link_remove(l);
            if (access_window.compare_connection == handle) {
                note_compare_ended(access_window.compare_accepted ? 0 : access_window.compare_started, esp_timer_get_time());
                steadkey_ble_access_clear_compare(&access_window);
            }
            xSemaphoreGive(lock);
            if (worker) xTaskNotifyGive(worker);
            ESP_LOGI(tag, "BLE disconnected: handle %u reason 0x%x", handle, reason);
            check_link_security(NULL);
            refresh_advertising();
            break;
        }
        case BLE_GAP_EVENT_SUBSCRIBE: {
            xSemaphoreTake(lock, portMAX_DELAY);
            link *l = link_at(event->subscribe.conn_handle);
            if (!l && event->subscribe.cur_notify) l = link_track(event->subscribe.conn_handle);
            if (l && event->subscribe.attr_handle == response_handle) {
                l->mac_relay_subscribed = event->subscribe.cur_notify;
                if (!l->mac_relay_subscribed) {
                    l->mac_relay_ready = false;
                    steadkey_private_disconnect(STEADKEY_PRIVATE_CARRIER_BLE, l->handle, l->generation);
                    if (!l->rx.fido_command) steadkey_ble_invalidate_rx(&l->rx, executing_link == l - links);
                }
            }
            if (l && event->subscribe.attr_handle == fido_handle) {
                l->fido_subscribed = event->subscribe.cur_notify;
                ESP_LOGI(tag, "FIDO status notifications %s on handle %u",
                         l->fido_subscribed ? "enabled" : "disabled", l->handle);
                if (!l->fido_subscribed && l->rx.fido_command) {
                    steadkey_ble_invalidate_rx(&l->rx, executing_link == l - links);
                }
            }
            if (l && event->subscribe.attr_handle == keyboard_report_handle) {
                l->keyboard_subscribed = event->subscribe.cur_notify;
            }
            xSemaphoreGive(lock);
            if (worker) xTaskNotifyGive(worker);
            break;
        }
        case BLE_GAP_EVENT_PASSKEY_ACTION: {
            uint16_t handle = event->passkey.conn_handle;
            bool capacity = bond_count() < CONFIG_BT_NIMBLE_MAX_BONDS;
            xSemaphoreTake(lock, portMAX_DELAY);
            link *l = link_at(handle);
            const bool allow = steadkey_ble_access_request_compare(&access_window, handle, esp_timer_get_time(),
                bond_storage_ready, capacity, l != NULL, event->passkey.params.action == BLE_SM_IOACT_NUMCMP);
            xSemaphoreGive(lock);
            if (allow) {
                ESP_LOGI(tag, "Pairing code %06" PRIu32 " — compare with the computer, then short-press BOOT",
                         event->passkey.params.numcmp);
                if (worker) xTaskNotifyGive(worker);
            } else {
                ble_gap_terminate(handle, BLE_ERR_REM_USER_CONN_TERM);
            }
            break;
        }
        case BLE_GAP_EVENT_ENC_CHANGE: {
            struct ble_gap_conn_desc desc = {0};
            uint16_t handle = event->enc_change.conn_handle;
            // An earlier SMP procedure can time out after encryption has
            // already been restored. Check the live link before closing it.
            const bool connected = ble_gap_conn_find(handle, &desc) == 0;
            bool secure = live_bond_ready(connected, &desc);
            ESP_LOGI(tag, "ENC change handle %u status %d encrypted %d authenticated %d bonded %d",
                     handle, event->enc_change.status, desc.sec_state.encrypted,
                     desc.sec_state.authenticated, desc.sec_state.bonded);
            xSemaphoreTake(lock, portMAX_DELAY);
            link *l = secure ? link_track(handle) : link_at(handle);
            bool pairing_window = steadkey_ble_access_pairing_open(&access_window, esp_timer_get_time());
            bool newly_secure = secure && l && !l->authenticated;
            bool check_parameters = secure && l && !l->parameters_checked && !event->enc_change.status;
            if (l) {
                if (secure) {
                    mark_encrypted_bond(l, &desc);
                    if (check_parameters) l->parameters_checked = true;
                }
                else {
                    l->authenticated = false;
                    l->mac_relay_ready = false;
                    steadkey_private_disconnect(STEADKEY_PRIVATE_CARRIER_BLE, l->handle, l->generation);
                    steadkey_ble_access_restart_link_deadline(&l->connect_until, esp_timer_get_time());
                    steadkey_ble_invalidate_rx(&l->rx, executing_link == l - links);
                }
            }
            if (access_window.compare_connection == handle)
                note_compare_ended(access_window.compare_accepted ? 0 : access_window.compare_started, esp_timer_get_time());
            if (steadkey_ble_access_complete_compare(&access_window, handle, secure)) pairing_succeeded = true;
            xSemaphoreGive(lock);
            if (worker) xTaskNotifyGive(worker);
            check_link_security(NULL);
            if (secure) {
                if (check_parameters) request_link_parameters(&desc);
                if (newly_secure) request_link_data_length(handle);
            }
            // During a physical pairing window the peer can start a new SMP
            // exchange after a missing key. Keep the handshake deadline in force.
            if (!secure && steadkey_ble_access_close_insecure_link(pairing_window, desc.sec_state.encrypted,
                    event->enc_change.status != 0,
                    event->enc_change.status == BLE_HS_HCI_ERR(BLE_ERR_PINKEY_MISSING))) {
                ble_gap_terminate(handle, BLE_ERR_REM_USER_CONN_TERM);
            }
            if (event->enc_change.status && secure)
                ESP_LOGI(tag, "Kept encrypted link after SMP event %d", event->enc_change.status);
            break;
        }
        case BLE_GAP_EVENT_REPEAT_PAIRING: {
            uint16_t handle = event->repeat_pairing.conn_handle;
            struct ble_gap_conn_desc desc;
            if (ble_gap_conn_find(handle, &desc)) return BLE_GAP_REPEAT_PAIRING_IGNORE;
            xSemaphoreTake(lock, portMAX_DELAY);
            const bool window_open = steadkey_ble_access_may_retry_pairing(&access_window, esp_timer_get_time(),
                                                                          bond_storage_ready);
            link *l = window_open ? link_track(handle) : NULL;
            const bool allow = steadkey_ble_access_allow_bond_replacement(l != NULL, l && l->authenticated,
                desc.sec_state.encrypted, event->repeat_pairing.new_bonding, event->repeat_pairing.new_sc);
            xSemaphoreGive(lock);
            // The BOOT-opened window permits replacing only this peer's stale
            // bond.
            desc.peer_id_addr.type &= 1;
            if (allow && !ble_store_util_delete_peer(&desc.peer_id_addr)) {
                xSemaphoreTake(lock, portMAX_DELAY);
                l->known_bond = false;
                xSemaphoreGive(lock);
                ESP_LOGI(tag, "Replacing stale BLE bond for handle %u", handle);
                return BLE_GAP_REPEAT_PAIRING_RETRY;
            }
            return BLE_GAP_REPEAT_PAIRING_IGNORE;
        }
        case BLE_GAP_EVENT_ADV_COMPLETE:
            refresh_advertising();
            break;
        case BLE_GAP_EVENT_DATA_LEN_CHG: {
            uint16_t handle = event->data_len_chg.conn_handle;
#if CONFIG_STEADKEY_OBSERVABILITY
            ESP_LOGI(tag, "BLE data length: handle %u tx %u rx %u octets", handle,
                     event->data_len_chg.max_tx_octets, event->data_len_chg.max_rx_octets);
#endif
            /* Prefer a faster PHY after data-length exchange completes.
             * An unsupported/declined update leaves the current PHY usable. */
            xSemaphoreTake(lock, portMAX_DELAY);
            link *l = link_at(handle);
            bool try_phy = l && l->authenticated && !l->phy_requested &&
                           event->data_len_chg.max_tx_octets >= 251;
            if (try_phy) l->phy_requested = true;
            xSemaphoreGive(lock);
            if (try_phy) {
                int rc = ble_gap_set_prefered_le_phy(handle, BLE_GAP_LE_PHY_2M_MASK,
                                                   BLE_GAP_LE_PHY_2M_MASK, 0);
                if (rc) ESP_LOGD(tag, "BLE 2M PHY request not accepted: %d", rc);
            }
            break;
        }
#if CONFIG_STEADKEY_OBSERVABILITY
        case BLE_GAP_EVENT_PHY_UPDATE_COMPLETE:
            ESP_LOGI(tag, "BLE PHY update: handle %u status %d tx %u rx %u",
                     event->phy_updated.conn_handle, event->phy_updated.status,
                     event->phy_updated.tx_phy, event->phy_updated.rx_phy);
            break;
#endif
        case BLE_GAP_EVENT_CONN_UPDATE: {
            struct ble_gap_conn_desc desc;
            if (!event->conn_update.status && !ble_gap_conn_find(event->conn_update.conn_handle, &desc)) {
                ESP_LOGI(tag, "BLE parameters: handle %u interval %u (1.25 ms) latency %u timeout %u (10 ms)",
                         desc.conn_handle, desc.conn_itvl, desc.conn_latency, desc.supervision_timeout);
            }
            break;
        }
        default:
            break;
    }
    return 0;
}

static int write_request(uint16_t handle, struct os_mbuf *mbuf)
{
    uint8_t frame[PRIVATE_BLE_VALUE_LIMIT];
    uint16_t length;
    if (ble_hs_mbuf_to_flat(mbuf, frame, sizeof(frame), &length) || length < HEADER) {
        return BLE_ATT_ERR_INVALID_ATTR_VALUE_LEN;
    }
    xSemaphoreTake(lock, portMAX_DELAY);
    link *l = link_at(handle);
    int result = BLE_ATT_ERR_INSUFFICIENT_AUTHEN;
    if (l && steadkey_ble_access_private_ready(l->authenticated, l->mac_relay_ready)) {
        const steadkey_ble_frame_result rx = steadkey_ble_receive_private(&l->rx, frame, length,
            executing_link == l - links, esp_timer_get_time());
        result = rx == STEADKEY_OK ? 0 :
            rx == STEADKEY_ERR_BLE_PRIVATE_FRAME_BUSY ? BLE_ATT_ERR_INSUFFICIENT_RES : BLE_ATT_ERR_UNLIKELY;
    }
    xSemaphoreGive(lock);
    mbedtls_platform_zeroize(frame, length);
    if (!result) xTaskNotifyGive(worker);
    return result;
}

static int gatt_access(uint16_t handle, uint16_t attribute, struct ble_gatt_access_ctxt *access, void *arg)
{
    (void)attribute;
    (void)arg;
    if (!ble_uuid_cmp(access->chr->uuid, &request_uuid.u) && access->op == BLE_GATT_ACCESS_OP_WRITE_CHR) {
        return write_request(handle, access->om);
    }
    if (!ble_uuid_cmp(access->chr->uuid, &status_uuid.u) && access->op == BLE_GATT_ACCESS_OP_READ_CHR) {
        struct ble_gap_conn_desc desc;
        const bool connected = ble_gap_conn_find(handle, &desc) == 0;
        if (!live_bond_ready(connected, &desc)) return BLE_ATT_ERR_INSUFFICIENT_AUTHEN;
        // The Mac reads this after enabling local notifications. Security
        // can finish updating after ENC_CHANGE; use the live, encrypted
        // bond above rather than requiring another event or reconnect.
        xSemaphoreTake(lock, portMAX_DELAY);
        link *l = link_at(handle);
        uint8_t readiness = l && l->mac_relay_subscribed ? 1 : 0;
        bool newly_ready = readiness && !l->mac_relay_ready;
        if (readiness) {
            mark_encrypted_bond(l, &desc);
            l->mac_relay_ready = true;
        }
        xSemaphoreGive(lock);
        if (newly_ready) ESP_LOGI(tag, "Encrypted management GATT ready on handle %u", handle);
        return os_mbuf_append(access->om, &readiness, sizeof(readiness)) ?
               BLE_ATT_ERR_INSUFFICIENT_RES : 0;
    }
    return BLE_ATT_ERR_UNLIKELY;
}

static int fido_access(uint16_t handle, uint16_t attribute, struct ble_gatt_access_ctxt *access, void *arg)
{
    (void)attribute;
    (void)arg;
    const ble_uuid_t *uuid = access->chr->uuid;
    if (access->op == BLE_GATT_ACCESS_OP_READ_CHR) {
        const uint8_t limit[] = {BLE_VALUE_LIMIT >> 8, BLE_VALUE_LIMIT};
        const uint8_t version = FIDO_REVISION;
        bool read_length = !ble_uuid_cmp(uuid, &fido_length_uuid.u);
        ESP_LOGI(tag, "FIDO %s read on handle %u", read_length ? "control point length" : "revision", handle);
        int rc = read_length ? os_mbuf_append(access->om, limit, sizeof(limit)) :
                 os_mbuf_append(access->om, &version, sizeof(version));
        return rc ? BLE_ATT_ERR_INSUFFICIENT_RES : 0;
    }
    uint8_t frame[BLE_VALUE_LIMIT];
    uint16_t length;
    if (ble_hs_mbuf_to_flat(access->om, frame, sizeof(frame), &length) || !length) {
        return BLE_ATT_ERR_INVALID_ATTR_VALUE_LEN;
    }
    int result = 0;
    uint8_t error = 0;
    xSemaphoreTake(lock, portMAX_DELAY);
    link *l = link_at(handle);
    if (!l || !l->authenticated) {
        result = BLE_ATT_ERR_INSUFFICIENT_AUTHEN;
    } else if (!ble_uuid_cmp(uuid, &fido_revision_uuid.u)) {
        if (length == 1 && frame[0] == FIDO_REVISION) l->fido_version_selected = true;
        else result = BLE_ATT_ERR_UNLIKELY;
    } else if (!steadkey_ble_access_fido_write_ready(l->fido_subscribed, l->fido_version_selected)) {
        result = BLE_ATT_ERR_UNLIKELY;
    } else {
        error = steadkey_ble_receive_fido(&l->rx, frame, length, executing_link == l - links, esp_timer_get_time());
    }
    xSemaphoreGive(lock);
    mbedtls_platform_zeroize(frame, length);
    if (error) {
        uint8_t reply[] = {FIDO_ERROR, 0, 1, error};
        steadkey_ble_notify(handle, fido_handle, reply, sizeof(reply));
    }
    if (!result) xTaskNotifyGive(worker);
    return result;
}

static int device_information(uint16_t handle, uint16_t attribute, struct ble_gatt_access_ctxt *access, void *arg)
{
    (void)handle;
    (void)attribute;
    if (access->op != BLE_GATT_ACCESS_OP_READ_CHR) return BLE_ATT_ERR_UNLIKELY;
    const char *value = arg ? arg : esp_app_get_description()->version;
    return os_mbuf_append(access->om, value, strlen(value)) ? BLE_ATT_ERR_INSUFFICIENT_RES : 0;
}

static const struct ble_gatt_svc_def services[] = {
    {
        .type = BLE_GATT_SVC_TYPE_PRIMARY, .uuid = &service_uuid.u,
        .characteristics = (const struct ble_gatt_chr_def[]) {
            {.uuid = &request_uuid.u, .access_cb = gatt_access,
             .flags = BLE_GATT_CHR_F_WRITE | BLE_GATT_CHR_F_WRITE_ENC},
            {.uuid = &response_uuid.u, .access_cb = gatt_access,
             .flags = BLE_GATT_CHR_F_NOTIFY, .val_handle = &response_handle},
            {.uuid = &status_uuid.u, .access_cb = gatt_access,
             .flags = BLE_GATT_CHR_F_READ | BLE_GATT_CHR_F_READ_ENC},
            {0}
        },
    },
    {
        .type = BLE_GATT_SVC_TYPE_PRIMARY, .uuid = &fido_uuid.u,
        .characteristics = (const struct ble_gatt_chr_def[]) {
            {.uuid = &fido_control_uuid.u, .access_cb = fido_access,
             .flags = BLE_GATT_CHR_F_WRITE | BLE_GATT_CHR_F_WRITE_ENC},
            {.uuid = &fido_status_uuid.u, .access_cb = fido_access,
             .flags = BLE_GATT_CHR_F_NOTIFY, .val_handle = &fido_handle},
            {.uuid = &fido_length_uuid.u, .access_cb = fido_access, .flags = BLE_GATT_CHR_F_READ},
            {.uuid = &fido_revision_uuid.u, .access_cb = fido_access,
             .flags = BLE_GATT_CHR_F_READ | BLE_GATT_CHR_F_WRITE | BLE_GATT_CHR_F_WRITE_ENC},
            {0}
        },
    },
    {
        .type = BLE_GATT_SVC_TYPE_PRIMARY, .uuid = BLE_UUID16_DECLARE(0x180a),
        .characteristics = (const struct ble_gatt_chr_def[]) {
            {.uuid = BLE_UUID16_DECLARE(0x2a29), .access_cb = device_information,
             .arg = "SteadKey", .flags = BLE_GATT_CHR_F_READ},
            {.uuid = BLE_UUID16_DECLARE(0x2a24), .access_cb = device_information,
             .arg = "ESP32-S3",
             .flags = BLE_GATT_CHR_F_READ},
            {.uuid = BLE_UUID16_DECLARE(0x2a26), .access_cb = device_information,
             .flags = BLE_GATT_CHR_F_READ},
            {0}
        },
    },
    {0}
};

typedef struct {
    uint32_t bytes, frames, backpressure;
    int64_t send_us;
} ble_tx_observation;

void ble_platform_delay_ms(uint32_t ms)
{
    vTaskDelay(ms <= 1 ? 1 : pdMS_TO_TICKS(ms));
}

uint16_t ble_platform_attribute_handle(bool fido)
{
    return fido ? fido_handle : response_handle;
}

static bool send_message_observed(request_context *request, uint8_t type, const uint8_t *data,
                                  size_t size, ble_tx_observation *observation)
{
    const uint16_t mtu = steadkey_ble_mtu(request->connection);
    const bool fido = request->fido_command != 0;
    steadkey_ble_tx tx = {0};
    const int64_t started = observation ? esp_timer_get_time() : 0;
    do {
        const size_t offset = tx.offset;
        uint8_t frame[PRIVATE_BLE_VALUE_LIMIT];
        const size_t frame_size = steadkey_ble_next_frame(&tx, mtu, request->fido_command,
                                                         type, request->id, data, size, frame);
        if (!frame_size) return false;
        uint32_t backpressure = 0;
        const bool ok = steadkey_ble_send_frame(request->connection, request->generation, fido,
                                               frame, frame_size, type != KEEPALIVE,
                                               observation ? &backpressure : NULL);
        mbedtls_platform_zeroize(frame, frame_size);
        if (observation) observation->backpressure += backpressure;
        if (!ok) {
            if (observation) observation->send_us += esp_timer_get_time() - started;
            return false;
        }
        if (observation) {
            observation->frames++;
            observation->bytes += tx.offset - offset;
        }
    } while (tx.offset < size);
    if (observation) observation->send_us += esp_timer_get_time() - started;
    return true;
}

#if STEADKEY_BOARD_RADIO_SWITCH
static bool send_message(request_context *request, uint8_t type, const uint8_t *data, size_t size)
{
    return send_message_observed(request, type, data, size, NULL);
}
#endif

bool ble_platform_pairing_open(int64_t now)
{
    xSemaphoreTake(lock, portMAX_DELAY);
    bool open = steadkey_ble_access_pairing_open(&access_window, now);
    xSemaphoreGive(lock);
    return open;
}

bool ble_platform_management_open(void)
{
    xSemaphoreTake(lock, portMAX_DELAY);
    bool open = steadkey_ble_access_management_open(&access_window);
    xSemaphoreGive(lock);
    return open;
}

int64_t ble_platform_management_until(void)
{
    xSemaphoreTake(lock, portMAX_DELAY);
    const int64_t until = access_window.management_until;
    xSemaphoreGive(lock);
    return until;
}

bool ble_platform_accept_compare(uint16_t connection, int64_t started, int64_t now)
{
    xSemaphoreTake(lock, portMAX_DELAY);
    const bool accepted = steadkey_ble_access_accept_compare(&access_window, connection, started, now);
    xSemaphoreGive(lock);
    return accepted;
}

bool ble_platform_expire_pairing(int64_t now)
{
    xSemaphoreTake(lock, portMAX_DELAY);
    const int64_t started = access_window.compare_accepted ? 0 : access_window.compare_started;
    const int64_t until = access_window.pairing_until;
    const bool expired = steadkey_ble_access_expire_pairing(&access_window, now);
    if (expired) note_compare_ended(started, until);
    xSemaphoreGive(lock);
    return expired;
}

void ble_platform_open_pairing(int64_t now)
{
    xSemaphoreTake(lock, portMAX_DELAY);
    steadkey_ble_access_open_pairing(&access_window, now);
    fast_advertising_until = now + fast_advertising_us;
    xSemaphoreGive(lock);
}

bool ble_platform_close_management(void)
{
    xSemaphoreTake(lock, portMAX_DELAY);
    const bool closed = steadkey_ble_access_close_management(&access_window);
    xSemaphoreGive(lock);
    return closed;
}

size_t ble_platform_link_capacity(void) { return MAX_LINKS; }

size_t ble_platform_active_links(steadkey_ble_link_info *out, size_t capacity)
{
    size_t count = 0;
    if (!out || !capacity) return 0;
    xSemaphoreTake(lock, portMAX_DELAY);
    for (size_t i = 0; i < MAX_LINKS && count < capacity; i++) {
        if (!links[i].active) continue;
        out[count++] = (steadkey_ble_link_info){
            .connection = links[i].handle,
            .generation = links[i].generation,
            .authenticated = links[i].authenticated,
            .fido_subscribed = links[i].fido_subscribed,
            .mac_relay_ready = links[i].mac_relay_ready,
        };
    }
    xSemaphoreGive(lock);
    return count;
}

void ble_platform_set_touch_waiting(bool waiting) { board_radio_set_touch_waiting(waiting); }
void ble_platform_touch_pause(void) { ulTaskNotifyTake(pdTRUE, pdMS_TO_TICKS(10)); }

static void open_management_window(void)
{
    int64_t now = esp_timer_get_time();
    xSemaphoreTake(lock, portMAX_DELAY);
    steadkey_ble_access_open_management(&access_window, now);
    fast_advertising_until = now + fast_advertising_us;
    xSemaphoreGive(lock);
    refresh_advertising();
}

steadkey_ble_input_snapshot ble_platform_take_input_events(void)
{
    steadkey_ble_input_snapshot events = {.radio_live = true, .bond_ready = bond_storage_ready};
    xSemaphoreTake(lock, portMAX_DELAY);
#if STEADKEY_BOARD_RADIO_SWITCH
    events.radio_switch = true;
    events.radio_live = atomic_load(&radio_host_live);
#endif
    link *keyboard = NULL;
    for (int i = 0; i < MAX_LINKS; i++) {
        link *l = &links[i];
        if (steadkey_ble_auth_keyboard_peer(l->active, l->authenticated, l->keyboard_subscribed, l->peer_id)) {
            keyboard = l;
        }
    }
    events.keyboard_connection = keyboard ? keyboard->handle : UINT16_MAX;
    events.compare_connection = access_window.compare_accepted ? UINT16_MAX : access_window.compare_connection;
    events.compare_started = access_window.compare_accepted ? 0 : access_window.compare_started;
    events.compare_until = access_window.pairing_until;
    events.input_through = esp_timer_get_time();
    events.compare_ended_request = compare_ended_request;
    events.compare_ended_at = compare_ended_at;
    compare_ended_request = compare_ended_at = 0;
    events.pairing_succeeded = pairing_succeeded;
    pairing_succeeded = false;
    events.keyboard_disconnected = keyboard_disconnected;
    keyboard_disconnected = false;
    xSemaphoreGive(lock);
    return events;
}

void ble_platform_open_management(void) { open_management_window(); }

void ble_platform_request_radio(void)
{
#if STEADKEY_BOARD_RADIO_SWITCH
    radio_toggle_requested = true;
#endif
}

void ble_platform_wake_radio_worker(void)
{
#if STEADKEY_BOARD_RADIO_SWITCH
    if (radio_toggle_requested) xTaskNotifyGive(worker);
#endif
}

void ble_platform_refresh_discovery(void) { refresh_advertising(); }

void ble_platform_reject_compare(uint16_t connection, int64_t started)
{
    xSemaphoreTake(lock, portMAX_DELAY);
    const bool current = access_window.compare_connection == connection &&
                         access_window.compare_started == started && !access_window.compare_accepted;
    if (current) steadkey_ble_access_clear_compare(&access_window);
    xSemaphoreGive(lock);
    if (current) ble_gap_terminate(connection, BLE_ERR_REM_USER_CONN_TERM);
}

void ble_platform_accept_pairing(uint16_t connection)
{
    struct ble_sm_io io = {.action = BLE_SM_IOACT_NUMCMP, .numcmp_accept = 1};
    if (ble_sm_inject_io(connection, &io))
        ble_gap_terminate(connection, BLE_ERR_REM_USER_CONN_TERM);
}

void ble_platform_report_press(button_gesture gesture)
{
    if (gesture == BUTTON_CLICK_1) ESP_LOGI(tag, "BOOT short press");
    else if (gesture == BUTTON_HOLD_REACHED) ESP_LOGI(tag, "BOOT long press");
}

bool ble_platform_link_live(uint16_t connection, uint32_t generation, bool fido, bool allow_cancelled)
{
    xSemaphoreTake(lock, portMAX_DELAY);
    link *l = link_at(connection);
    const bool active = l && l->generation == generation && l->authenticated &&
                        (fido ? l->fido_subscribed : l->mac_relay_ready) &&
                        (allow_cancelled || !l->rx.cancelled);
    xSemaphoreGive(lock);
    return active;
}

bool ble_platform_send_message(uint16_t connection, uint32_t generation, uint8_t fido_command,
                               uint8_t type, uint32_t id, const uint8_t *data, size_t size,
                               bool observe, uint32_t *tx_bytes, uint32_t *tx_frames,
                               uint32_t *tx_backpressure, int64_t *tx_us)
{
    request_context req = {
        .connection = connection,
        .generation = generation,
        .id = id,
        .fido_command = fido_command,
    };
    ble_tx_observation obs = {0};
    const bool ok = send_message_observed(&req, type, data, size, observe ? &obs : NULL);
    if (observe) {
        if (tx_bytes) *tx_bytes += obs.bytes;
        if (tx_frames) *tx_frames += obs.frames;
        if (tx_backpressure) *tx_backpressure += obs.backpressure;
        if (tx_us) *tx_us += obs.send_us;
    }
    return ok;
}

void ble_platform_send_fido_error(uint16_t connection, uint8_t error_code)
{
    const uint8_t error[] = {FIDO_ERROR, 0, 1, error_code};
    (void)steadkey_ble_notify(connection, fido_handle, error, sizeof(error));
}

void ble_platform_trace_bulk_tx(uint16_t connection, const char *operation, size_t result, size_t capacity)
{
#if STEADKEY_BLE_CREDIT_TRACE
    (void)operation;
    (void)result;
    (void)capacity;
    unsigned active = 0, encrypted_links = 0, hid_subscribers = 0;
    bool same_hid = false, same_fido = false;
    xSemaphoreTake(lock, portMAX_DELAY);
    for (unsigned i = 0; i < MAX_LINKS; ++i) {
        const link *current = &links[i];
        if (!current->active) continue;
        active++;
        encrypted_links += current->authenticated;
        hid_subscribers += current->keyboard_subscribed;
        if (current->handle == connection) {
            same_hid = current->keyboard_subscribed;
            same_fido = current->fido_subscribed;
        }
    }
    xSemaphoreGive(lock);
    ESP_LOGI(tag, "BLE links at bulk reply: active %u encrypted %u HID subscribers %u "
             "HID on same link %u FIDO on same link %u", active, encrypted_links,
             hid_subscribers, same_hid, same_fido);
    steadkey_ble_credit_trace_begin(connection);
#else
    (void)connection; (void)operation; (void)result; (void)capacity;
#endif
}

void ble_platform_trace_bulk_finish(void)
{
#if STEADKEY_BLE_CREDIT_TRACE
    steadkey_ble_credit_trace_finish();
#endif
}

void ble_platform_log_bulk_tx(uint16_t connection, uint16_t mtu, uint32_t bytes,
                              uint32_t frames, uint32_t backpressure, int64_t send_us)
{
#if CONFIG_STEADKEY_OBSERVABILITY
    struct ble_gap_conn_desc desc;
    uint16_t interval = ble_gap_conn_find(connection, &desc) == 0 ? desc.conn_itvl : 0;
    ESP_LOGI(tag, "BLE relay TX: %" PRIu32 " bytes, %" PRIu32 " frames, "
             "%" PRIu32 " queue-full, %" PRIi64 " us, interval %u (1.25 ms), MTU %u",
             bytes, frames, backpressure, send_us, interval, mtu);
#else
    (void)connection; (void)mtu; (void)bytes; (void)frames; (void)backpressure; (void)send_us;
#endif
}

void ble_platform_sync_device_name(const char *name)
{
#if !CONFIG_STEADKEY_BLE_REGRESSION
    if (!name) return;
    bool changed = false;
    xSemaphoreTake(lock, portMAX_DELAY);
    if (strcmp(device_name, name)) {
        memcpy(device_name, name, sizeof(device_name));
        changed = true;
    }
    xSemaphoreGive(lock);
    if (changed) {
        ble_svc_gap_device_name_set(device_name);
        refresh_advertising();
    }
#else
    (void)name;
#endif
}

#if STEADKEY_BOARD_RADIO_SWITCH
static void ble_service_without_gate(int64_t now, int64_t *next_keepalive)
{
    if (radio_toggle_requested) board_radio_cancel_touch();
    uint16_t timeout_handles[MAX_LINKS];
    size_t timeout_count = 0;
    request_context ping = {0};
    size_t ping_length = 0;
    request_context busy_keepalive = {0};
    bool send_keepalive = now >= *next_keepalive;
    xSemaphoreTake(lock, portMAX_DELAY);
    bool management_expired = steadkey_ble_access_expire_management(&access_window, now);
    for (int i = 0; i < MAX_LINKS; i++) {
        link *l = &links[i];
        if (!l->active) continue;
        const steadkey_ble_fragment_state expired = steadkey_ble_expire_fragment(&l->rx, now);
        if (expired != STEADKEY_BLE_FRAGMENT_LIVE) {
            if (expired == STEADKEY_BLE_FRAGMENT_EXPIRED_FIDO) timeout_handles[timeout_count++] = l->handle;
            continue;
        }
        const bool fido_ready = l->rx.fido_command && steadkey_ble_message_ready(&l->rx) &&
            steadkey_ble_access_fido_ready(l->authenticated, l->fido_subscribed);
        if (fido_ready && steadkey_ble_message_is_ping(&l->rx) && !ping.fido_command) {
            const steadkey_ble_message message = steadkey_ble_copy_message(&l->rx, input);
            ping_length = message.length;
            ping.connection = l->handle;
            ping.generation = l->generation;
            ping.fido_command = l->rx.fido_command;
            steadkey_ble_clear_request(&l->rx);
        } else if (send_keepalive && fido_ready && !busy_keepalive.fido_command) {
            busy_keepalive.connection = l->handle;
            busy_keepalive.generation = l->generation;
            busy_keepalive.fido_command = l->rx.fido_command;
        }
    }
    xSemaphoreGive(lock);
    for (size_t i = 0; i < timeout_count; i++) {
        ble_platform_send_fido_error(timeout_handles[i], STEADKEY_FIDO_TRANSPORT_ERR_MESSAGE_TIMEOUT);
    }
    if (management_expired) refresh_advertising();
    if (ping.fido_command) {
        send_message(&ping, RESPONSE, input, ping_length);
        mbedtls_platform_zeroize(input, ping_length);
    }
    if (busy_keepalive.fido_command) {
        const uint8_t processing = 1;
        send_message(&busy_keepalive, KEEPALIVE, &processing, 1);
        *next_keepalive = now + 200000;
    }
}
#endif

bool ble_platform_enter_application(void)
{
    return board_radio_enter_application();
}

void ble_platform_leave_application(void)
{
    board_radio_leave_application();
}

void ble_platform_service_busy(void)
{
#if STEADKEY_BOARD_RADIO_SWITCH
    static int64_t next_busy_keepalive;
    ble_service_without_gate(esp_timer_get_time(), &next_busy_keepalive);
#endif
}

void ble_platform_wait_activity(int64_t until_us)
{
    int64_t wait_us = 20000;
    if (until_us >= 0) {
        const int64_t remaining = until_us - esp_timer_get_time();
        if (remaining <= 0) return;
        if (remaining < wait_us) wait_us = remaining;
    }
    const TickType_t ticks = pdMS_TO_TICKS((wait_us + 999) / 1000);
    (void)ulTaskNotifyTake(pdTRUE, ticks ? ticks : 1);
}

void ble_platform_notify_input(void)
{
    if (worker) xTaskNotifyGive(worker);
}

bool ble_platform_take_radio_toggle(void)
{
#if STEADKEY_BOARD_RADIO_SWITCH
    if (!radio_toggle_requested) return false;
    radio_toggle_requested = false;
    return true;
#else
    return false;
#endif
}

void ble_platform_toggle_radio(void)
{
#if STEADKEY_BOARD_RADIO_SWITCH
    toggle_radio();
#endif
}

bool ble_platform_expire_management(int64_t now)
{
    xSemaphoreTake(lock, portMAX_DELAY);
    const bool expired = steadkey_ble_access_expire_management(&access_window, now);
    xSemaphoreGive(lock);
    if (expired) {
        ESP_LOGI(tag, "Management window timed out");
        refresh_advertising();
    }
    return expired;
}

bool ble_platform_take_rx(steadkey_ble_rx_request *out, uint8_t *buffer, size_t capacity,
                          uint16_t *timeout_handles, size_t *timeout_count, size_t max_timeouts)
{
    static int next_link;
    const int64_t now = esp_timer_get_time();
#if STEADKEY_BLE_CREDIT_TRACE
    steadkey_ble_credit_trace_poll();
#endif
    *timeout_count = 0;
    xSemaphoreTake(lock, portMAX_DELAY);
    int chosen = -1;
    for (int offset = 0; offset < MAX_LINKS; offset++) {
        int i = (next_link + offset) % MAX_LINKS;
        link *l = &links[i];
        if (!l->active) continue;
        const steadkey_ble_fragment_state expired = steadkey_ble_expire_fragment(&l->rx, now);
        if (expired != STEADKEY_BLE_FRAGMENT_LIVE) {
            if (expired == STEADKEY_BLE_FRAGMENT_EXPIRED_FIDO && *timeout_count < max_timeouts)
                timeout_handles[(*timeout_count)++] = l->handle;
            continue;
        }
        const bool admitted = l->rx.fido_command
            ? steadkey_ble_access_fido_ready(l->authenticated, l->fido_subscribed)
            : steadkey_ble_access_private_ready(l->authenticated, l->mac_relay_ready);
        if (chosen < 0 && admitted && steadkey_ble_message_ready(&l->rx)) {
            chosen = i;
        }
    }
    bool work = chosen >= 0 && capacity >= CTAP_LIMIT;
    if (work) {
        link *l = &links[chosen];
        executing_link = chosen;
        next_link = (chosen + 1) % MAX_LINKS;
        const steadkey_ble_message message = steadkey_ble_copy_message(&l->rx, buffer);
        *out = (steadkey_ble_rx_request){
            .connection = l->handle,
            .generation = l->generation,
            .id = message.request_id,
            .fido_command = message.fido_command,
            .mtu = steadkey_ble_mtu(l->handle),
            .length = message.length,
        };
        memcpy(out->peer_id, l->peer_id, sizeof(out->peer_id));
    }
    xSemaphoreGive(lock);
    return work;
}

void ble_platform_complete_rx(uint16_t connection, uint32_t generation)
{
    xSemaphoreTake(lock, portMAX_DELAY);
    if (executing_link >= 0 && executing_link < MAX_LINKS) {
        link *l = &links[executing_link];
        if (l->active && l->handle == connection && l->generation == generation) {
            steadkey_ble_clear_request(&l->rx);
        }
        executing_link = -1;
    }
    xSemaphoreGive(lock);
}

static void host_sync(void)
{
#if STEADKEY_BOARD_RADIO_SWITCH
    if (!atomic_load(&radio_host_live)) return;
#endif
#if CONFIG_STEADKEY_BLE_REGRESSION
    uint8_t test_address[6];
    if (esp_read_mac(test_address, ESP_MAC_BT) != ESP_OK) return;
    test_address[0] ^= 0x5a;
    test_address[5] |= 0xc0;
    if (ble_hs_id_set_rnd(test_address)) return;
#endif
    if (ble_hs_id_infer_auto(0, &address_type)) return;
#if CONFIG_STEADKEY_BLE_REGRESSION
    address_type = BLE_OWN_ADDR_RANDOM;
#endif
    xSemaphoreTake(lock, portMAX_DELAY);
    synced = true;
    fast_advertising_until = esp_timer_get_time() + fast_advertising_us;
    xSemaphoreGive(lock);
    refresh_advertising();
    ESP_LOGI(tag, "BLE host synchronized; stored bonds: %d", bond_count());
}

static void host_reset(int reason)
{
    ESP_LOGW(tag, "BLE host reset: %d", reason);
    ble_npl_callout_stop(&advertising_timer);
    ble_npl_callout_stop(&security_timer);
    xSemaphoreTake(lock, portMAX_DELAY);
    synced = false;
    for (int i = 0; i < MAX_LINKS; i++) {
        if (links[i].active) link_remove(&links[i]);
    }
    executing_link = -1;
    note_compare_ended(access_window.compare_accepted ? 0 : access_window.compare_started, esp_timer_get_time());
    steadkey_ble_access_clear_compare(&access_window);
    xSemaphoreGive(lock);
    if (worker) xTaskNotifyGive(worker);
}

static void host_task(void *arg)
{
    (void)arg;
    nimble_port_run();
#if STEADKEY_BOARD_RADIO_SWITCH
    xSemaphoreGive(radio_host_exit);
    vTaskSuspend(NULL); // The relay worker deletes this task before deinit.
#else
    nimble_port_freertos_deinit();
#endif
}

static esp_err_t relay_host_start(void)
{
    esp_err_t rc = nimble_port_init();
    if (rc != ESP_OK) return rc;
    /* Negotiate a larger ATT payload for the private service when accepted.
     * Standard FIDO framing is still limited to its original 244 bytes. */
    if (ble_att_set_preferred_mtu(PRIVATE_BLE_VALUE_LIMIT + 3))
        ESP_LOGW(tag, "BLE retained the default ATT MTU");
    ble_npl_event_init(&advertising_event, advertise, NULL);
    ble_npl_callout_init(&advertising_timer, nimble_port_get_dflt_eventq(), advertise, NULL);
    ble_npl_callout_init(&security_timer, nimble_port_get_dflt_eventq(), check_link_security, NULL);
    ble_hs_cfg.sync_cb = host_sync;
    ble_hs_cfg.reset_cb = host_reset;
    ble_hs_cfg.sm_io_cap = BLE_HS_IO_NO_INPUT_OUTPUT;
    ble_hs_cfg.sm_bonding = 1;
    ble_hs_cfg.sm_mitm = 0;
    ble_hs_cfg.sm_sc = 1;
    ble_hs_cfg.sm_our_key_dist = BLE_SM_PAIR_KEY_DIST_ENC | BLE_SM_PAIR_KEY_DIST_ID;
    ble_hs_cfg.sm_their_key_dist = BLE_SM_PAIR_KEY_DIST_ENC | BLE_SM_PAIR_KEY_DIST_ID;
    ble_store_config_init();
    write_bond = ble_hs_cfg.store_write_cb;
    delete_bond = ble_hs_cfg.store_delete_cb;
    if (!write_bond || !delete_bond) {
#if STEADKEY_BOARD_RADIO_SWITCH
        (void)nimble_port_deinit();
#endif
        return ESP_ERR_INVALID_STATE;
    }
    ble_hs_cfg.store_write_cb = locked_write_bond;
    ble_hs_cfg.store_delete_cb = locked_delete_bond;
    ble_svc_gap_init();
    ble_svc_gatt_init();
#if CONFIG_STEADKEY_BLE_REGRESSION
    memcpy(device_name, "SteadKey Regression", sizeof("SteadKey Regression"));
    ESP_LOGI(tag, "BLE regression identity");
#else
    memcpy(device_name, steadkey_config.name, sizeof(device_name));
#endif
    if (ble_svc_gap_device_name_set(device_name) || ble_gatts_count_cfg(services) ||
        ble_gatts_count_cfg(steadkey_keyboard_services) || ble_gatts_add_svcs(services) ||
        ble_gatts_add_svcs(steadkey_keyboard_services)) {
#if STEADKEY_BOARD_RADIO_SWITCH
        (void)nimble_port_deinit();
#endif
        return ESP_FAIL;
    }
#if STEADKEY_BOARD_RADIO_SWITCH
    atomic_store(&radio_host_live, true);
#endif
    rc = board_radio_host_enable(host_task, steadkey_app_ble_loop, &worker, RELAY_TASK_STACK);
#if STEADKEY_BOARD_RADIO_SWITCH
    if (rc != ESP_OK) {
        atomic_store(&radio_host_live, false);
        (void)nimble_port_deinit();
    }
#endif
    return rc;
}

#if STEADKEY_BOARD_RADIO_SWITCH
static bool relay_host_stop(void)
{
    atomic_store(&radio_host_live, false);
    if (nimble_port_stop() != 0) {
        atomic_store(&radio_host_live, true);
        refresh_advertising();
        return false;
    }
    if (xSemaphoreTake(radio_host_exit, pdMS_TO_TICKS(1000)) != pdTRUE) {
        radio_fault = true;
        return false;
    }
    board_radio_host_disable();
    ble_npl_callout_stop(&advertising_timer);
    ble_npl_callout_stop(&security_timer);
    ble_npl_callout_deinit(&advertising_timer);
    ble_npl_callout_deinit(&security_timer);
    ble_npl_eventq_remove(nimble_port_get_dflt_eventq(), &advertising_event);
    ble_npl_event_deinit(&advertising_event);
    xSemaphoreTake(lock, portMAX_DELAY);
    for (unsigned i = 0; i < MAX_LINKS; i++) {
        if (links[i].active) link_remove(&links[i]);
        mbedtls_platform_zeroize(&links[i], sizeof(links[i]));
    }
    synced = pairing_succeeded = false;
    fast_advertising_until = 0;
    steadkey_ble_access_close_management(&access_window);
    steadkey_ble_access_close_pairing(&access_window);
    note_compare_ended(access_window.compare_accepted ? 0 : access_window.compare_started, esp_timer_get_time());
    steadkey_ble_access_clear_compare(&access_window);
    executing_link = -1;
    xSemaphoreGive(lock);
    if (nimble_port_deinit() != ESP_OK || !board_radio_controller_idle()) {
        radio_fault = true;
        return false;
    }
    return true;
}

static void toggle_radio(void)
{
    bool enabled = atomic_load(&radio_off);
    bool success = false;
    if (!radio_fault) {
        // A live entropy sample and controller/RF changes must not overlap.
        while (!s3_radio_entropy_claim()) vTaskDelay(1);
        if (enabled) {
            success = relay_host_start() == ESP_OK;
            if (!success && !board_radio_controller_idle())
                radio_fault = true;
        } else {
            success = relay_host_stop();
        }
        s3_radio_entropy_release();
        if (success) {
            atomic_store(&radio_off, !enabled);
            success = steadkey_ble_auth_commit_radio_state(enabled);
        }
    }
    if (success && enabled) {
        // Wait for NimBLE host sync and settle briefly before starting pairing
        // or management advertising so the initial advertisement is not dropped.
        const int64_t sync_deadline = esp_timer_get_time() + 2000000;
        bool host_synced = false;
        for (;;) {
            xSemaphoreTake(lock, portMAX_DELAY);
            host_synced = synced;
            xSemaphoreGive(lock);
            if (host_synced || esp_timer_get_time() >= sync_deadline) break;
            vTaskDelay(pdMS_TO_TICKS(10));
        }
        if (host_synced) vTaskDelay(pdMS_TO_TICKS(100));
    }
    while (!board_radio_enter_application()) vTaskDelay(1);
    steadkey_ble_auth_radio_finished(enabled, success, bond_storage_ready, esp_timer_get_time());
    board_radio_leave_application();
    ESP_LOGI(tag, "BLE radio switch %s: %s", enabled ? "on" : "off", success ? "applied" : "failed");
}
#endif

esp_err_t relay_start(bool bonds_ready)
{
    bond_storage_ready = bonds_ready;
    lock = xSemaphoreCreateMutex();
    bond_lock = xSemaphoreCreateMutex();
    if (!lock || !bond_lock) return ESP_ERR_NO_MEM;
    board_radio_init_session();
#if STEADKEY_BOARD_RADIO_SWITCH
    radio_host_exit = xSemaphoreCreateBinaryStatic(&radio_host_exit_storage);
    if (!radio_host_exit) return ESP_ERR_NO_MEM;
    atomic_store(&radio_off, !steadkey_settings_wireless_enabled());
    if (xTaskCreate(steadkey_app_ble_loop, "ctap", RELAY_TASK_STACK, NULL, 4, &worker) != pdPASS) return ESP_ERR_NO_MEM;
    if (atomic_load(&radio_off)) {
        ESP_LOGI(tag, "BLE radio is disabled; continuing with USB only");
        board_startup_indicator(false, esp_timer_get_time());
        return ESP_OK;
    }
    // No USB worker is executing yet; startup entropy has already completed.
    esp_err_t rc = relay_host_start();
    if (rc != ESP_OK) {
        radio_fault = !board_radio_controller_idle();
        atomic_store(&radio_off, !radio_fault);
    }
    board_startup_indicator(!atomic_load(&radio_off), esp_timer_get_time());
    return rc;
#else
    esp_err_t rc = relay_host_start();
    if (rc == ESP_OK) board_startup_indicator(true, esp_timer_get_time());
    return rc;
#endif
}

bool relay_is_ready(void)
{
    if (!lock) return false;
    xSemaphoreTake(lock, portMAX_DELAY);
    bool ready = synced;
#if STEADKEY_BOARD_RADIO_SWITCH
    ready |= atomic_load(&radio_off);
#endif
    xSemaphoreGive(lock);
    return ready;
}


void steadkey_app_board_start_ble(bool bonds_ready)
{
    const esp_err_t result = relay_start(bonds_ready);
    if (result != ESP_OK) ESP_LOGE("steadkey", "BLE startup failed: %s", esp_err_to_name(result));
}
