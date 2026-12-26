#include "auth/ble_access.h"
#include "auth/credential_sessions.h"
#include "auth/physical_touch.h"
#include "auth/private_session.h"
#include "hal/ble_platform.h"
#include "hal/random.h"
#include "hal/platform_runtime.h"
#include "protocol/private_confirmation.h"
#include "protocol/private_record.h"
#include "input/local_buttons.h"
#include "common/settings_state.h"
#include "state_machine/light_state.h"
#include "usecase/device_reset.h"
#include "usecase/local_input_policy.h"
#include "usecase/otp_slot.h"
#include "usecase/pin_vault.h"
#include "usecase/shortcut.h"
#include <string.h>

#ifdef STEADKEY_APP_USB
#include "auth/usb_fido_access.h"
#include "auth/usb_local_input.h"
#include "hal/usb_platform.h"
#endif

enum { BLE_PIN_CACHE_SLOTS = 8 };

typedef struct {
    bool active;
    uint16_t connection;
    uint32_t generation;
    ctap_pin_cache cache;
} ble_pin_cache_slot;

static ble_pin_cache_slot pin_caches[BLE_PIN_CACHE_SLOTS];

static ble_pin_cache_slot *find_pin_cache(uint16_t connection, uint32_t generation)
{
    for (size_t i = 0; i < BLE_PIN_CACHE_SLOTS; ++i) {
        if (pin_caches[i].active && pin_caches[i].connection == connection &&
            pin_caches[i].generation == generation) {
            return &pin_caches[i];
        }
    }
    return NULL;
}

static ble_pin_cache_slot *ensure_pin_cache(uint16_t connection, uint32_t generation)
{
    ble_pin_cache_slot *existing = find_pin_cache(connection, generation);
    if (existing) return existing;
    for (size_t i = 0; i < BLE_PIN_CACHE_SLOTS; ++i) {
        if (!pin_caches[i].active) {
            pin_caches[i] = (ble_pin_cache_slot){
                .active = true,
                .connection = connection,
                .generation = generation,
                .cache = {.generation = generation},
            };
            return &pin_caches[i];
        }
    }
    return NULL;
}

ctap_pin_cache steadkey_ble_auth_get_pin_cache(uint16_t connection, uint32_t generation)
{
    const ble_pin_cache_slot *slot = find_pin_cache(connection, generation);
    return slot ? slot->cache : (ctap_pin_cache){.generation = generation};
}

void steadkey_ble_auth_save_pin_cache(uint16_t connection, uint32_t generation, const ctap_pin_cache *cache)
{
    if (!cache) return;
    ble_pin_cache_slot *slot = ensure_pin_cache(connection, generation);
    if (slot) slot->cache = *cache;
}

void steadkey_ble_auth_expire_grants(int64_t now)
{
    const size_t ble_cap = ble_platform_link_capacity();
    const size_t max_ble = ble_cap < BLE_PIN_CACHE_SLOTS ? ble_cap : BLE_PIN_CACHE_SLOTS;
    steadkey_ble_link_info links[BLE_PIN_CACHE_SLOTS];
    const size_t active_ble = ble_platform_active_links(links, max_ble);

    /* Drop stale caches for disconnected or regenerated links. */
    for (size_t i = 0; i < BLE_PIN_CACHE_SLOTS; ++i) {
        if (!pin_caches[i].active) continue;
        bool found = false;
        for (size_t j = 0; j < active_ble; ++j) {
            if (links[j].connection == pin_caches[i].connection &&
                links[j].generation == pin_caches[i].generation &&
                links[j].authenticated) {
                found = true;
                break;
            }
        }
        if (!found) memset(&pin_caches[i], 0, sizeof(pin_caches[i]));
    }

#ifdef STEADKEY_APP_USB
    const size_t total_cap = BLE_PIN_CACHE_SLOTS + usb_fido_pin_cache_capacity();
#else
    const size_t total_cap = BLE_PIN_CACHE_SLOTS;
#endif
    ctap_pin_cache active[total_cap];
    size_t count = 0;
    for (size_t i = 0; i < active_ble; ++i) {
        if (!links[i].authenticated) continue;
        ble_pin_cache_slot *slot = ensure_pin_cache(links[i].connection, links[i].generation);
        if (slot) {
            slot->cache.relay_active = links[i].mac_relay_ready;
            active[count++] = slot->cache;
        }
    }
#ifdef STEADKEY_APP_USB
    count += usb_fido_pin_caches(active + count, total_cap - count);
#endif
    ctap_expire_pin_grants(active, count, now);
    if (!pin_vault_is_unlocked()) steadkey_ble_shortcut_forget();
}

typedef enum { BLE_WAKE_NONE, BLE_WAKE_PAIRING, BLE_WAKE_MANAGEMENT } ble_wake_action;
static ble_wake_action wake_action;

static void request_radio(ble_wake_action action)
{
    if (action > wake_action) wake_action = action;
    ble_platform_request_radio();
}

bool steadkey_ble_auth_commit_radio_state(bool enabled)
{
    const bool saved = steadkey_settings_set_wireless(enabled);
    const bool reseeded = random_reseed_from_hardware() == STEADKEY_OK;
    return saved && reseeded;
}

static void open_management_window(void)
{
#ifdef STEADKEY_USB_WEB
    usb_web_open_window();
    if (usb_platform_attached()) usb_platform_note_event(false, false);
#else
    ble_platform_open_management();
#endif
}

void steadkey_ble_auth_radio_finished(bool enabled, bool success, bool bond_ready, int64_t now)
{
    if (!success) {
        wake_action = BLE_WAKE_NONE;
        board_event(LIGHT_AUTH_FAILURE);
    } else if (enabled) {
        const ble_wake_action action = wake_action;
        wake_action = BLE_WAKE_NONE;
        if (action == BLE_WAKE_MANAGEMENT) {
            open_management_window();
        } else if (action == BLE_WAKE_PAIRING && bond_ready) {
            ble_platform_open_pairing(now);
            ble_platform_refresh_discovery();
        }
    } else {
        board_radio_indicator(false, now);
    }
}

bool steadkey_ble_auth_keyboard_peer(bool active, bool authenticated, bool subscribed, const uint8_t peer[7])
{
    return steadkey_input_keyboard_peer(active, authenticated, subscribed,
                                       steadkey_config.keyboard_bound, peer, steadkey_config.keyboard_peer);
}

static void input_lights(int64_t now, bool pairing)
{
    board_lights(now, pairing, ble_platform_management_open(),
                 steadkey_private_confirmation_pin_active());
}

ctap_touch steadkey_ble_auth_wait_touch(bool (*service)(void *), void (*pause)(void *), void *context)
{
    if (steadkey_private_confirmation_waiting_since()) return CTAP_CANCELLED;
    ble_platform_set_touch_waiting(true);
    const board_touch_result result = wait_for_confirmation(INT64_C(25000000), service, pause, context);
    ble_platform_set_touch_waiting(false);
    const int64_t now = platform_time_us();
    input_lights(now, ble_platform_pairing_open(now));
    if (result == BOARD_TOUCH_CONFIRMED) return CTAP_TOUCHED;
    return result == BOARD_TOUCH_CANCELLED ? CTAP_CANCELLED : CTAP_TIMED_OUT;
}

static void poll_input(int64_t now)
{
    const bool expired = ble_platform_expire_pairing(now);
    const steadkey_ble_input_snapshot input = ble_platform_take_input_events();
    const int64_t waiting_since = steadkey_private_confirmation_waiting_since();
    local_buttons_end(LOCAL_BUTTONS_PAIRING, input.compare_ended_request, input.compare_ended_at);
    local_buttons_expire(now);
    const uint16_t confirm = input.compare_connection;
    bool comparing = confirm != UINT16_MAX;
    if (comparing && !request_confirmation(LOCAL_BUTTONS_PAIRING, input.compare_started, input.compare_until)) {
        ble_platform_reject_compare(confirm, input.compare_started);
        comparing = false;
    }
    const bool pairing = ble_platform_pairing_open(now);
    if (expired) board_event(LIGHT_PAIRING_TIMEOUT);

#ifdef STEADKEY_APP_USB
    const int64_t usb_since = usb_local_input_waiting_started(now);
    const bool usb_output = usb_local_input_link_present();
#else
    const int64_t usb_since = 0;
    const bool usb_output = false;
#endif
    local_buttons_set_usb_output(usb_output);
    const bool usb_waiting = usb_since != 0;
    const local_button_owner owner = comparing && local_buttons_owns(LOCAL_BUTTONS_PAIRING, input.compare_started)
            ? LOCAL_BUTTONS_PAIRING :
        waiting_since && local_buttons_owns(LOCAL_BUTTONS_MANAGEMENT, waiting_since)
            ? LOCAL_BUTTONS_MANAGEMENT :
        usb_waiting && local_buttons_owns(LOCAL_BUTTONS_USB_PRESENCE, usb_since)
            ? LOCAL_BUTTONS_USB_PRESENCE : LOCAL_BUTTONS_IDLE;
    const int64_t owner_since = owner == LOCAL_BUTTONS_PAIRING ? input.compare_started :
        owner == LOCAL_BUTTONS_MANAGEMENT ? waiting_since : usb_since;
    const bool bound = owner == LOCAL_BUTTONS_IDLE
        ? !local_buttons_waiting_confirmation() && local_buttons_select(owner, 0, false)
        : local_buttons_owns(owner, owner_since);
    input_lights(platform_time_us(), pairing && bound);
    local_button_event event;
    /* IRQ history beyond this BLE snapshot belongs to the next decision.
     * In particular an SMP request may have arrived while this task ran. */
    const bool got = bound && local_buttons_take_through(&event, input.input_through);
    now = platform_time_us();
    const bool short_press = got && event.gesture == BUTTON_CLICK_1;
    if (owner == LOCAL_BUTTONS_PAIRING && short_press &&
        finish_confirmation(owner, owner_since)) {
        if (ble_platform_accept_compare(confirm, input.compare_started, now))
            ble_platform_accept_pairing(confirm);
    }
    if (owner == LOCAL_BUTTONS_MANAGEMENT && short_press &&
        steadkey_private_confirmation_waiting_since() == owner_since && finish_confirmation(owner, owner_since)) {
        steadkey_private_confirmation_note_touch(now);
    }
#ifdef STEADKEY_APP_USB
    if (owner == LOCAL_BUTTONS_USB_PRESENCE && short_press)
        (void)usb_local_input_route_peer_press(event.started_us, now);
#endif
    const steadkey_input_radio radio = {
        .pairing_open = pairing, .switchable = input.radio_switch, .live = input.radio_live,
        .management_open = ble_platform_management_open(), .bond_ready = input.bond_ready,
    };
    const steadkey_input_action action = steadkey_input_route_idle(
        got && owner == LOCAL_BUTTONS_IDLE ? &event : NULL, &radio,
        comparing || waiting_since != 0 || usb_waiting, usb_output, steadkey_device_reset_pending());
    if (action.kind == STEADKEY_INPUT_PAIR) {
        ble_platform_open_pairing(now);
    } else if (action.kind == STEADKEY_INPUT_RADIO_OFF) {
        (void)ble_platform_close_management();
        ble_platform_request_radio();
    } else if (action.kind == STEADKEY_INPUT_RADIO_ON) {
        request_radio(BLE_WAKE_PAIRING);
    } else if (action.kind == STEADKEY_INPUT_WAKE_MANAGEMENT) {
        request_radio(BLE_WAKE_MANAGEMENT);
    }
    const bool open_management = action.kind == STEADKEY_INPUT_OPEN_MANAGEMENT;
    if (got) ble_platform_report_press(event.gesture);
    if (action.kind == STEADKEY_INPUT_RADIO_OFF) steadkey_private_confirmation_cancel_login();
    if (open_management) open_management_window();
    if (input.keyboard_disconnected) steadkey_ble_shortcut_cancel();

    const bool reset_pending = steadkey_device_reset_pending();
    const bool keyboard_allowed = steadkey_input_keyboard_allowed(
        input.keyboard_connection != UINT16_MAX, reset_pending, waiting_since != 0);
#ifdef STEADKEY_APP_USB
    if (action.kind == STEADKEY_INPUT_USB_OTP && !reset_pending && steadkey_otp_slot_can_trigger(action.slot))
        (void)usb_local_input_queue_otp(action.slot);
#endif
    if (usb_output) steadkey_ble_shortcut_forget(); /* Allow only a pending key-up on BLE. */
    if (action.kind == STEADKEY_INPUT_BLE_SHORTCUT && keyboard_allowed)
        steadkey_ble_shortcut_begin(action.slot);
    if (keyboard_allowed) {
        uint8_t report[8];
        if (steadkey_ble_shortcut_report(now, report))
            steadkey_ble_shortcut_report_sent(now, ble_platform_keyboard_notify(input.keyboard_connection, report));
    } else {
        steadkey_ble_shortcut_cancel();
    }
    if (input.pairing_succeeded) board_event(LIGHT_PAIRING_SUCCESS);
    if ((expired || action.kind == STEADKEY_INPUT_PAIR) && !open_management)
        ble_platform_refresh_discovery();
    ble_platform_wake_radio_worker();
}

void steadkey_ble_auth_step(int64_t now)
{
    steadkey_private_tick();
    steadkey_credential_sessions_sync_private();
    steadkey_ble_auth_expire_grants(now);
    poll_input(now);
    (void)ble_platform_expire_management(now);
    input_lights(platform_time_us(), ble_platform_pairing_open(now));
}
