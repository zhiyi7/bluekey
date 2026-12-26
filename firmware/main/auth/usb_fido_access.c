#include "usb_fido_access.h"

bool usb_fido_u2f_admitted(bool enabled, bool vault_available, bool reset_in_progress)
{
    return enabled && vault_available && !reset_in_progress;
}

bool usb_management_bootloader_admitted(bool reset_in_progress)
{
    return !reset_in_progress;
}

#if defined(STEADKEY_USB_DEVICE) && STEADKEY_USB_DEVICE
#ifdef STEADKEY_USB_WEB
#include <stdatomic.h>
#ifdef STEADKEY_APP_BLE
#include "hal/ble_platform.h"
#endif
#endif
#include "auth/credential_sessions.h"
#include "auth/physical_touch.h"
#include "auth/private_management.h"
#include "auth/usb_card_presence.h"
#include "bootstrap.h"
#include "hal/platform_runtime.h"
#include "hal/board_capabilities.h"
#include "hal/platform_wait.h"
#include "state_machine/light_state.h"
#include "protocol/usb_ctaphid_link.h"
#include "usecase/device.h"
#include "usecase/device_reset.h"
#include "usecase/settings.h"
#include <string.h>

bool usb_fido_device_info_ready(void)
{
#ifdef STEADKEY_USB_CCID
    return steadkey_settings_usb_apps_loaded();
#else
    return true;
#endif
}

uint16_t usb_fido_advertised_apps(void)
{
#ifdef STEADKEY_USB_CCID
    if (steadkey_settings_usb_apps_loaded()) return steadkey_settings_usb_enabled_apps_cached();
#endif
    /* INIT can precede the first application tick. No storage access here. */
    return platform_usb_supported_apps();
}

bool usb_fido_cbor_admitted(void)
{
#ifdef STEADKEY_USB_CCID
    return (steadkey_settings_usb_enabled_apps() & 0x0200) != 0;
#else
    return true;
#endif
}

bool usb_fido_u2f_request_admitted(void)
{
    return usb_fido_u2f_admitted((steadkey_settings_usb_enabled_apps() & 0x0002) != 0,
                                 steadkey_runtime_available(), steadkey_device_reset_pending());
}

bool usb_management_enter_bootloader(void)
{
    if (!usb_management_bootloader_admitted(steadkey_device_reset_pending())) return false;
    steadkey_device_usb_bootloader_schedule();
    return true;
}

void steadkey_usb_fido_wink(void) { steadkey_device_wink(); }
bool steadkey_usb_fido_link_reset_pending(void) { return platform_link_reset_pending(); }

static ctap_pin_cache channel_grants[USB_HID_CHANNEL_COUNT];
static uint32_t generation;
static int64_t reset_deadline;

#ifdef STEADKEY_USB_WEB
// Allocate from the same generation sequence as CTAPHID, never from its slots.
static ctap_pin_cache web_grant;
ctap_pin_cache *usb_web_grant(void) { return &web_grant; }
void usb_web_new_grant(void)
{
    web_grant = (ctap_pin_cache){.generation = platform_next_generation(&generation), .relay_active = true};
}

ctap_ui usb_web_context(const uint8_t peer[CTAP_PEER_ID_SIZE], uint16_t max_frame,
                        bool (*cancelled)(void *))
{
    return (ctap_ui){
        .cancelled = cancelled, .succeeded = board_success,
        .open_management = usb_web_open_window, .management_until = usb_web_window_until(),
        .mac_peer_id = peer, .pin_cache = &web_grant, .max_frame = max_frame,
    };
}

static atomic_bool requested;
bool usb_web_requested(void) { return atomic_load(&requested); }
#ifndef STEADKEY_APP_BLE
static int64_t window_until;
#endif
void usb_web_open_window(void)
{
#ifdef STEADKEY_APP_BLE
    ble_platform_open_management();
#else
    window_until = platform_time_us() + INT64_C(60000000);
#endif
    atomic_store(&requested, true);
}
#ifdef STEADKEY_APP_BLE
int64_t usb_web_window_until(void) { return ble_platform_management_until(); }
void usb_web_close_window(void)
{
    atomic_store(&requested, false);
    if (ble_platform_close_management()) ble_platform_refresh_discovery();
}
#else
int64_t usb_web_window_until(void) { return window_until; }
void usb_web_close_window(void) { atomic_store(&requested, false); window_until = 0; }
#endif
#endif

void steadkey_usb_fido_startup_window(int64_t boot_time)
{
    reset_deadline = boot_time + INT64_C(10000000);
}

void steadkey_usb_fido_open_channel(size_t slot)
{
    channel_grants[slot] = (ctap_pin_cache){.generation = platform_next_generation(&generation)};
}

void steadkey_usb_fido_clear_channels(void) { memset(channel_grants, 0, sizeof(channel_grants)); }

bool steadkey_usb_interaction_busy(void)
{
    return steadkey_reset_confirmation_waiting_since() ||
           steadkey_management_confirmation_waiting_since() ||
           steadkey_management_confirmation_kind() == STEADKEY_CONFIRMATION_PIN;
}

bool steadkey_usb_fido_cancelled(void *context)
{
    (void)context;
    if (usb_hid_link_cancelled() || !platform_link_active()) return true;
    return platform_touch_cancelled();
}

static void touch_pause(void *context)
{
    (void)context;
    platform_wait_activity();
}

static bool fido_touch_service(void *context)
{
    platform_wait_service();
    return !steadkey_usb_fido_cancelled(context);
}

static board_touch_result wait_for_usb_touch(int64_t timeout_us, bool (*service)(void *), void *context)
{
    if (steadkey_reset_confirmation_waiting_since() || steadkey_management_confirmation_waiting_since()) return BOARD_TOUCH_CANCELLED;
    platform_touch_begin();
    board_touch_result result = wait_for_confirmation(timeout_us, service, touch_pause, context);
    platform_touch_end();
    return result;
}

static ctap_touch fido_touch(void *context)
{
    usb_hid_link_touch_wait(true);
    board_touch_result result = wait_for_usb_touch(INT64_C(30000000), fido_touch_service, context);
    usb_hid_link_touch_wait(false);
    if (result == BOARD_TOUCH_CONFIRMED) return CTAP_TOUCHED;
    return result == BOARD_TOUCH_CANCELLED ? CTAP_CANCELLED : CTAP_TIMED_OUT;
}

ctap_ui steadkey_usb_fido_context(size_t slot, uint16_t max_frame)
{
    return (ctap_ui){
        .touch = fido_touch, .cancelled = steadkey_usb_fido_cancelled, .succeeded = board_success,
        .pin_cache = &channel_grants[slot], .usb_fido = true,
        .reset_allowed_until = reset_deadline, .max_frame = max_frame,
    };
}

void steadkey_usb_fido_expire_grants(int64_t now)
{
    ctap_pin_cache snapshot[usb_fido_pin_cache_capacity()];
    size_t count = usb_fido_pin_caches(snapshot, usb_fido_pin_cache_capacity());
    ctap_expire_pin_grants(snapshot, count, now);
}

#ifdef STEADKEY_USB_OATH
static bool card_link_current(void)
{
    platform_wait_service();
    if (platform_link_reset_pending()) return false;
    if (platform_touch_cancelled()) return false;
    if (!platform_shares_application()) steadkey_usb_fido_expire_grants(platform_time_us());
    return true;
}
typedef struct {
    bool (*still_valid)(uint32_t);
    uint32_t epoch;
} card_touch_check;

static bool card_touch_service(void *context)
{
    const card_touch_check *check = context;
    return card_link_current() && check->still_valid(check->epoch);
}

bool usb_card_confirm_touch(int64_t timeout_us, bool (*still_valid)(uint32_t), uint32_t epoch)
{
    card_touch_check check = {still_valid, epoch};
    if (!still_valid(epoch) ||
        wait_for_usb_touch(timeout_us, card_touch_service, &check) != BOARD_TOUCH_CONFIRMED) return false;
    board_success();
    return true;
}
#endif

size_t usb_fido_pin_cache_capacity(void)
{
#ifdef STEADKEY_USB_WEB
    return USB_HID_CHANNEL_COUNT + 1;
#else
    return USB_HID_CHANNEL_COUNT;
#endif
}

size_t usb_fido_pin_caches(ctap_pin_cache *out, size_t capacity)
{
    if (!out || !platform_link_active()) return 0;
    size_t count = 0;
#ifdef STEADKEY_USB_WEB
    if (web_grant.generation && capacity) out[count++] = web_grant;
#endif
    for (size_t i = 0; i < USB_HID_CHANNEL_COUNT && count < capacity; ++i)
        if (channel_grants[i].generation) out[count++] = channel_grants[i];
    return count;
}

#endif
