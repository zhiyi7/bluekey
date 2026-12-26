#include "usecase/shortcut.h"
#include "auth/usb_local_input.h"
#include "auth/u2f_presence.h"
#include "input/local_buttons.h"
#include "state_machine/light_state.h"
#include "usecase/settings.h"
#include "usecase/otp_slot.h"
#include "protocol/usb_otp.h"
#include "hal/usb_platform.h"
#include "auth/usb_fido_access.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static bool routing_split, main_disabled, otp_slot_unavailable;
static unsigned shortcut_attempts;
static uint8_t gpio;
static bool shared, otp_waiting, bind_allowed = true;
static unsigned finished;
static unsigned link_epoch = 1, handled_epoch = 1, delivered, key_slot, success;
static button_gesture button;
static int64_t otp_since = 110;
static int64_t tick = 120, press_since = 119, link_end_at;
extern int64_t button_owner_test_link_end_at;
steadkey_settings steadkey_config;

void mbedtls_platform_zeroize(void *input, size_t length) { memset(input, 0, length); }
bool usb_platform_shares_application(void) { return shared; }
unsigned usb_platform_reset_epoch(void) { return link_epoch; }
unsigned usb_platform_handled_epoch(void) { return handled_epoch; }
bool usb_platform_attached(void) { return true; }
bool steadkey_device_reset_pending(void) { return false; }
bool steadkey_usb_interaction_busy(void) { return false; }
void usb_platform_note_event(bool reset, bool in_isr) { assert(!reset && !in_isr); }
int64_t platform_time_us(void) { return tick; }
uint16_t steadkey_settings_usb_enabled_apps(void) { return 1; }
uint32_t steadkey_shortcut_grant(void) { return 7; }

bool local_buttons_select(local_button_owner owner, int64_t since, bool single)
{
    (void)owner; (void)since; assert(single);
    return bind_allowed;
}
int64_t usb_platform_link_end_at(void) { return link_end_at; }
void local_buttons_set_usb_output(bool connected) { assert(connected); }
bool local_buttons_waiting_confirmation(void) { return false; }
bool local_buttons_owns(local_button_owner owner, int64_t since) { (void)owner; return bind_allowed && since > 0; }
void local_buttons_expire(int64_t now) { (void)now; }
bool finish_confirmation(local_button_owner owner, int64_t since)
{
    const int64_t expected = otp_waiting ? otp_since : steadkey_u2f_presence_started(tick);
    assert(owner == LOCAL_BUTTONS_USB_PRESENCE && expected > 0 && since == expected && bind_allowed);
    ++finished;
    return true;
}
bool local_buttons_take(local_button_event *event)
{
    uint8_t aliases = gpio == 0 ? LOCAL_BUTTON_BOOT : 0;
    if (routing_split ? (!main_disabled && gpio == 7) : gpio == 0) aliases |= LOCAL_BUTTON_MAIN;
    if (routing_split && main_disabled ? gpio == 0 : (aliases & LOCAL_BUTTON_MAIN) != 0)
        aliases |= LOCAL_BUTTON_USB_OTP;
    *event = (local_button_event){aliases, button, press_since, tick, 0};
    return true;
}
void board_success(void) { ++success; }
void board_lights_tick(int64_t now) { assert(now == tick); }

int64_t usb_otp_waiting_started(int64_t now) { (void)now; return otp_waiting ? otp_since : 0; }
bool usb_otp_waiting_touch(int64_t now) { (void)now; return otp_waiting; }
bool usb_otp_notify_touch(int64_t now, int64_t started)
{
    assert(now == tick && started == press_since && otp_waiting);
    assert(finished > delivered);
    ++delivered;
    otp_waiting = false;
    return true;
}
void usb_otp_poll(int64_t now) { assert(now == tick); }
bool steadkey_otp_slot_output_busy(void) { return false; }
bool usb_bus_mounted(void) { return true; }
bool steadkey_otp_slot_queue_output(unsigned slot)
{
    if (otp_slot_unavailable) return false;
    key_slot = slot + 1;
    return true;
}
bool steadkey_otp_slot_queue_shortcut_output(uint16_t slot, uint32_t grant, uint16_t ms)
{
    assert(slot == 0 && grant == 7 && ms == steadkey_config.key_ms);
    ++shortcut_attempts;
    return true;
}

int main(void)
{
    const uint8_t request[32] = {1};
    otp_waiting = true;
    button = BUTTON_CLICK_1;
    assert(!steadkey_u2f_presence_take_or_wait(99, request, 100));
    bind_allowed = false;
    usb_local_input_service(tick);
    assert(!finished && !delivered);
    bind_allowed = true;
    usb_local_input_service(tick);
    assert(delivered == 1 && !key_slot && success == 1 && finished == 1);
    assert(steadkey_u2f_presence_waiting(tick)); /* OTP retained priority. */
    usb_local_input_service(tick);
    assert(!steadkey_u2f_presence_waiting(tick) && !key_slot && success == 2);
    usb_local_input_service(tick);
    assert(key_slot == 1);

    otp_slot_unavailable = true;
    usb_local_input_service(tick);
    assert(shortcut_attempts == 1); /* Single-button board: short press fallback. */
    button = BUTTON_HOLD_REACHED;
    usb_local_input_service(tick);
    assert(shortcut_attempts == 1); /* Slot two does not fall back. */
    button = BUTTON_CLICK_1;
    routing_split = true;
    gpio = 7;
    usb_local_input_service(tick);
    assert(shortcut_attempts == 1); /* S3 primary key does not fall back. */
    main_disabled = true;
    gpio = 0;
    usb_local_input_service(tick);
    assert(shortcut_attempts == 1); /* Neither does S3 BOOT when MAIN is disabled. */
    otp_slot_unavailable = false;
    main_disabled = false;
    key_slot = 0;
    usb_local_input_service(tick);
    assert(!key_slot); /* BOOT cannot type on S3. */
    gpio = 7;
    usb_local_input_service(tick);
    assert(key_slot == 1);
    button = BUTTON_HOLD_REACHED;
    usb_local_input_service(tick);
    assert(key_slot == 2);
    main_disabled = true;
    gpio = 0;
    key_slot = 0;
    usb_local_input_service(tick);
    assert(key_slot == 2); /* No MAIN configured: BOOT long goes to USB slot two. */
    button = BUTTON_CLICK_1;
    usb_local_input_service(tick);
    assert(key_slot == 1);
    shared = true;
    otp_waiting = true;
    assert(usb_local_input_route_peer_press(press_since, tick));
    assert(usb_local_input_waiting_started(tick) == 0); /* In-flight grant cannot re-arm. */
    link_epoch++;
    link_end_at = tick - 3;
    const unsigned finished_before_link_end = finished;
    usb_local_input_link_ended();
    assert(button_owner_test_link_end_at == link_end_at && finished == finished_before_link_end);
    assert(!usb_local_input_waiting_started(tick)); /* Pending reset blocks the old request. */
    assert(button_owner_test_link_end_at == link_end_at);
    link_end_at = 0;
    usb_local_input_link_ended();
    assert(button_owner_test_link_end_at == tick && finished == finished_before_link_end);
    handled_epoch = link_epoch;
    usb_local_input_service(tick);
    assert(delivered == 1); /* No press delivered after epoch changes. */
    assert(usb_local_input_route_peer_press(press_since, tick));
    ++otp_since;
    usb_local_input_service(tick);
    assert(delivered == 1); /* Do not transfer to a replacement on the same epoch. */

    assert(usb_local_input_route_peer_press(press_since, tick));
    assert(usb_local_input_route_peer_press(press_since, tick));
    usb_local_input_service(tick);
    assert(delivered == 2);
    assert(usb_local_input_queue_otp(1));
    assert(usb_local_input_needs_service());
    usb_local_input_service(tick);
    assert(key_slot == 2 && !usb_local_input_needs_service());

    puts("PASS USB press priority, deduplication, connection epoch and queued OTP and split primary-key routing");
    return 0;
}
