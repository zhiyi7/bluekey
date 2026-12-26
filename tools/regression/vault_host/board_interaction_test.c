#include "state_machine/light_state.h"
#include "input/local_buttons.h"
#include "usecase/local_input_policy.h"
#include "usecase/shortcut.h"
#include "auth/physical_touch.h"
#include "hal/board_hardware.h"
#include "common/settings_state.h"
#include "host_gpio.h"
#include "business_trace.h"

#include <assert.h>
#include <stdio.h>

static int64_t now = 1000000;
steadkey_settings steadkey_config = {
    .confirm_pin = 10,
    .click_ms = 300,
    .lights = {
        [LIGHT_WAITING] = {0, 1, {{LIGHT_GREEN, 500, 0}}},
        [LIGHT_MANAGEMENT] = {0, 1, {{LIGHT_WHITE, 500, 0}}},
        [LIGHT_AUTH_FAILURE] = {1, 1, {{LIGHT_RED, 100, 100}}},
    },
};
uint32_t virtual_button_touch_mask(void);
int64_t platform_time_us(void) { return now; }
bool steadkey_board_supports_confirm(uint8_t pin) { (void)pin; return false; }

typedef struct {
    int64_t start;
    unsigned press_at, release_at, cancel_at;
    bool nested;
    unsigned serviced;
} witness;

static void pause(void *context)
{
    (void)context;
    now += 10000;
}

static bool service(void *context)
{
    witness *w = context;
    unsigned elapsed = (unsigned)(now - w->start);
    w->serviced++;
    assert(host_gpio_light_mask() == 1U << LIGHT_GREEN);
    if (w->nested) {
        assert(wait_for_confirmation(10000, service, pause, w) == BOARD_TOUCH_CANCELLED);
        w->nested = false;
    }
    if (elapsed >= w->cancel_at) return false;
    if (elapsed >= w->press_at) host_gpio_set_boot(elapsed < w->release_at);
    return true;
}

static board_touch_result wait(unsigned press, unsigned release, unsigned cancel, bool nested)
{
    witness w = {.start = now, .press_at = press, .release_at = release,
                 .cancel_at = cancel, .nested = nested};
    board_touch_result result = wait_for_confirmation(200000, service, pause, &w);
    assert(w.serviced <= 20);
    assert(host_gpio_light_mask() == 1U << LIGHT_WHITE);
    return result;
}

/* Use the S3 BLE idle sampling cadence, the real debounce and click
 * accumulator, and the same application policy. No protocol command
 * or synthetic flag directly opens a management window. */
static unsigned management_gesture(unsigned count, unsigned interval, bool usb_touch_waiting)
{
    unsigned opened = 0;
    const unsigned start_ms = 105, down_ms = 80;
    for (unsigned ms = 0; ms < start_ms + count * interval + 400; ms += 20, now += 20000) {
        const bool in_sequence = ms >= start_ms && ms < start_ms + count * interval;
        const unsigned elapsed = in_sequence ? ms - start_ms : 0;
        host_gpio_set_boot(in_sequence && (elapsed % interval) < down_ms);
        const bool blocked = usb_touch_waiting && in_sequence &&
                             elapsed >= interval && elapsed < 3 * interval;
        local_buttons_select(blocked ? LOCAL_BUTTONS_SUPPRESSED : LOCAL_BUTTONS_IDLE, 0, false);
        local_button_event event;
        if (local_buttons_take(&event) && !blocked &&
            steadkey_input_route_idle(&event, &(steadkey_input_radio){.live = true}, false, false, false).kind ==
                STEADKEY_INPUT_OPEN_MANAGEMENT)
            ++opened;
    }
    now += 400000;
    return opened;
}

extern void virtual_button_queue_edge(int64_t at, bool down);
extern void virtual_button_queue_pin_edge(uint8_t pin, int64_t at, bool down);

static void test_delayed_handoff(bool usb_only)
{
    const int64_t start = now + 100000;
    local_button_event event;
    /* IRQs were recorded before the application could consume the request. */
    virtual_button_queue_edge(start - 30000, true);
    virtual_button_queue_edge(start + 30000, false);
    virtual_button_queue_edge(start + 60000, true);
    virtual_button_queue_edge(start + 120000, false);
    now = start + 180000;
    const int64_t timeout = start + 300000;
    assert(request_confirmation(LOCAL_BUTTONS_PAIRING, start, timeout));
    assert(local_buttons_take(&event) && event.started_us == start + 60000);
    assert(!local_buttons_take(&event)); /* Old held key did not confirm. */

    /* Timeout occurs before the next worker turn. Preserve a new idle
     * tap but never reinterpret the press that straddled the timeout. */
    virtual_button_queue_edge(timeout - 50000, true);
    virtual_button_queue_edge(timeout + 50000, false);
    virtual_button_queue_pin_edge(10, timeout + 100000, true);
    virtual_button_queue_pin_edge(10, timeout + 160000, false);
    now = timeout + 600000;
    local_buttons_expire(now);
    assert(!local_buttons_owns(LOCAL_BUTTONS_PAIRING, start));
    assert(local_buttons_take(&event) && event.started_us == timeout + 100000);
    assert(!local_buttons_take(&event));

    const int64_t usb = now + 30000;
    now = usb;
    assert(request_confirmation(LOCAL_BUTTONS_USB_PRESENCE, usb, usb + 1000000));
    const int64_t link_end = usb + 100000;
    local_buttons_post_end(LOCAL_BUTTONS_USB_PRESENCE, usb - 1, link_end);
    now = link_end;
    local_buttons_expire(now);
    assert(local_buttons_owns(LOCAL_BUTTONS_USB_PRESENCE, usb));
    local_buttons_post_end(LOCAL_BUTTONS_USB_PRESENCE, usb, link_end);
    virtual_button_queue_pin_edge(10, link_end + 40000, true);
    virtual_button_queue_pin_edge(10, link_end + 90000, false);
    now = link_end + 500000;
    local_buttons_expire(now);
    assert(!local_buttons_waiting_confirmation());
    assert(local_buttons_take(&event) && event.started_us == link_end + 40000);
    assert(!local_buttons_take(&event));
    const int64_t brief = now + 50000;
    virtual_button_queue_pin_edge(10, brief + 20000, true);
    virtual_button_queue_pin_edge(10, brief + 80000, false);
    virtual_button_queue_pin_edge(10, brief + 160000, true);
    virtual_button_queue_pin_edge(10, brief + 220000, false);
    now = brief + 700000;
    local_buttons_end(LOCAL_BUTTONS_PAIRING, brief, brief + 120000);
    assert(local_buttons_take(&event) && event.started_us == brief + 160000);
    assert(!local_buttons_take(&event));
    puts("PASS timestamped handoff: delayed bind, timeout, cancel, ended before wake, old held key and first new tap");

    const int64_t down = now + 100000;
    virtual_button_queue_pin_edge(usb_only ? 10 : board_hardware_boot_pin(), down, true);
    const int64_t hold_us = usb_only ? 3000000 : 5000000;
    now = down + hold_us - 1000;
    assert(!local_buttons_take(&event));
    now = down + hold_us;
    assert(local_buttons_take(&event) && event.gesture == BUTTON_HOLD_REACHED &&
           event.started_us == down && event.held_us == (uint64_t)hold_us &&
           local_button_is(&event, usb_only ? LOCAL_BUTTON_MAIN : LOCAL_BUTTON_BOOT));
    now = down + hold_us + 2000000;
    assert(!local_buttons_take(&event));
    virtual_button_queue_pin_edge(usb_only ? 10 : board_hardware_boot_pin(), now + 20000, false);
    now += 50000;
    assert(!local_buttons_take(&event));
    puts(usb_only ? "PASS USB main key 3 s hold fires once" : "PASS BLE BOOT 5 s hold fires once");
}

static void test_confirmation_key_equivalence(void)
{
    const uint8_t boot = board_hardware_boot_pin(), main = 10;
    const local_button_owner owners[] = {LOCAL_BUTTONS_PAIRING, LOCAL_BUTTONS_MANAGEMENT,
        LOCAL_BUTTONS_USB_PRESENCE, LOCAL_BUTTONS_SYNC_PRESENCE};
    const uint8_t keys[] = {boot, main};
    const uint8_t previous = steadkey_config.confirm_pin;
    steadkey_config.confirm_pin = main;
    assert(local_buttons_select(LOCAL_BUTTONS_IDLE, 0, false));

    for (size_t i = 0; i < sizeof(owners) / sizeof(*owners); ++i) {
        for (size_t j = 0; j < sizeof(keys) / sizeof(*keys); ++j) {
            const int64_t start = now;
            assert(request_confirmation(owners[i], start, start + 500000));
            assert(host_gpio_light_mask() & (1u << LIGHT_GREEN));
            assert(!finish_confirmation(owners[i], start - 1));
            assert(host_gpio_light_mask() & (1u << LIGHT_GREEN));
            virtual_button_queue_pin_edge(keys[j], start + 30000, true);
            virtual_button_queue_pin_edge(keys[j], start + 90000, false);
            now = start + 150000;
            local_button_event event;
            assert(local_buttons_take(&event) && event.gesture == BUTTON_CLICK_1 &&
                   event.started_us == start + 30000);
            assert(!local_buttons_take(&event));
            assert(finish_confirmation(owners[i], start));
            assert(!local_buttons_waiting_confirmation());
            assert(!(host_gpio_light_mask() & (1u << LIGHT_GREEN)));
            assert(!local_buttons_take(&event)); /* Never replay the confirmation as idle input. */
        }
    }

    const int64_t start = now;
    assert(!request_confirmation(LOCAL_BUTTONS_IDLE, start, start + 500000));
    assert(!request_confirmation(LOCAL_BUTTONS_MANAGEMENT, start, start));
    assert(!(host_gpio_light_mask() & (1u << LIGHT_GREEN)));
    assert(request_confirmation(LOCAL_BUTTONS_MANAGEMENT, start, start + 500000));
    now = start + 500000;
    local_buttons_expire(now);
    assert(!local_buttons_waiting_confirmation());
    assert(!(host_gpio_light_mask() & (1u << LIGHT_GREEN)));

    steadkey_config.confirm_pin = previous;
    assert(local_buttons_select(LOCAL_BUTTONS_IDLE, 0, false));
    puts("PASS BOOT and MAIN share all four confirmation routes, lights and the same handoff");
}

static void test_confirmation_quiet_period(void)
{
    const steadkey_input_radio radio = {.live = true};
    steadkey_config.confirm_pin = 10;
    for (unsigned usb = 0; usb <= 1; ++usb) {
        local_buttons_set_usb_output(usb);
        assert(local_buttons_select(LOCAL_BUTTONS_IDLE, 0, false));
        for (unsigned i = 0; i < 5; ++i) {
            const bool hold = i >= 3;
            const int64_t start = now;
            assert(request_confirmation(LOCAL_BUTTONS_USB_PRESENCE, start, start + 500000));
            virtual_button_queue_pin_edge(10, start + 30000, true);
            virtual_button_queue_pin_edge(10, start + 90000, false);
            now += 150000;
            local_button_event event;
            assert(local_buttons_take(&event) && event.gesture == BUTTON_CLICK_1);
            assert(finish_confirmation(LOCAL_BUTTONS_USB_PRESENCE, start));
            const int64_t finish = now;
            /* A second tap, then a gesture beginning just inside the window. */
            const int64_t offsets[] = {50000, 999999, 1000000, 999999, 1000000};
            const int64_t down = finish + offsets[i];
            virtual_button_queue_pin_edge(10, down, true);
            if (hold) {
                now = down + 3000000;
            } else {
                virtual_button_queue_pin_edge(10, down + 60000, false);
                now = down + 400000;
            }
            assert(local_buttons_take(&event));
            const steadkey_input_action action = steadkey_input_route_idle(&event, &radio, false, usb, false);
            if (offsets[i] < 1000000) assert(action.kind == STEADKEY_INPUT_NONE);
            else assert(action.kind == (usb ? STEADKEY_INPUT_USB_OTP : STEADKEY_INPUT_BLE_SHORTCUT) &&
                        action.slot == (hold ? (usb ? 1 : STEADKEY_SHORTCUT_LONG) : 0));
            if (hold) {
                virtual_button_queue_pin_edge(10, now + 50000, false);
                now += 100000;
                assert(!local_buttons_take(&event));
            }
        }
    }
}

static void test_main_key(void)
{
    const uint8_t main_pin = 10;
    local_button_event event;
    steadkey_config.confirm_pin = 7;
    assert(local_buttons_select(LOCAL_BUTTONS_IDLE, 0, false));
    assert(virtual_button_touch_mask() == (1u << 7));
    steadkey_config.confirm_pin = UINT8_MAX;
    assert(local_buttons_select(LOCAL_BUTTONS_IDLE, 0, false));
    assert(!virtual_button_touch_mask());
    steadkey_config.confirm_pin = main_pin;
    assert(local_buttons_select(LOCAL_BUTTONS_IDLE, 0, false));
    assert(virtual_button_touch_mask() == (1u << main_pin));
    /* The retired GPIO 7 must not be delivered as the MAIN alias. */
    virtual_button_queue_pin_edge(7, now + 50000, true);
    virtual_button_queue_pin_edge(7, now + 110000, false);
    now += 500000;
    assert(!local_buttons_take(&event));
    for (unsigned taps = 1; taps <= 5; ++taps) {
        for (unsigned click = 0; click < taps; ++click) {
            const int64_t at = now + 50000 + click * 150000;
            virtual_button_queue_pin_edge(main_pin, at, true);
            virtual_button_queue_pin_edge(main_pin, at + 60000, false);
        }
        now += 1200000;
        if (taps <= 3) {
            assert(local_buttons_take(&event) && local_button_is(&event, LOCAL_BUTTON_MAIN) &&
                   event.gesture == BUTTON_CLICK_1 + taps - 1);
            const steadkey_input_action action = steadkey_input_route_idle(
                &event, &(steadkey_input_radio){.live = true}, false, false, false);
            assert(action.kind == STEADKEY_INPUT_BLE_SHORTCUT && action.slot == taps - 1);
        }
        assert(!local_buttons_take(&event));
    }
    const int64_t down = now + 50000;
    virtual_button_queue_pin_edge(main_pin, down, true);
    now = down + 2999999;
    assert(!local_buttons_take(&event));
    now = down + 3000000;
    assert(local_buttons_take(&event) && local_button_is(&event, LOCAL_BUTTON_MAIN) &&
           event.gesture == BUTTON_HOLD_REACHED);
    const steadkey_input_action hold = steadkey_input_route_idle(
        &event, &(steadkey_input_radio){.live = true}, false, false, false);
    assert(hold.kind == STEADKEY_INPUT_BLE_SHORTCUT && hold.slot == STEADKEY_SHORTCUT_LONG);
    virtual_button_queue_pin_edge(main_pin, now + 50000, false);
    now += 100000;
    assert(!local_buttons_take(&event));
    /* For a waiting request the same key is confirmation, never an output. */
    const int64_t since = now;
    assert(request_confirmation(LOCAL_BUTTONS_MANAGEMENT, since, since + 500000));
    /* Saving a new mapping during the wait must not retarget its callback. */
    steadkey_config.confirm_pin = 7;
    assert(virtual_button_touch_mask() == (1u << main_pin));
    virtual_button_queue_pin_edge(main_pin, now + 50000, true);
    virtual_button_queue_pin_edge(main_pin, now + 110000, false);
    now += 160000;
    assert(local_buttons_take(&event) && local_button_is(&event, LOCAL_BUTTON_MAIN) && event.gesture == BUTTON_CLICK_1);
    assert(finish_confirmation(LOCAL_BUTTONS_MANAGEMENT, since));
    assert(virtual_button_touch_mask() == (1u << 7));
    now += 400000;
    assert(!local_buttons_take(&event));
    puts("PASS main key owns output and touch scan; BOOT owns management; both can confirm");
}

static void test_usb_destination_and_boot_fallback(bool usb_only)
{
    const uint8_t boot = board_hardware_boot_pin(), main_pin = 10;
    local_button_event e;
    steadkey_config.confirm_pin = main_pin;
    local_buttons_set_usb_output(true);
    assert(local_buttons_select(LOCAL_BUTTONS_IDLE, 0, usb_only));
    virtual_button_queue_pin_edge(main_pin, now + 50000, true);
    virtual_button_queue_pin_edge(main_pin, now + 110000, false);
    now += 500000;
    assert(local_buttons_take(&e) && local_button_is(&e, LOCAL_BUTTON_USB_OTP) &&
           local_button_is(&e, LOCAL_BUTTON_MAIN) && !local_button_is(&e, LOCAL_BUTTON_BOOT));
    steadkey_config.confirm_pin = UINT8_MAX;
    assert(local_buttons_select(LOCAL_BUTTONS_IDLE, 0, usb_only));
    assert(!virtual_button_touch_mask());
    virtual_button_queue_pin_edge(boot, now + 50000, true);
    virtual_button_queue_pin_edge(boot, now + 110000, false);
    now += 500000;
    assert(local_buttons_take(&e) && local_button_is(&e, LOCAL_BUTTON_USB_OTP) &&
           local_button_is(&e, LOCAL_BUTTON_BOOT) && !local_button_is(&e, LOCAL_BUTTON_MAIN));
    int64_t down = now + 50000;
    virtual_button_queue_pin_edge(boot, down, true);
    now = down + 3000000;
    assert(local_buttons_take(&e) && e.gesture == BUTTON_HOLD_REACHED && local_button_is(&e, LOCAL_BUTTON_USB_OTP));
    now = down + 5100000;
    assert(!local_buttons_take(&e)); /* USB hold cannot also turn Bluetooth on/off. */
    virtual_button_queue_pin_edge(boot, now + 50000, false);
    now += 300000;
    assert(!local_buttons_take(&e));
    local_buttons_set_usb_output(false);
    assert(local_buttons_select(LOCAL_BUTTONS_IDLE, 0, usb_only));
    down = now + 50000;
    virtual_button_queue_pin_edge(boot, down, true);
    now = down + 3000000;
    assert(!local_buttons_take(&e));
    now = down + 5000000;
    if (!usb_only)
        assert(local_buttons_take(&e) && e.gesture == BUTTON_HOLD_REACHED &&
               local_button_is(&e, LOCAL_BUTTON_BOOT) && !local_button_is(&e, LOCAL_BUTTON_USB_OTP));
    assert(!local_buttons_take(&e));
    puts("PASS USB owns text output and BOOT fallback; unplug restores BOOT radio hold");
}

static bool has_idle_binding(const steadkey_input_idle_binding *bindings, size_t count,
    local_button_alias key, button_gesture gesture, uint32_t hold)
{
    for (size_t i = 0; i < count; ++i)
        if (bindings[i].key == key && bindings[i].gesture == gesture && bindings[i].hold_ms == hold) return true;
    return false;
}

static void test_idle_bindings(void)
{
    steadkey_input_idle_binding bindings[STEADKEY_INPUT_IDLE_BINDING_MAX];
    steadkey_input_idle_profile profile = {.boot_hold_ms = 5000, .output_hold_ms = 3000};
    size_t count = steadkey_input_idle_bindings(profile, bindings);
    assert(count == 6 &&
           has_idle_binding(bindings, count, LOCAL_BUTTON_MAIN, BUTTON_CLICK_1, 0) &&
           has_idle_binding(bindings, count, LOCAL_BUTTON_MAIN, BUTTON_CLICK_2, 0) &&
           has_idle_binding(bindings, count, LOCAL_BUTTON_MAIN, BUTTON_CLICK_3, 0) &&
           has_idle_binding(bindings, count, LOCAL_BUTTON_MAIN, BUTTON_HOLD_REACHED, 3000) &&
           has_idle_binding(bindings, count, LOCAL_BUTTON_BOOT, BUTTON_CLICK_5, 0) &&
           has_idle_binding(bindings, count, LOCAL_BUTTON_BOOT, BUTTON_HOLD_REACHED, 5000));

    profile.usb_output = true;
    count = steadkey_input_idle_bindings(profile, bindings);
    assert(count == 4 &&
           has_idle_binding(bindings, count, LOCAL_BUTTON_USB_OTP, BUTTON_CLICK_1, 0) &&
           has_idle_binding(bindings, count, LOCAL_BUTTON_USB_OTP, BUTTON_HOLD_REACHED, 3000) &&
           has_idle_binding(bindings, count, LOCAL_BUTTON_BOOT, BUTTON_CLICK_5, 0) &&
           has_idle_binding(bindings, count, LOCAL_BUTTON_BOOT, BUTTON_HOLD_REACHED, 5000));

    profile.usb_otp_is_boot = true;
    count = steadkey_input_idle_bindings(profile, bindings);
    assert(count == 3 &&
           has_idle_binding(bindings, count, LOCAL_BUTTON_USB_OTP, BUTTON_HOLD_REACHED, 3000) &&
           !has_idle_binding(bindings, count, LOCAL_BUTTON_BOOT, BUTTON_HOLD_REACHED, 5000));

    profile.single_only = true;
    profile.main_is_boot = true;
    profile.boot_hold_ms = 0;
    count = steadkey_input_idle_bindings(profile, bindings);
    assert(count == 2 &&
           has_idle_binding(bindings, count, LOCAL_BUTTON_USB_OTP, BUTTON_CLICK_1, 0) &&
           has_idle_binding(bindings, count, LOCAL_BUTTON_USB_OTP, BUTTON_HOLD_REACHED, 3000));
    profile.single_only = false;
    count = steadkey_input_idle_bindings(profile, bindings);
    assert(count == 3 &&
           has_idle_binding(bindings, count, LOCAL_BUTTON_BOOT, BUTTON_CLICK_5, 0) &&
           has_idle_binding(bindings, count, LOCAL_BUTTON_USB_OTP, BUTTON_CLICK_1, 0) &&
           has_idle_binding(bindings, count, LOCAL_BUTTON_USB_OTP, BUTTON_HOLD_REACHED, 3000));
    puts("PASS idle binding profiles: wireless, USB priority, BOOT fallback and one-key USB");
}

static void test_input_policy(void)
{
    const steadkey_input_radio on = {.switchable = true, .live = true, .bond_ready = true};
    const steadkey_input_radio off = {.switchable = true, .bond_ready = true};
    const steadkey_input_radio management = {
        .switchable = true, .live = true, .bond_ready = true, .management_open = true,
    };
    const steadkey_input_radio pairing = {
        .switchable = true, .live = true, .bond_ready = true, .pairing_open = true,
    };
    const struct {
        unsigned aliases;
        button_gesture gesture;
        const steadkey_input_radio *radio;
        bool waiting, usb, reset;
        steadkey_input_action_kind kind;
        unsigned slot;
    } cases[] = {
        {LOCAL_BUTTON_BOOT | LOCAL_BUTTON_MAIN | LOCAL_BUTTON_USB_OTP, BUTTON_CLICK_5, NULL, false, true, false, STEADKEY_INPUT_OPEN_MANAGEMENT, 0},
        {LOCAL_BUTTON_BOOT, BUTTON_CLICK_5, NULL, true, true, false, STEADKEY_INPUT_NONE, 0},
        {LOCAL_BUTTON_BOOT, BUTTON_CLICK_5, NULL, false, true, true, STEADKEY_INPUT_NONE, 0},
        {LOCAL_BUTTON_BOOT, BUTTON_CLICK_5, &on, false, true, false, STEADKEY_INPUT_OPEN_MANAGEMENT, 0},
        {LOCAL_BUTTON_BOOT, BUTTON_CLICK_5, &off, false, false, false, STEADKEY_INPUT_WAKE_MANAGEMENT, 0},
        {LOCAL_BUTTON_BOOT, BUTTON_CLICK_5, &off, false, false, true, STEADKEY_INPUT_NONE, 0},
        {LOCAL_BUTTON_MAIN, BUTTON_CLICK_5, &on, false, false, false, STEADKEY_INPUT_NONE, 0},
        {LOCAL_BUTTON_BOOT, BUTTON_HOLD_REACHED, &on, false, true, false, STEADKEY_INPUT_PAIR, 0},
        {LOCAL_BUTTON_BOOT | LOCAL_BUTTON_MAIN, BUTTON_HOLD_REACHED, &on, false, false, false, STEADKEY_INPUT_PAIR, 0},
        {LOCAL_BUTTON_BOOT, BUTTON_HOLD_REACHED, &off, false, false, false, STEADKEY_INPUT_RADIO_ON, 0},
        {LOCAL_BUTTON_BOOT, BUTTON_HOLD_REACHED, &management, false, false, false, STEADKEY_INPUT_RADIO_OFF, 0},
        {LOCAL_BUTTON_BOOT, BUTTON_HOLD_REACHED, &management, false, false, true, STEADKEY_INPUT_NONE, 0},
        {LOCAL_BUTTON_MAIN, BUTTON_CLICK_1, &pairing, false, false, false, STEADKEY_INPUT_NONE, 0},
        {LOCAL_BUTTON_MAIN, BUTTON_CLICK_1, &on, true, false, false, STEADKEY_INPUT_NONE, 0},
        {LOCAL_BUTTON_MAIN, BUTTON_CLICK_1, &on, false, true, false, STEADKEY_INPUT_NONE, 0},
        {LOCAL_BUTTON_MAIN | LOCAL_BUTTON_USB_OTP, BUTTON_CLICK_2, &on, false, true, false, STEADKEY_INPUT_NONE, 0},
        {LOCAL_BUTTON_MAIN | LOCAL_BUTTON_USB_OTP, BUTTON_CLICK_1, &on, false, true, false, STEADKEY_INPUT_USB_OTP, 0},
        {LOCAL_BUTTON_MAIN | LOCAL_BUTTON_USB_OTP, BUTTON_CLICK_1, NULL, false, true, false, STEADKEY_INPUT_USB_OTP, 0},
        {LOCAL_BUTTON_BOOT | LOCAL_BUTTON_USB_OTP, BUTTON_HOLD_REACHED, &on, false, true, false, STEADKEY_INPUT_USB_OTP, 1},
        {LOCAL_BUTTON_BOOT | LOCAL_BUTTON_MAIN | LOCAL_BUTTON_USB_OTP, BUTTON_CLICK_1, NULL, false, true, false, STEADKEY_INPUT_USB_OTP_OR_SHORTCUT, 0},
        {LOCAL_BUTTON_BOOT | LOCAL_BUTTON_MAIN | LOCAL_BUTTON_USB_OTP, BUTTON_HOLD_REACHED, NULL, false, true, false, STEADKEY_INPUT_USB_OTP, 1},
    };
    for (unsigned i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
        const local_button_event event = {.aliases = cases[i].aliases, .gesture = cases[i].gesture};
        const steadkey_input_action action = steadkey_input_route_idle(
            &event, cases[i].radio, cases[i].waiting, cases[i].usb, cases[i].reset);
        assert(action.kind == cases[i].kind && action.slot == cases[i].slot);
    }
    puts("PASS common gesture policy: management, confirmation isolation and USB/shortcut routing");
}

int main(int argc, char **argv)
{
    (void)argv;
    const bool usb_only = argc > 1;
    test_idle_bindings();
    test_input_policy();
    if (!business_trace_self_test()) {
        fputs("FAIL business trace: missing nested calls or overflow detection\n", stderr);
        return 1;
    }
    puts("PASS native business trace: nested calls, parse input/result and overflow detection");
    board_hardware_init();
    board_lights(now, false, true, false);
    assert(local_buttons_start(usb_only, usb_only ? 0 : 5000, 3000));
    local_buttons_select(LOCAL_BUTTONS_IDLE, 0, false);
    assert(wait(20000, 60000, 200000, true) == BOARD_TOUCH_CONFIRMED);
    assert(wait(20000, 60000, 200000, false) == BOARD_TOUCH_CONFIRMED);
    assert(wait(20000, 30000, 200000, false) == BOARD_TOUCH_TIMEOUT);

    /* Confirmation must restore idle input, without replaying its own click. */
    local_button_event event;
    assert(!local_buttons_take(&event));
    host_gpio_set_boot(true);
    now += 40000;
    assert(!local_buttons_take(&event));
    now += 20000;
    assert(!local_buttons_take(&event));
    host_gpio_set_boot(false);
    now += 40000;
    assert(!local_buttons_take(&event));
    now += 310000;
    assert(!local_buttons_take(&event));
    assert(!local_buttons_take(&event));

    assert(wait(20000, 100000, 50000, false) == BOARD_TOUCH_CANCELLED);
    host_gpio_set_boot(false);
    assert(!local_buttons_take(&event));
    now += 20000;
    assert(!local_buttons_take(&event));

    now += 400000;
    assert(!local_buttons_take(&event));
    assert(wait(20000, 100000, 50000, false) == BOARD_TOUCH_CANCELLED);
    assert(host_gpio_boot_pressed());
    /* The previous request's release must not satisfy the next request. */
    assert(wait(0, 60000, 200000, false) == BOARD_TOUCH_TIMEOUT);

    host_gpio_set_boot(true);
    now += 400000;
    assert(wait(0, 60000, 200000, false) == BOARD_TOUCH_TIMEOUT);
    assert(wait(20000, 60000, 200000, false) == BOARD_TOUCH_CONFIRMED);

    /* Replace a live asynchronous owner while its key is still down. The old
     * release must neither confirm the replacement nor become a shortcut. */
    local_buttons_select(LOCAL_BUTTONS_USB_PRESENCE, now, false);
    now += 30000;
    host_gpio_set_boot(true);
    assert(!local_buttons_take(&event));
    now += 20000;
    assert(!local_buttons_take(&event));
    const int64_t management_since = now;
    local_buttons_select(LOCAL_BUTTONS_MANAGEMENT, management_since, false);
    assert(!request_confirmation(LOCAL_BUTTONS_SYNC_PRESENCE, now, now + 200000)); /* A synchronous request cannot steal it. */
    now += 30000;
    host_gpio_set_boot(false);
    assert(!local_buttons_take(&event));
    now += 20000;
    assert(!local_buttons_take(&event));

    now += 30000;
    host_gpio_set_boot(true);
    assert(!local_buttons_take(&event));
    now += 20000;
    assert(!local_buttons_take(&event));
    now += 30000;
    host_gpio_set_boot(false);
    assert(!local_buttons_take(&event));
    now += 20000;
    assert(local_buttons_take(&event) && event.gesture == BUTTON_CLICK_1);

    /* on_end restores idle; a BOOT short tap is no longer a shortcut. */
    assert(finish_confirmation(LOCAL_BUTTONS_MANAGEMENT, management_since));
    assert(!local_buttons_take(&event));
    now += 30000;
    host_gpio_set_boot(true);
    assert(!local_buttons_take(&event));
    now += 20000;
    assert(!local_buttons_take(&event));
    now += 30000;
    host_gpio_set_boot(false);
    assert(!local_buttons_take(&event));
    now += 320000;
    assert(!local_buttons_take(&event));
    assert(!local_buttons_take(&event));
    puts("PASS button handoff: replacement rejects held press; on_end restores idle");

    /* The same scheduler composes channels on a multi-light board and preserves
     * dark intervals of the winning sequence on a single-emitter board. */
    now += 100000;
    board_event(LIGHT_AUTH_FAILURE);
    board_lights(now, false, true, false);
    assert(host_gpio_light_mask() == ((1U << LIGHT_RED) | (1U << LIGHT_WHITE)));
    host_gpio_set_exclusive_lights(true);
    board_lights(now, false, true, false);
    assert(host_gpio_light_mask() == (1U << LIGHT_RED));
    now += 150000;
    board_lights(now, false, true, false);
    assert(host_gpio_light_mask() == 0);
    now += 60000;
    board_lights(now, false, true, false);
    assert(host_gpio_light_mask() == (1U << LIGHT_WHITE));

    assert(management_gesture(5, 160, false) == 1);
    assert(management_gesture(3, 160, false) == 0);
    assert(management_gesture(5, 480, false) == 0);
    assert(management_gesture(5, 160, true) == 0);
    puts("PASS physical management gesture with S3 cadence and USB touch priority");
    puts("PASS shared board confirmation: fresh press, cancellation, timeout, exclusive wait, restored lamp");
    test_delayed_handoff(usb_only);
    test_confirmation_key_equivalence();
    test_main_key();
    test_usb_destination_and_boot_fallback(usb_only);
    test_confirmation_quiet_period();
    return 0;
}

void platform_private_link_lock(void) {}
void platform_private_link_unlock(void) {}
