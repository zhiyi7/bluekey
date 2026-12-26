#include "input/local_buttons.h"

#include "common/settings_state.h"
#include "hal/board_buttons.h"
#include "hal/board_capabilities.h"
#include "hal/platform_runtime.h"
#include "input/button_dispatch.h"
#include "state_machine/light_state.h"
#include "usecase/local_input_policy.h"

enum { MAX_INPUT_PINS = STEADKEY_CONFIRM_PIN_CAPACITY + 1, MAX_EVENTS = 16 };

static uint8_t pins[MAX_INPUT_PINS], pin_count, active_confirm = UINT8_MAX;
static uint32_t boot_hold_ms, output_hold_ms;
static bool ready, selected, idle_single, overrun;
static bool requested_usb_output, active_usb_output;
static local_button_owner active_owner;
static int64_t active_request, active_deadline, route_boundary, next_boundary;
static int64_t text_quiet_until_us;
/* Only one USB confirmation can own the key. Keep its pending end separately
 * from any subsequent stale transport cleanup. Protected by the platform lock. */
static int64_t usb_claim, usb_ended;
typedef struct {
    local_button_owner owner;
    int64_t since;
    bool single_only;
} input_route;
static input_route restore, next_route;
static bool transition_pending;
static button_binding bindings[2 * BUTTON_GESTURE_COUNT];
static unsigned binding_count;
static local_button_event events[MAX_EVENTS];
static unsigned head, count;

/* Resolve aliases from the route snapshot, never from a mutable setting
 * while consuming an event. A board with just BOOT maps both aliases to it. */
static uint8_t alias_gpio(local_button_alias alias)
{
    switch (alias) {
    case LOCAL_BUTTON_BOOT: return pins[0];
    case LOCAL_BUTTON_MAIN: return pin_count > 1 ? active_confirm : pins[0];
    case LOCAL_BUTTON_USB_OTP:
        if (!active_usb_output) return UINT8_MAX;
        return active_confirm != UINT8_MAX ? active_confirm : pins[0];
    default: return UINT8_MAX;
    }
}

static void enqueue(const button_event *e)
{
    if (count == MAX_EVENTS) { overrun = true; return; }
    if (!overrun) {
        uint8_t aliases = 0;
        if (e->key.gpio == alias_gpio(LOCAL_BUTTON_BOOT)) aliases |= LOCAL_BUTTON_BOOT;
        if (e->key.gpio == alias_gpio(LOCAL_BUTTON_MAIN)) aliases |= LOCAL_BUTTON_MAIN;
        if (e->key.gpio == alias_gpio(LOCAL_BUTTON_USB_OTP)) aliases |= LOCAL_BUTTON_USB_OTP;
        events[(head + count) % MAX_EVENTS] = (local_button_event){
            .aliases = aliases, .gesture = e->key.gesture,
            .started_us = e->started_us, .occurred_us = e->occurred_us, .held_us = e->held_us,
            /* A hold or multi-click can complete well after the quiet period. */
            .suppress_text = e->started_us < text_quiet_until_us
        };
        ++count;
    }
}

bool local_buttons_start(bool single_only, uint32_t boot_ms, uint32_t output_ms)
{
    if (ready) return true;
    if (board_buttons_start() != STEADKEY_OK) return false;
    pins[0] = board_hardware_boot_pin();
    const size_t n = board_hardware_confirm_pins(pins + 1);
    if (n > STEADKEY_CONFIRM_PIN_CAPACITY) return false;
    pin_count = n + 1;
    boot_hold_ms = boot_ms;
    output_hold_ms = output_ms;
    ready = true;
    ready = local_buttons_select(LOCAL_BUTTONS_IDLE, 0, single_only);
    return ready;
}

void local_buttons_set_usb_output(bool connected) { requested_usb_output = connected; }

static uint8_t configured_confirm(void)
{
    const uint8_t pin = steadkey_config.confirm_pin;
    if (pin == UINT8_MAX) return pin;
    for (unsigned i = 1; i < pin_count; ++i)
        if (pins[i] == pin) return pin;
    return UINT8_MAX;
}

static void route_ended(button_binding binding);

static bool bind_gpio(uint8_t gpio, button_gesture gesture, uint32_t hold_ms, bool route_owner)
{
    const button_spec spec = {{gpio, gesture}, hold_ms};
    button_binding *handle = &bindings[binding_count];
    const button_end_action end = route_owner
        ? (button_end_action){BUTTON_END_CALL, route_ended} : (button_end_action){0};
    if (button_dispatch_register_at(spec, enqueue, route_boundary, end, handle) != STEADKEY_OK)
        return false;
    ++binding_count;
    if (gesture == BUTTON_HOLD_REACHED)
        board_buttons_set_hold_ms(gpio, button_dispatch_hold_ms(gpio));
    return true;
}

static bool bind_alias(local_button_alias alias, button_gesture gesture, uint32_t hold_ms, bool route_owner)
{
    const uint8_t gpio = alias_gpio(alias);
    return gpio == UINT8_MAX || bind_gpio(gpio, gesture, hold_ms, route_owner);
}

static bool confirmation_owner(local_button_owner owner)
{
    return owner == LOCAL_BUTTONS_PAIRING || owner == LOCAL_BUTTONS_MANAGEMENT ||
        owner == LOCAL_BUTTONS_USB_PRESENCE || owner == LOCAL_BUTTONS_SYNC_PRESENCE;
}

/* Every confirmation owner accepts the same physical keys. BOOT carries
 * the sole end callback for the route, regardless of which key completes it. */
static bool bind_confirmation(void)
{
    const uint8_t boot = alias_gpio(LOCAL_BUTTON_BOOT);
    const uint8_t main = alias_gpio(LOCAL_BUTTON_MAIN);
    return bind_gpio(boot, BUTTON_CLICK_1, 0, true) &&
        (main == UINT8_MAX || main == boot || bind_gpio(main, BUTTON_CLICK_1, 0, false));
}

static void clear_route(void)
{
    for (unsigned i = 0; i < binding_count; ++i) (void)button_dispatch_clear(bindings[i]);
    binding_count = head = count = 0;
    overrun = false;
    for (unsigned i = 0; i < pin_count; ++i) board_buttons_set_hold_ms(pins[i], 0);
}

static void install_route(input_route route, int64_t boundary)
{
    const local_button_owner owner = route.owner;
    const int64_t since = route.since;
    const bool single_only = route.single_only;
    /* Drain old edges only. An IRQ that arrived after the transition stays
     * queued, even when the worker services this transition late. */
    if (boundary < route_boundary) boundary = route_boundary;
    int64_t gap = -1;
    board_buttons_service_through(boundary, NULL, &gap);
    route_boundary = gap > boundary ? gap : boundary;
    clear_route();
    button_dispatch_discard_through(route_boundary);
    board_buttons_set_single_only(owner != LOCAL_BUTTONS_IDLE || single_only);
    board_buttons_set_click_ms(steadkey_config.click_ms);
    active_owner = owner;
    active_request = since;
    platform_private_link_lock();
    usb_claim = owner == LOCAL_BUTTONS_USB_PRESENCE ? since : 0;
    usb_ended = 0;
    platform_private_link_unlock();
    active_deadline = 0;
    idle_single = single_only;
    if (owner == LOCAL_BUTTONS_IDLE) {
        active_confirm = configured_confirm();
        active_usb_output = requested_usb_output;
        board_buttons_set_main_key(active_confirm);
    }
    selected = true;

    if (confirmation_owner(owner)) {
        if (!bind_confirmation()) goto fail;
        board_confirmation_indicator(true, platform_time_us());
        return;
    }
    board_confirmation_indicator(false, platform_time_us());
    if (owner == LOCAL_BUTTONS_SUPPRESSED) return;
    const steadkey_input_idle_profile profile = {
        .single_only = single_only, .usb_output = active_usb_output,
        .main_is_boot = alias_gpio(LOCAL_BUTTON_BOOT) == alias_gpio(LOCAL_BUTTON_MAIN),
        .usb_otp_is_boot = alias_gpio(LOCAL_BUTTON_USB_OTP) == alias_gpio(LOCAL_BUTTON_BOOT),
        .boot_hold_ms = boot_hold_ms, .output_hold_ms = output_hold_ms,
    };
    steadkey_input_idle_binding idle[STEADKEY_INPUT_IDLE_BINDING_MAX];
    const size_t idle_count = steadkey_input_idle_bindings(profile, idle);
    for (size_t i = 0; i < idle_count; ++i)
        if (!bind_alias(idle[i].key, idle[i].gesture, idle[i].hold_ms, false)) goto fail;
    return;
fail:
    clear_route();
    selected = false;
    board_confirmation_indicator(false, platform_time_us());
}

/* Sole path that gives a temporary route back. The route's first binding
 * owns the end callback; all other bindings are removed in install_route. */
static void route_ended(button_binding binding)
{
    if (!binding_count || bindings[0].generation != binding.generation) return;
    const input_route route = transition_pending ? next_route : restore;
    transition_pending = false;
    install_route(route, next_boundary);
}

static bool select_at(local_button_owner owner, int64_t since, bool single_only, int64_t boundary)
{
    if (!ready) return false;
    if (selected && owner == active_owner && since == active_request &&
        single_only == idle_single && (owner != LOCAL_BUTTONS_IDLE ||
            (active_confirm == configured_confirm() && active_usb_output == requested_usb_output))) {
        board_buttons_set_click_ms(steadkey_config.click_ms);
        return true;
    }
    const input_route desired = {owner, since, single_only};
    next_boundary = boundary;
    if (selected && active_owner != LOCAL_BUTTONS_IDLE && binding_count) {
        next_route = desired;
        transition_pending = true;
        if (button_dispatch_finish(bindings[0]) != STEADKEY_OK) {
            transition_pending = false;
            return false;
        }
        return selected;
    }
    install_route(desired, boundary);
    return selected;
}

bool local_buttons_select(local_button_owner owner, int64_t since, bool single_only)
{
    return select_at(owner, since, single_only, platform_time_us());
}

static void route_event(const button_event *event)
{
    /* The application consumes queued data only; never keep callback pointers. */
    if (selected && !overrun && event->started_us > active_request)
        (void)button_dispatch_event(event);
}

bool local_buttons_take_through(local_button_event *event, int64_t through)
{
    if (!ready || !selected || !event) return false;
    int64_t gap = -1;
    board_buttons_consume_through(through, route_event, &gap);
    if (gap >= 0 || overrun) {
        button_dispatch_discard_through(platform_time_us());
        board_buttons_set_single_only(active_owner != LOCAL_BUTTONS_IDLE || idle_single);
        head = count = 0;
        overrun = false;
        return false;
    }
    if (!count) return false;
    *event = events[head];
    head = (head + 1) % MAX_EVENTS;
    --count;
    return true;
}

bool local_buttons_take(local_button_event *event)
{
    return local_buttons_take_through(event, INT64_MAX);
}

bool local_buttons_waiting_confirmation(void)
{
    return selected && confirmation_owner(active_owner);
}

bool finish_confirmation(local_button_owner owner, int64_t since)
{
    if (!confirmation_owner(owner) || !local_buttons_owns(owner, since) || !binding_count) return false;
    next_boundary = platform_time_us();
    if (button_dispatch_finish(bindings[0]) != STEADKEY_OK || !selected) return false;
    text_quiet_until_us = next_boundary + INT64_C(1000000);
    return true;
}

bool local_buttons_owns(local_button_owner owner, int64_t since)
{
    return selected && active_owner == owner && active_request == since;
}

bool request_confirmation(local_button_owner owner, int64_t since, int64_t deadline)
{
    if (!confirmation_owner(owner)) return false;
    const int64_t now = platform_time_us();
    local_buttons_expire(now);
    if (!since || deadline <= now || since > now) return false;
    if (local_buttons_owns(owner, since)) {
        active_deadline = deadline;
        return true;
    }
    if (local_buttons_waiting_confirmation() || since < route_boundary) return false;
    const input_route previous = {selected ? active_owner : LOCAL_BUTTONS_IDLE,
                                 selected ? active_request : 0, idle_single};
    if (!select_at(owner, since, idle_single, since)) {
        (void)select_at(previous.owner, previous.since, previous.single_only, since);
        return false;
    }
    restore = previous;
    active_deadline = deadline;
    return true;
}

void local_buttons_end(local_button_owner owner, int64_t since, int64_t at)
{
    if (!since || at < since) return;
    if (local_buttons_owns(owner, since)) {
        next_boundary = at;
        (void)button_dispatch_finish(bindings[0]);
        return;
    }
    /* SMP can open and close between worker wakes. An input made during
     * that unobserved wait must not fall through to a shortcut. An already
     * finished wait has crossed its start and must not clear input again. */
    if (owner == LOCAL_BUTTONS_PAIRING && selected && active_owner == LOCAL_BUTTONS_IDLE &&
        since > route_boundary)
        install_route((input_route){LOCAL_BUTTONS_IDLE, 0, idle_single}, at);
}

void local_buttons_post_end(local_button_owner owner, int64_t since, int64_t at)
{
    if (owner != LOCAL_BUTTONS_USB_PRESENCE || at <= 0) return;
    platform_private_link_lock();
    if (usb_claim && at >= usb_claim && (!since || since == usb_claim) && (!usb_ended || at < usb_ended))
        usb_ended = at;
    platform_private_link_unlock();
}

void local_buttons_expire(int64_t now)
{
    platform_private_link_lock();
    const int64_t ended = usb_ended;
    const int64_t request = usb_claim;
    platform_private_link_unlock();
    if (ended && ended <= now)
        local_buttons_end(LOCAL_BUTTONS_USB_PRESENCE, request,
                          active_deadline && active_deadline < ended ? active_deadline : ended);
    if (active_deadline && now >= active_deadline)
        local_buttons_end(active_owner, active_request, active_deadline);
}

int64_t local_buttons_deadline(void)
{
    const int64_t hardware_due = selected && active_owner != LOCAL_BUTTONS_SUPPRESSED
        ? board_buttons_next_deadline_us() : -1;
    if (!active_deadline || (hardware_due >= 0 && hardware_due < active_deadline)) return hardware_due;
    return active_deadline;
}
