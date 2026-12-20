#include "auth/physical_touch.h"
#include "hal/platform_runtime.h"
#include "input/local_buttons.h"
#include "state_machine/light_state.h"
#include <stddef.h>

static bool touch_active;

board_touch_result wait_for_confirmation(int64_t timeout_us, bool (*service)(void *),
                                        void (*pause)(void *), void *context)
{
    if (touch_active) return BOARD_TOUCH_CANCELLED;
    int64_t start = platform_time_us();
    int64_t deadline = start + timeout_us;
    if (!request_confirmation(LOCAL_BUTTONS_SYNC_PRESENCE, start, deadline)) return BOARD_TOUCH_CANCELLED;
    touch_active = true;
    board_touch_result result = BOARD_TOUCH_TIMEOUT;
    while (platform_time_us() < deadline) {
        if (!service(context)) {
            result = BOARD_TOUCH_CANCELLED;
            break;
        }
        int64_t now = platform_time_us();
        if (now >= deadline) break;
        board_lights_tick(now);
        local_button_event event;
        if (local_buttons_take(&event) && event.gesture == BUTTON_CLICK_1) {
            result = BOARD_TOUCH_CONFIRMED;
            break;
        }
        pause(context);
    }
    if (result == BOARD_TOUCH_TIMEOUT)
        local_buttons_end(LOCAL_BUTTONS_SYNC_PRESENCE, start, deadline);
    else if (result == BOARD_TOUCH_CONFIRMED) {
        if (!finish_confirmation(LOCAL_BUTTONS_SYNC_PRESENCE, start)) result = BOARD_TOUCH_CANCELLED;
    } else {
        local_buttons_end(LOCAL_BUTTONS_SYNC_PRESENCE, start, platform_time_us());
    }
    touch_active = false;
    return result;
}
