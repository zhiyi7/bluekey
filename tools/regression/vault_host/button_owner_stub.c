/* Isolated protocol tests do not own a GPIO dispatcher. The handoff itself
 * is exercised with real bindings in board_interaction_test. */
#include "input/local_buttons.h"

bool request_confirmation(local_button_owner owner, int64_t since, int64_t deadline)
{
    (void)owner;
    return deadline > since;
}

void local_buttons_end(local_button_owner owner, int64_t since, int64_t at)
{
    (void)owner; (void)since; (void)at;
}

int64_t button_owner_test_link_end_at;

void local_buttons_post_end(local_button_owner owner, int64_t since, int64_t at)
{
    if (owner == LOCAL_BUTTONS_USB_PRESENCE && !since)
        button_owner_test_link_end_at = at;
}
