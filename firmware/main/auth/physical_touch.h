#pragma once

#include <stdbool.h>
#include <stdint.h>

typedef enum { BOARD_TOUCH_CONFIRMED, BOARD_TOUCH_CANCELLED, BOARD_TOUCH_TIMEOUT } board_touch_result;
/* Call under the existing application gate. service checks the requesting session
 * and advances its transport; pause yields to that transport before the next poll. */
board_touch_result wait_for_confirmation(int64_t timeout_us, bool (*service)(void *),
                                        void (*pause)(void *), void *context);
