#pragma once

#include <stdbool.h>
#include <stdint.h>

/* Portable wait/yield and link-liveness primitives for presence confirmation. */
void platform_touch_begin(void);
void platform_touch_end(void);
bool platform_touch_cancelled(void);
void platform_wait_service(void);
void platform_wait_activity(void);
bool platform_shares_application(void);
bool platform_link_active(void);
bool platform_link_reset_pending(void);
uint32_t platform_next_generation(uint32_t *generation);
bool usb_ccid_card_active(void);
