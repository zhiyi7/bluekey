#pragma once

#include <stdbool.h>
#include <stdint.h>

/* USB protocol and application-gate worker. */
void steadkey_usb_worker_start(int64_t boot_time);
void steadkey_usb_worker_poll(void);
bool steadkey_usb_worker_needs_idle_tick(void);
