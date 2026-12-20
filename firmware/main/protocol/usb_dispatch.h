#pragma once

#include <stdbool.h>
#include <stdint.h>

/* USB protocol and application-gate worker. */
void bluekey_usb_worker_start(int64_t boot_time);
void bluekey_usb_worker_poll(void);
bool bluekey_usb_worker_needs_idle_tick(void);
