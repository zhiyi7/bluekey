#pragma once
#include <stdbool.h>
#include <stdint.h>

/* USB button and shortcut arbitration. */
bool usb_local_input_waiting_touch(int64_t now);
int64_t usb_local_input_waiting_started(int64_t now);
bool usb_local_input_route_peer_press(int64_t press_started, int64_t now);
bool usb_local_input_link_present(void);
/* A USB disconnect or bus reset ended the link. The input owner applies
 * the notification under its own application gate. */
void usb_local_input_link_ended(void);
bool usb_local_input_queue_otp(unsigned slot);
void usb_local_input_reset_queue(void);
bool usb_local_input_needs_service(void);
void usb_local_input_service(int64_t now);
