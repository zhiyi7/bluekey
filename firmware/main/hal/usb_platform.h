#pragma once

#include <stdbool.h>
#include <stdint.h>

/* Board-specific USB controller, task and event plumbing. */
uint32_t usb_device_serial(void);
void usb_platform_start(void);
#ifdef STEADKEY_USB_WEB
bool usb_platform_web_mode(void);
void usb_platform_detach(void);
void usb_platform_reconnect(bool web);
#endif
void usb_platform_pump(void);
/* Service cancellation and other wire events during a serialized hardware wait. */
void usb_platform_service_wait(void);
bool usb_ccid_card_active(void);
void usb_platform_report_retry(void);
bool usb_platform_hid_try_send(uint8_t interface, uint8_t report_id, const uint8_t *data, uint16_t length);
void usb_platform_wait_activity(void);
void usb_platform_wait_runtime(bool keep_polling);
void usb_platform_idle(void);

bool usb_platform_attached(void);
void usb_platform_set_attached(bool attached);
unsigned usb_platform_reset_epoch(void);
void usb_platform_bump_reset_epoch(void);
/* Board captures the edge even when reset is first seen from an ISR. */
void usb_platform_note_link_end(int64_t at_us, bool in_isr);
int64_t usb_platform_link_end_at(void);
unsigned usb_platform_handled_epoch(void);
void usb_platform_set_handled_epoch(unsigned epoch);
bool usb_platform_take_reset(void);
void usb_platform_note_event(bool reset, bool in_isr);
void usb_platform_bus_event(bool reset, bool disconnect, bool in_isr);

/* Application serialization and arbitration with another transport. */
bool usb_platform_enter_transport(bool needs_application);
bool usb_platform_enter_application(bool has_work);
void usb_platform_leave_application(void);
bool usb_platform_defer_feature_reports(void);
bool usb_platform_shares_application(void);
bool usb_platform_reset_shared_session(void);
/* Snapshot of the board scheduler latch, not a command-admission decision. */
bool usb_platform_touch_waiting(void);
bool usb_platform_touch_cancelled(void);
void usb_platform_begin_touch(void);
void usb_platform_end_touch(void);
uint32_t usb_platform_next_generation(uint32_t *generation);

/* NULL means this board/build does not expose the USB bootloader command. */
const char *usb_platform_bootloader_request(void);
void usb_platform_schedule_bootloader(void);
void usb_platform_poll_bootloader(void);
