#pragma once

#include <stdbool.h>
#include <stddef.h>
#include "auth/ctap_context.h"

bool usb_fido_u2f_admitted(bool enabled, bool vault_available, bool reset_in_progress);
bool usb_management_bootloader_admitted(bool reset_in_progress);
bool usb_fido_device_info_ready(void);
uint16_t usb_fido_advertised_apps(void);
bool usb_fido_cbor_admitted(void);
bool usb_fido_u2f_request_admitted(void);
bool usb_management_enter_bootloader(void);
void steadkey_usb_fido_wink(void);
bool steadkey_usb_fido_link_reset_pending(void);

bool steadkey_usb_interaction_busy(void);
bool steadkey_usb_fido_cancelled(void *context);
void steadkey_usb_fido_startup_window(int64_t boot_time);
void steadkey_usb_fido_open_channel(size_t slot);
void steadkey_usb_fido_clear_channels(void);
#ifdef STEADKEY_USB_WEB
ctap_pin_cache *usb_web_grant(void);
void usb_web_new_grant(void);
ctap_ui usb_web_context(const uint8_t peer[CTAP_PEER_ID_SIZE], uint16_t max_frame,
                        bool (*cancelled)(void *));
bool usb_web_requested(void);
void usb_web_open_window(void);
int64_t usb_web_window_until(void);
void usb_web_close_window(void);
#endif
ctap_ui steadkey_usb_fido_context(size_t slot, uint16_t max_frame);
void steadkey_usb_fido_expire_grants(int64_t now);
/* Called by either peer while it holds application ownership. */
size_t usb_fido_pin_cache_capacity(void);
size_t usb_fido_pin_caches(ctap_pin_cache *out, size_t capacity);
