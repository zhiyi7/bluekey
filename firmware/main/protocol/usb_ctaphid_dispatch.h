#pragma once

#include "protocol/usb_ctaphid_link.h"

void steadkey_usb_ctaphid_send_init(const usb_hid_link_event *event);
bool steadkey_usb_ctaphid_device_info_ready(void);
bool steadkey_usb_ctaphid_can_run_early(const usb_hid_message *message);
void steadkey_usb_ctaphid_dispatch(const usb_hid_message *message, bool have_gate, const char *bootloader_request);
