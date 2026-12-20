#pragma once

#include "protocol/usb_ctaphid_link.h"

void bluekey_usb_ctaphid_send_init(const usb_hid_link_event *event);
bool bluekey_usb_ctaphid_device_info_ready(void);
bool bluekey_usb_ctaphid_can_run_early(const usb_hid_message *message);
void bluekey_usb_ctaphid_dispatch(const usb_hid_message *message, bool have_gate, const char *bootloader_request);
