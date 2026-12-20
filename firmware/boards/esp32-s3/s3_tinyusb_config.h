#pragma once

#define CFG_TUSB_MCU OPT_MCU_ESP32S3
#define CFG_TUSB_OS OPT_OS_FREERTOS
#define CFG_TUSB_OS_INC_PATH freertos/
#define CFG_TUSB_RHPORT0_MODE (OPT_MODE_DEVICE | OPT_MODE_FULL_SPEED)
#define CFG_TUD_ENABLED 1
#define CFG_TUD_ENDPOINT0_SIZE 64
#define CFG_TUD_HID 2
#define CFG_TUD_HID_EP_BUFSIZE 64
#define CFG_TUD_TASK_QUEUE_SZ 32
/* The internal S3 USB PHY is Full Speed; keep the validated FIFO driver
 * rather than permitting DMA into buffers with unverified placement. */
#define CFG_TUD_DWC2_DMA_ENABLE 0
