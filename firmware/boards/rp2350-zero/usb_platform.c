#include "common/usb_serial.h"
#include "protocol/usb_device.h"
#include "hal/usb_platform.h"
#include "hal/platform_runtime.h"
#include "protocol/usb_dispatch.h"
#include "tusb.h"
#include "hardware/sync.h"
#include "pico/time.h"
#include "pico/unique_id.h"

uint32_t usb_device_serial(void)
{
    pico_unique_board_id_t id;
    pico_get_unique_board_id(&id);
    return steadkey_usb_serial_from_id(id.id, sizeof(id.id));
}

static volatile bool bus_reset;
static int64_t link_end_at;
void usb_platform_note_link_end(int64_t at_us, bool in_isr)
{
    (void)in_isr;
    const uint32_t flags = save_and_disable_interrupts();
    if (usb_platform_reset_epoch() == usb_platform_handled_epoch() || !link_end_at)
        link_end_at = at_us;
    restore_interrupts(flags);
}

int64_t usb_platform_link_end_at(void)
{
    const uint32_t flags = save_and_disable_interrupts();
    const int64_t at = link_end_at;
    restore_interrupts(flags);
    return at;
}

bool usb_platform_take_reset(void)
{
    uint32_t flags = save_and_disable_interrupts();
    bool reset = bus_reset;
    bus_reset = false;
    restore_interrupts(flags);
    return reset;
}

void usb_platform_note_event(bool reset, bool in_isr)
{
    (void)in_isr;
    if (reset) bus_reset = true;
}

void usb_platform_bus_event(bool reset, bool disconnect, bool in_isr)
{
    if (reset || disconnect) {
        usb_platform_note_link_end(platform_time_us(), in_isr);
        usb_platform_set_attached(false);
        usb_platform_bump_reset_epoch();
    }
    usb_platform_note_event(reset, in_isr);
}

void usb_platform_start(void) { tusb_init(); }
void usb_platform_pump(void) { tud_task(); }
void usb_platform_report_retry(void) {}

bool usb_platform_enter_transport(bool needs_application) { (void)needs_application; return true; }
bool usb_platform_enter_application(bool has_work) { (void)has_work; return true; }
void usb_platform_leave_application(void) {}
bool usb_platform_defer_feature_reports(void) { return false; }
bool usb_platform_shares_application(void) { return false; }
bool usb_platform_reset_shared_session(void) { return true; }
bool usb_platform_touch_waiting(void) { return false; }
bool usb_platform_touch_cancelled(void) { return false; }
void usb_platform_begin_touch(void) {}
void usb_platform_end_touch(void) {}

uint32_t usb_platform_next_generation(uint32_t *generation)
{
    if (++*generation == 0) ++*generation;
    return *generation;
}

void usb_platform_wait_runtime(bool keep_polling) { (void)keep_polling; }

void usb_platform_wait_activity(void)
{
    /* Single-core USB must keep servicing the link during physical-touch waits. */
    const int64_t end = platform_time_us() + INT64_C(2000);
    do {
        usb_platform_service_wait();
        sleep_us(500);
    } while (platform_time_us() < end);
}
void usb_platform_idle(void) { sleep_us(200); }

#ifndef STEADKEY_DISABLE_USB_BOOTSEL
#include "hardware/flash.h"
#include "hardware/regs/addressmap.h"
#include "hardware/regs/otp_data.h"
#include "hardware/structs/psm.h"
#include "hardware/structs/watchdog.h"
#include "pico/bootrom.h"

static bool scratch_boot_disabled(void)
{
    const volatile uint32_t *otp_raw = (const volatile uint32_t *)OTP_DATA_RAW_BASE;
    uint32_t r0 = otp_raw[OTP_DATA_BOOT_FLAGS0_ROW];
    uint32_t r1 = otp_raw[OTP_DATA_BOOT_FLAGS0_R1_ROW];
    uint32_t r2 = otp_raw[OTP_DATA_BOOT_FLAGS0_R2_ROW];
    uint32_t flags0 = (r0 & r1) | (r1 & r2) | (r0 & r2);
    return (flags0 & (OTP_DATA_BOOT_FLAGS0_DISABLE_WATCHDOG_SCRATCH_BITS |
                      OTP_DATA_BOOT_FLAGS0_DISABLE_POWER_SCRATCH_BITS)) != 0;
}

static void __no_inline_not_in_flash_func(enter_bootsel_via_erase)(void)
{
    save_and_disable_interrupts();
    flash_range_erase(0, FLASH_SECTOR_SIZE);
    hw_clear_bits(&watchdog_hw->ctrl, WATCHDOG_CTRL_ENABLE_BITS);
    hw_set_bits(&psm_hw->wdsel, PSM_WDSEL_BITS & ~(PSM_WDSEL_ROSC_BITS | PSM_WDSEL_XOSC_BITS));
    hw_clear_bits(&watchdog_hw->ctrl,
                  WATCHDOG_CTRL_PAUSE_DBG0_BITS | WATCHDOG_CTRL_PAUSE_DBG1_BITS | WATCHDOG_CTRL_PAUSE_JTAG_BITS);
    hw_set_bits(&watchdog_hw->ctrl, WATCHDOG_CTRL_TRIGGER_BITS);
    for (;;) tight_loop_contents();
}

static void enter_bootloader(void)
{
    if (scratch_boot_disabled()) enter_bootsel_via_erase();
    reset_usb_boot(0, 0);
}

static int64_t bootsel_at;
const char *usb_platform_bootloader_request(void) { return "SteadKey RP2350-Zero BOOTSEL v1"; }
void usb_platform_schedule_bootloader(void) { bootsel_at = platform_time_us() + 30000; }
void usb_platform_poll_bootloader(void)
{
    if (bootsel_at && platform_time_us() >= bootsel_at) enter_bootloader();
}
#else
const char *usb_platform_bootloader_request(void) { return NULL; }
void usb_platform_schedule_bootloader(void) {}
void usb_platform_poll_bootloader(void) {}
#endif
uint32_t platform_usb_serial(void) { return usb_device_serial(); }
void platform_schedule_bootloader(void) { usb_platform_schedule_bootloader(); }
