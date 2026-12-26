/* S3-only physical trace: observes USB waits and the existing button dispatcher. */
#include "auth/physical_touch.h"
#include "hal/board_hardware.h"
#include "protocol/ctap_wire.h"
#include "protocol/usb_ctaphid_dispatch.h"
#include "input/local_buttons.h"
#include "transport/usb.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include <inttypes.h>
#include <stdio.h>

enum trace_kind { BEGIN, WAIT, BUTTON, DONE, REPLY };
enum { CAPACITY = 96 };
typedef struct { int64_t at; enum trace_kind kind; int value; } touch_event;
static portMUX_TYPE guard = portMUX_INITIALIZER_UNLOCKED;
static unsigned count, dropped, command;
static bool active, ready;
static int64_t last_poll, max_gap;
static touch_event events[CAPACITY];
static TaskHandle_t printer;

static void record_locked(enum trace_kind kind, int value, int64_t at)
{
    if (count == CAPACITY) ++dropped;
    else events[count++] = (touch_event){at, kind, value};
}

static void record(enum trace_kind kind, int value)
{
    portENTER_CRITICAL(&guard);
    if (active) record_locked(kind, value, esp_timer_get_time());
    portEXIT_CRITICAL(&guard);
}

static void print_trace(void *unused)
{
    (void)unused;
    static const char *const names[] = {"dispatch", "wait", "button", "wait_result", "usb_reply"};
    for (;;) {
        ulTaskNotifyTake(pdTRUE, portMAX_DELAY);
        printf("STEADKEY_TOUCH BEGIN command=%02x max_poll_gap_us=%" PRIi64 " lost=%u\n",
               command, max_gap, dropped);
        for (unsigned i = 0; i < count; ++i)
            printf("STEADKEY_TOUCH %" PRIi64 " %s %d\n", events[i].at, names[events[i].kind], events[i].value);
        puts("STEADKEY_TOUCH END");
        fflush(stdout);
        portENTER_CRITICAL(&guard);
        ready = false;
        portEXIT_CRITICAL(&guard);
    }
}

extern void __real_board_hardware_init(void);
void __wrap_board_hardware_init(void)
{
    __real_board_hardware_init();
    (void)xTaskCreate(print_trace, "steadkey_touch", 3072, NULL, tskIDLE_PRIORITY + 1, &printer);
}

extern void __real_steadkey_usb_ctaphid_dispatch(const usb_hid_message *, bool, const char *);
void __wrap_steadkey_usb_ctaphid_dispatch(const usb_hid_message *message, bool gate, const char *loader)
{
    bool owner = false;
    if (printer && message->command == USB_HID_CBOR && message->length &&
        (message->payload[0] == CTAP_AUTHENTICATOR_SELECTION || message->payload[0] == 0x02)) {
        portENTER_CRITICAL(&guard);
        if (!active && !ready) {
            command = message->payload[0];
            count = dropped = 0;
            last_poll = max_gap = 0;
            record_locked(BEGIN, gate, esp_timer_get_time());
            active = owner = true;
        }
        portEXIT_CRITICAL(&guard);
    }
    __real_steadkey_usb_ctaphid_dispatch(message, gate, loader);
    if (owner) {
        portENTER_CRITICAL(&guard);
        active = false;
        ready = true;
        portEXIT_CRITICAL(&guard);
        xTaskNotifyGive(printer);
    }
}

extern board_touch_result __real_wait_for_confirmation(int64_t, bool (*)(void *), void (*)(void *), void *);
board_touch_result __wrap_wait_for_confirmation(int64_t timeout, bool (*service)(void *), void (*pause)(void *), void *context)
{
    record(WAIT, 0);
    const board_touch_result result = __real_wait_for_confirmation(timeout, service, pause, context);
    record(DONE, result);
    return result;
}

extern bool __real_local_buttons_take(local_button_event *);
bool __wrap_local_buttons_take(local_button_event *event)
{
    const bool result = __real_local_buttons_take(event);
    const int64_t now = esp_timer_get_time();
    portENTER_CRITICAL(&guard);
    if (active) {
        if (last_poll && now - last_poll > max_gap) max_gap = now - last_poll;
        last_poll = now;
        if (result) record_locked(BUTTON, event->gesture, event->occurred_us);
    }
    portEXIT_CRITICAL(&guard);
    return result;
}

extern bool __real_usb_hid_send(uint8_t, uint8_t, const uint8_t *, uint16_t, int64_t);
bool __wrap_usb_hid_send(uint8_t interface, uint8_t report_id, const uint8_t *data, uint16_t length, int64_t timeout)
{
    const bool queued = __real_usb_hid_send(interface, report_id, data, length, timeout);
    if (interface == 0 && report_id == 0 && length >= 8 &&
        (data[4] == USB_HID_CBOR || data[4] == USB_HID_ERROR))
        record(REPLY, queued ? data[7] : -1);
    return queued;
}
