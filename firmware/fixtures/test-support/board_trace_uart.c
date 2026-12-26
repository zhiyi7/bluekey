#include "protocol/private_record.h"
#include "board_trace_scope.h"
#include "business_trace.h"
#include "auth/private_session.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#include <inttypes.h>
#include <stdatomic.h>
#include <stdio.h>

static atomic_flag busy = ATOMIC_FLAG_INIT;
static TaskHandle_t printer;
static const char *entry_name;
static size_t input_bytes, output_bytes;
static business_trace_view completed;

static void serial_report(void *unused)
{
    (void)unused;
    for (;;) {
        ulTaskNotifyTake(pdTRUE, portMAX_DELAY);
        printf("STEADKEY_TRACE BEGIN %s input=%zu output=%zu calls=%zu values=%zu complete=%u\n",
               entry_name, input_bytes, output_bytes, completed.count, completed.value_count,
               (unsigned)!completed.incomplete);
        for (size_t i = 0; i < completed.count; ++i)
            printf("STEADKEY_TRACE CALL %c %08" PRIxPTR "\n", completed.entering[i] ? '+' : '-', completed.functions[i]);
        for (size_t i = 0; i < completed.value_count; ++i) {
            const business_value_event *event = &completed.values[i];
            /* The serial sink need not expose credential or session bytes.
             * For CTAP expose the response status rather than the response body. */
            printf("STEADKEY_TRACE VALUE %u in=%zu out=%zu ok=%u command=%02x status=%02x\n", event->kind,
                   event->input_length, event->output_length, (unsigned)event->success,
                   event->kind == BUSINESS_VALUE_CTAP && event->input_length ? (unsigned)event->input[0] : 0,
                   event->kind == BUSINESS_VALUE_CTAP && event->output_length ? (unsigned)event->output[0] : 0);
        }
        puts("STEADKEY_TRACE END");
        fflush(stdout);
        atomic_flag_clear_explicit(&busy, memory_order_release);
    }
}

bool board_trace_enter(const char *entry, size_t length)
{
    if (atomic_flag_test_and_set_explicit(&busy, memory_order_acquire)) return false;
    if ((!printer && xTaskCreate(serial_report, "steadkey_trace", 4096, NULL, tskIDLE_PRIORITY + 1, &printer) != pdPASS) ||
        !business_trace_begin()) {
        atomic_flag_clear_explicit(&busy, memory_order_release);
        return false;
    }
    entry_name = entry;
    input_bytes = length;
    return true;
}

void board_trace_leave(bool owner, size_t length)
{
    if (!owner) return;
    completed = business_trace_end();
    output_bytes = length;
    xTaskNotifyGive(printer);
}

extern void __real_steadkey_private_receive(const steadkey_private_link *, const uint8_t *, size_t,
                                           steadkey_private_dispatch, steadkey_private_send_record, void *);
void __wrap_steadkey_private_receive(const steadkey_private_link *link, const uint8_t *record, size_t length,
                                   steadkey_private_dispatch dispatch, steadkey_private_send_record send,
                                   void *context)
{
    bool owner = board_trace_enter("private.receive", length);
    __real_steadkey_private_receive(link, record, length, dispatch, send, context);
    board_trace_leave(owner, 0);
}
