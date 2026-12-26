#include "ble_credit_trace.h"

#include <stdbool.h>
#include <inttypes.h>
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "os/os_mbuf.h"

enum { HCI_COMPLETED_PACKETS = 0x13, DRAIN_US = 400000 };

typedef struct {
    bool active;
    uint16_t handle;
    int64_t start, first, last, deadline;
    uint32_t events, packets, single, multi, max_batch;
    uint32_t short_gap, interval_gap, long_gap;
    uint32_t handed_off, max_in_flight, rejected, other_packets;
} credit_trace;

static portMUX_TYPE trace_mux = portMUX_INITIALIZER_UNLOCKED;
static credit_trace trace;

void steadkey_ble_credit_trace_begin(uint16_t handle)
{
    const int64_t now = esp_timer_get_time();
    portENTER_CRITICAL(&trace_mux);
    trace = (credit_trace){.active = true, .handle = handle, .start = now};
    portEXIT_CRITICAL(&trace_mux);
}

void steadkey_ble_credit_trace_finish(void)
{
    const int64_t deadline = esp_timer_get_time() + DRAIN_US;
    portENTER_CRITICAL(&trace_mux);
    if (trace.active) trace.deadline = deadline;
    portEXIT_CRITICAL(&trace_mux);
}

void steadkey_ble_credit_trace_poll(void)
{
    const int64_t now = esp_timer_get_time();
    credit_trace summary = {0};
    portENTER_CRITICAL(&trace_mux);
    if (trace.active && trace.deadline && now >= trace.deadline) {
        summary = trace;
        trace.active = false;
    }
    portEXIT_CRITICAL(&trace_mux);
    if (summary.active) {
        ESP_LOGI("steadkey", "BLE TX credits: %" PRIu32 " events, %" PRIu32 " ACL packets, "
                 "%" PRIu32 " single, %" PRIu32 " multi, max %" PRIu32
                 ", gaps <10ms/10-20ms/>20ms=%" PRIu32 "/%" PRIu32 "/%" PRIu32
                 ", first %" PRIi64 " us, span %" PRIi64 " us; "
                 "handed_off=%" PRIu32 " max_in_flight=%" PRIu32 " rejected=%" PRIu32 " other_handle_packets=%" PRIu32,
                 summary.events, summary.packets, summary.single, summary.multi, summary.max_batch,
                 summary.short_gap, summary.interval_gap, summary.long_gap,
                 summary.events ? summary.first - summary.start : 0,
                 summary.events ? summary.last - summary.first : 0,
                 summary.handed_off, summary.max_in_flight, summary.rejected, summary.other_packets);
    }
}

struct ble_hci_ev;
int __real_ble_hs_hci_evt_process(struct ble_hci_ev *);

int __wrap_ble_hs_hci_evt_process(struct ble_hci_ev *event)
{
    const uint8_t *wire = (const uint8_t *)event;
    /* HCI event header is code + parameter length. Read only the flow
     * control event's handle and counts, then pass the original unchanged. */
    if (wire && wire[0] == HCI_COMPLETED_PACKETS && wire[1] >= 1) {
        const unsigned handles = wire[2];
        if (wire[1] == 1 + 4 * handles) {
            const int64_t now = esp_timer_get_time();
            portENTER_CRITICAL(&trace_mux);
            if (trace.active && (!trace.deadline || now < trace.deadline)) {
                uint32_t packets = 0;
                for (unsigned i = 0; i < handles; ++i) {
                    const uint8_t *entry = &wire[3 + 4 * i];
                    const uint16_t handle = (uint16_t)entry[0] | ((uint16_t)entry[1] << 8);
                    uint16_t count = (uint16_t)entry[2] | ((uint16_t)entry[3] << 8);
                    if (handle == trace.handle) packets += count;
                    else trace.other_packets += count;
                }
                if (packets) {
                    if (!trace.events) trace.first = now;
                    else if (now - trace.last < 10000) trace.short_gap++;
                    else if (now - trace.last <= 20000) trace.interval_gap++;
                    else trace.long_gap++;
                    trace.last = now;
                    trace.events++;
                    trace.packets += packets;
                    if (packets == 1) trace.single++;
                    else trace.multi++;
                    if (packets > trace.max_batch) trace.max_batch = packets;
                }
            }
            portEXIT_CRITICAL(&trace_mux);
        }
    }
    return __real_ble_hs_hci_evt_process(event);
}

extern int __real_ble_transport_to_ll_acl_impl(struct os_mbuf *);

int __wrap_ble_transport_to_ll_acl_impl(struct os_mbuf *buffer)
{
    uint8_t header[2];
    const bool has_handle = buffer && os_mbuf_copydata(buffer, 0, sizeof(header), header) == 0;
    const uint16_t handle = has_handle ?
        ((uint16_t)header[0] | ((uint16_t)header[1] << 8)) & 0x0fff : 0xffff;
    const int rc = __real_ble_transport_to_ll_acl_impl(buffer);
    if (has_handle) {
        const int64_t now = esp_timer_get_time();
        portENTER_CRITICAL(&trace_mux);
        if (trace.active && trace.handle == handle && (!trace.deadline || now < trace.deadline)) {
            if (!rc) {
                trace.handed_off++;
                const uint32_t in_flight = trace.handed_off > trace.packets ?
                                           trace.handed_off - trace.packets : 0;
                if (in_flight > trace.max_in_flight) trace.max_in_flight = in_flight;
            } else {
                trace.rejected++;
            }
        }
        portEXIT_CRITICAL(&trace_mux);
    }
    return rc;
}
