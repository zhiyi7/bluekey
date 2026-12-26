#include "business_trace.h"

#include <stdatomic.h>

static uintptr_t functions[STEADKEY_BUSINESS_TRACE_CAPACITY];
static uint8_t entering[STEADKEY_BUSINESS_TRACE_CAPACITY];
static size_t count, value_count;
static business_value_event values[BUSINESS_VALUE_CAPACITY];
static atomic_flag lock = ATOMIC_FLAG_INIT;
static atomic_bool enabled;
static atomic_bool lost;

bool business_trace_begin(void)
{
    if (atomic_flag_test_and_set_explicit(&lock, memory_order_acquire)) return false;
    const bool ready = !atomic_load_explicit(&enabled, memory_order_relaxed);
    if (ready) {
        count = value_count = 0;
        atomic_store_explicit(&lost, false, memory_order_relaxed);
        atomic_store_explicit(&enabled, true, memory_order_release);
    }
    atomic_flag_clear_explicit(&lock, memory_order_release);
    return ready;
}

business_trace_view business_trace_end(void)
{
    if (atomic_flag_test_and_set_explicit(&lock, memory_order_acquire)) {
        /* A concurrent callback can invalidate this report; it must not
         * leave the capture armed and wedge the next request. */
        atomic_store_explicit(&enabled, false, memory_order_release);
        return (business_trace_view){.incomplete = true};
    }
    const bool was_enabled = atomic_exchange_explicit(&enabled, false, memory_order_acq_rel);
    const business_trace_view result = {functions, entering, count,
        !was_enabled || atomic_load_explicit(&lost, memory_order_relaxed), values, value_count};
    atomic_flag_clear_explicit(&lock, memory_order_release);
    return result;
}

/* This translation unit is not compiled with -finstrument-functions. The
 * attributes keep the hook recursion-safe even with externally supplied flags. */
static void __attribute__((no_instrument_function)) record(const void *function, bool entry)
{
    if (!atomic_load_explicit(&enabled, memory_order_acquire)) return;
    if (atomic_flag_test_and_set_explicit(&lock, memory_order_acquire)) {
        atomic_store_explicit(&lost, true, memory_order_relaxed);
        return;
    }
    if (atomic_load_explicit(&enabled, memory_order_relaxed)) {
        if (count == STEADKEY_BUSINESS_TRACE_CAPACITY) {
            atomic_store_explicit(&lost, true, memory_order_relaxed);
        } else {
            functions[count] = (uintptr_t)function;
            entering[count++] = entry;
        }
    }
    atomic_flag_clear_explicit(&lock, memory_order_release);
}

void __attribute__((no_instrument_function)) __cyg_profile_func_enter(void *function, void *caller)
{
    (void)caller;
    record(function, true);
}

void __attribute__((no_instrument_function)) __cyg_profile_func_exit(void *function, void *caller)
{
    (void)caller;
    record(function, false);
}

bool business_trace_active(void)
{
    return atomic_load_explicit(&enabled, memory_order_acquire);
}

void business_trace_record_value(const business_value_event *event)
{
    if (atomic_flag_test_and_set_explicit(&lock, memory_order_acquire)) {
        atomic_store_explicit(&lost, true, memory_order_relaxed);
        return;
    }
    if (atomic_load_explicit(&enabled, memory_order_relaxed)) {
        if (value_count == BUSINESS_VALUE_CAPACITY)
            atomic_store_explicit(&lost, true, memory_order_relaxed);
        else
            values[value_count++] = *event;
    }
    atomic_flag_clear_explicit(&lock, memory_order_release);
}
