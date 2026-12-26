#include <inttypes.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "hal/board_buttons.h"
#include "hal/board_capabilities.h"
#include "hal/board_hardware.h"
#include "hal/platform_runtime.h"
#include "input/button_dispatch.h"

enum { STEPS = 9, TIMEOUT_PROBE_MS = 1000, BLINK_US = 180000, WORK_BUDGET_US = 65000 };
enum { LED_BLUE = 1u << LIGHT_BLUE, LED_GREEN = 1u << LIGHT_GREEN, LED_RED = 1u << LIGHT_RED };
static const button_gesture expected[STEPS] = {
    BUTTON_CLICK_1, BUTTON_CLICK_1, BUTTON_CLICK_1, BUTTON_CLICK_1,
    BUTTON_CLICK_2, BUTTON_CLICK_3, BUTTON_CLICK_4, BUTTON_CLICK_5,
    BUTTON_HOLD_REACHED
};
static atomic_uint work_cycles, work_max_gap, work_signature;
static uint8_t gpio;
#ifndef STEADKEY_BUTTON_FIXTURE_START
#define STEADKEY_BUTTON_FIXTURE_START 0
#endif
enum { START = STEADKEY_BUTTON_FIXTURE_START };
_Static_assert(START == 0 || START == STEPS - 1, "Use full run or hold-only run");
static unsigned step = START;
static unsigned failures, gaps, callbacks, ends, stale_rejections;
static unsigned work_start;
static bool step_done, awaiting_timeout, ready, final;
static int64_t blink_started = -1, next_report;
static button_binding current;

static void log_step(const char *label)
{
    printf("BUTTON_FIXTURE %s step=%u/%u failures=%u work=%u\n", label, step + 1, STEPS,
           failures, atomic_load(&work_cycles));
    fflush(stdout);
}

static void fail(const char *reason)
{
    ++failures;
    printf("BUTTON_FIXTURE ERROR step=%u %s\n", step + 1, reason);
    fflush(stdout);
}

static void work_task(void *arg)
{
    (void)arg;
    int64_t previous = platform_time_us();
    uint32_t word = 1;
    for (;;) {
        const int64_t now = platform_time_us();
        const unsigned gap = (unsigned)(now - previous);
        if (gap > atomic_load(&work_max_gap)) atomic_store(&work_max_gap, gap);
        previous = now;
        /* Actual CPU load on the input task's core, with a bounded duty cycle. */
        do {
            word = word * UINT32_C(1664525) + UINT32_C(1013904223);
        } while (platform_time_us() - now < 3000);
        atomic_store(&work_signature, word);
        atomic_fetch_add(&work_cycles, 1);
        vTaskDelay(1);
    }
}

static void wrong_callback(const button_event *event)
{
    (void)event;
    fail("replaced callback ran");
}

static void complete_step(void)
{
    if (atomic_load(&work_cycles) <= work_start) fail("background task did not progress");
    log_step("OK");
    ready = false;
    step_done = true;
}

static void active_end(button_binding binding)
{
    ++ends;
    if (step != 1 || binding.generation != current.generation) fail("wrong active end");
}

static void timeout_end(button_binding binding)
{
    ++ends;
    if (step != 3 || !awaiting_timeout || binding.generation != current.generation)
        fail("wrong timeout end");
    if (button_dispatch_clear(binding) != STEADKEY_OK) fail("timeout callback did not own binding");
    awaiting_timeout = false;
    complete_step();
}

static void touch(const button_event *e)
{
    ++callbacks;
    printf("BUTTON_FIXTURE EVENT step=%u key=%u gesture=%u start=%" PRId64
           " at=%" PRId64 " hold_us=%" PRIu64 "\n",
           step + 1, e->key.gpio, (unsigned)e->key.gesture, e->started_us, e->occurred_us, e->held_us);

    if (step == 0) {
        if (button_dispatch_finish(current) != STEADKEY_OK ||
            button_dispatch_clear(current) != STEADKEY_OK)
            fail("finish without end callback did not retain ownership");
    } else if (step == 1) {
        const unsigned before = ends;
        if (button_dispatch_finish(current) != STEADKEY_OK || ends != before + 1 ||
            button_dispatch_finish(current) != STEADKEY_OK || ends != before + 1 ||
            button_dispatch_clear(current) != STEADKEY_OK) fail("explicit end callback count");
    } else if (step == 2) {
        if (button_dispatch_finish(current) != STEADKEY_OK ||
            button_dispatch_clear(current) != STEADKEY_ERR_BUTTON_BINDING_NOT_CURRENT)
            fail("explicit CLEAR failed");
    } else if (step == 3) {
        if (button_dispatch_register((button_spec){e->key, 0}, wrong_callback, TIMEOUT_PROBE_MS,
                (button_end_action){BUTTON_END_CALL, timeout_end}, &current) != STEADKEY_OK)
            fail("could not arm timeout");
        ready = false;
        awaiting_timeout = true;
        return;
    } else {
        if (e->key.gesture == BUTTON_HOLD_REACHED && e->held_us < 5000000)
            fail("early hold callback");
        if (button_dispatch_clear(current) != STEADKEY_OK) fail("could not clear gesture binding");
    }
    complete_step();
}

static button_binding bind(button_gesture gesture, button_end_action end)
{
    const button_spec spec = {{gpio, gesture}, gesture == BUTTON_HOLD_REACHED ? 5000 : 0};
    button_binding poison = {0}, binding = {0};
    if (button_dispatch_register(spec, wrong_callback, 1, end, &poison) != STEADKEY_OK ||
        button_dispatch_register(spec, touch, 0, end, &binding) != STEADKEY_OK)
        fail("binding failed");
    if (button_dispatch_finish(poison) == STEADKEY_ERR_BUTTON_BINDING_NOT_CURRENT &&
        button_dispatch_clear(poison) == STEADKEY_ERR_BUTTON_BINDING_NOT_CURRENT)
        ++stale_rejections;
    else fail("replaced handle still usable");
    return binding;
}

static void arm(void)
{
    const button_end_action end = step == 1 ? (button_end_action){BUTTON_END_CALL, active_end} :
        step == 2 ? (button_end_action){BUTTON_END_CLEAR, NULL} : (button_end_action){0};
    current = bind(expected[step], end);
    if (expected[step] == BUTTON_HOLD_REACHED) {
        const uint32_t hold_ms = button_dispatch_hold_ms(gpio);
        if (hold_ms != 5000) fail("hold threshold is not armed");
        board_buttons_set_hold_ms(gpio, hold_ms);
    }
    work_start = atomic_load(&work_cycles);
    ready = true;
    log_step("READY");
}

static void receive(const button_event *event)
{
    if (event->key.gpio != gpio || final) return;
    if (!ready || step_done) return;
    if (event->key.gesture != expected[step]) {
        fail("unexpected gesture");
        return;
    }
    if (!button_dispatch_event(event)) fail("expected gesture was not delivered");
}

void __wrap_app_main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    board_hardware_init();
    gpio = board_hardware_boot_pin();
    const BaseType_t core = xPortGetCoreID();
    if (board_buttons_start() != STEADKEY_OK || !board_buttons_uses_interrupts() ||
        xTaskCreatePinnedToCore(work_task, "btn-load", 2400, NULL, 1, NULL, core) != pdPASS) {
        fail("startup requires GPIO IRQ and background task");
        for (;;) {
            board_hardware_lights(LED_RED);
            vTaskDelay(pdMS_TO_TICKS(200));
        }
    }
    printf("BUTTON_FIXTURE START version=2 gpio=%u irq=1 core=%d first_step=%u fallback_click_ms=300\n", gpio, (int)core, START + 1u);
    arm();
    for (;;) {
        int64_t gap;
        board_buttons_service(receive, &gap);
        if (gap >= 0) {
            ++gaps;
            button_dispatch_discard_through(gap);
            fail("GPIO edge gap");
        }
        button_dispatch_expire();
        const int64_t now = platform_time_us();
        if (step_done && !final) {
            if (blink_started < 0) blink_started = now;
            if (now - blink_started >= 4 * (int64_t)BLINK_US) {
                blink_started = -1;
                step_done = false;
                if (++step == STEPS) final = true;
                else arm();
            }
        }
        if (now >= next_report) {
            next_report = now + 1500000;
            if (final) {
                const unsigned max_gap = atomic_load(&work_max_gap);
                const bool pass = step == STEPS && !failures && !gaps && callbacks == STEPS - START &&
                    ends == (START ? 0 : 2) && stale_rejections == STEPS - START && max_gap && max_gap <= WORK_BUDGET_US;
                printf("BUTTON_FIXTURE RESULT %s steps=%u callbacks=%u ends=%u stale=%u gaps=%u failures=%u"
                       " work=%u max_work_gap_us=%u checksum=%08x\n", pass ? "PASS" : "FAIL", step, callbacks,
                       ends, stale_rejections, gaps, failures, atomic_load(&work_cycles), max_gap,
                       atomic_load(&work_signature));
                board_hardware_lights(pass ? LED_GREEN : LED_RED);
            } else if (ready) log_step("READY");
        }
        if (!final) {
            unsigned led = ready ? LED_BLUE : 0;
            if (blink_started >= 0)
                led = ((now - blink_started) / BLINK_US) % 2 == 0 ? LED_GREEN : 0;
            board_hardware_lights(led);
        }
        int64_t until = now + 20000;
        const int64_t expiry = button_dispatch_next_deadline_us();
        if (expiry >= 0 && expiry < until) until = expiry;
        board_buttons_wait_until(until);
    }
}
