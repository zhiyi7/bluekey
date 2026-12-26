#include "../../platform/common/button_gesture.h"

#include "driver/gpio.h"
#include "driver/touch_sens.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/task.h"
#include "hal/board_capabilities.h"
#include "hal/board_hardware.h"
#include <stdatomic.h>

enum { BUTTON_IRQ_FALLBACK_SAMPLE_US = 5000,
       TOUCH_SCAN_INTERVAL_US = 8000, TOUCH_SETTLE_US = 150000,
       TOUCH_INITIAL_SCANS = 3, TOUCH_THRESHOLD_PERMILLE = 25 };

enum { PIN_COUNT_MAX = STEADKEY_CONFIRM_PIN_CAPACITY + 1, EDGE_CAPACITY = 32,
       TOUCH_CHANNEL_LIMIT = 15 };

typedef struct {
    int64_t at_us;
    uint32_t generation; /* Zero for mechanical BOOT. */
    uint8_t index;
    bool down;
} button_edge;

static board_gesture_state pins[PIN_COUNT_MAX];
static uint8_t pin_ids[PIN_COUNT_MAX];
static size_t count;
static StaticQueue_t queue_storage;
static uint8_t edge_storage[EDGE_CAPACITY * sizeof(button_edge)];
static QueueHandle_t edge_queue;
static _Atomic(TaskHandle_t) consumer;
static atomic_bool edge_gap;
static bool irq_ready, started;
static int64_t sample_due_us, discard_before_us;

static atomic_uint touch_levels;
static uint8_t touch_indices[TOUCH_CHANNEL_LIMIT];
static int64_t touch_accept_after_us;
static touch_sensor_handle_t touch_controller;
static touch_channel_handle_t touch_channels[PIN_COUNT_MAX];
static bool touch_enabled, touch_running;
static uint32_t touch_requested;
static atomic_uint touch_generation;

static bool hardware_down(uint8_t pin)
{
    if (pin == pin_ids[0]) return gpio_get_level(pin) == 0;
    return pin < TOUCH_CHANNEL_LIMIT &&
        (atomic_load_explicit(&touch_levels, memory_order_acquire) & (1u << pin));
}

static bool queue_edge_from_isr(button_edge edge)
{
    BaseType_t wake = pdFALSE;
    if (xQueueSendFromISR(edge_queue, &edge, &wake) != pdPASS)
        atomic_store_explicit(&edge_gap, true, memory_order_release);
    const TaskHandle_t task = atomic_load_explicit(&consumer, memory_order_acquire);
    if (task) vTaskNotifyGiveFromISR(task, &wake);
    return wake == pdTRUE;
}

static void button_irq(void *arg)
{
    const uint8_t *pin = arg;
    if (queue_edge_from_isr((button_edge){.at_us = esp_timer_get_time(),
        .index = (uint8_t)(pin - pin_ids), .down = gpio_get_level(*pin) == 0}))
        portYIELD_FROM_ISR();
}

static bool touch_edge(unsigned pin, bool down)
{
    if (!pin || pin >= TOUCH_CHANNEL_LIMIT || touch_indices[pin] == UINT8_MAX) return false;
    const int64_t at = esp_timer_get_time();
    /* Ignore a contact spanning warmup. A release cannot complete a click
     * unless the matching press was accepted. */
    if (at < touch_accept_after_us) return false;
    const unsigned generation = atomic_load_explicit(&touch_generation, memory_order_acquire);
    if (!generation) return false;
    const unsigned bit = 1u << pin;
    const unsigned old = down
        ? atomic_fetch_or_explicit(&touch_levels, bit, memory_order_acq_rel)
        : atomic_fetch_and_explicit(&touch_levels, ~bit, memory_order_acq_rel);
    return ((old & bit) != 0) != down &&
        queue_edge_from_isr((button_edge){.at_us = at, .generation = generation, .index = touch_indices[pin], .down = down});
}

static bool touch_active(touch_sensor_handle_t sensor, const touch_active_event_data_t *event, void *arg)
{
    (void)sensor;
    (void)arg;
    return touch_edge(event->chan_id, true);
}

static bool touch_inactive(touch_sensor_handle_t sensor, const touch_inactive_event_data_t *event, void *arg)
{
    (void)sensor;
    (void)arg;
    return touch_edge(event->chan_id, false);
}

static void park_touch_pins(uint64_t mask)
{
    if (!mask) return;
    const gpio_config_t disabled = {
        .pin_bit_mask = mask,
        .mode = GPIO_MODE_DISABLE,
        .pull_up_en = GPIO_PULLUP_DISABLE,
        .pull_down_en = GPIO_PULLDOWN_DISABLE,
        .intr_type = GPIO_INTR_DISABLE,
    };
    if (gpio_config(&disabled) != ESP_OK)
        ESP_LOGW("steadkey", "Could not disable unused touch pads");
}

static uint32_t touch_capable_mask(void)
{
    uint32_t mask = 0;
    for (size_t i = 1; i < count; ++i) mask |= 1u << pin_ids[i];
    return mask;
}

static bool stop_touch(void)
{
    if (touch_running) {
        if (touch_sensor_stop_continuous_scanning(touch_controller) != ESP_OK) return false;
        touch_running = false;
    }
    if (touch_enabled) {
        if (touch_sensor_disable(touch_controller) != ESP_OK) return false;
        touch_enabled = false;
    }
    for (size_t i = 1; i < count; ++i) {
        if (!touch_channels[i]) continue;
        if (touch_sensor_del_channel(touch_channels[i]) != ESP_OK) return false;
        touch_channels[i] = NULL;
    }
    if (touch_controller && touch_sensor_del_controller(touch_controller) != ESP_OK) return false;
    touch_controller = NULL;
    /* IDF deletes channels via gpio_reset_pin(), which restores its pull-up.
     * These optional electrodes should instead be left undriven. */
    park_touch_pins(touch_capable_mask());
    return true;
}

static bool enable_touch(uint32_t mask)
{
    touch_sensor_sample_config_t sample =
        TOUCH_SENSOR_V2_DEFAULT_SAMPLE_CONFIG(500, TOUCH_VOLT_LIM_L_0V5, TOUCH_VOLT_LIM_H_2V2);
    touch_sensor_config_t config = TOUCH_SENSOR_DEFAULT_BASIC_CONFIG(1, &sample);
    config.meas_interval_us = TOUCH_SCAN_INTERVAL_US;
    touch_channel_config_t channel_config = {.active_thresh = {2000},
        .charge_speed = TOUCH_CHARGE_SPEED_7, .init_charge_volt = TOUCH_INIT_CHARGE_VOLT_DEFAULT};
    const touch_sensor_filter_config_t filter = TOUCH_SENSOR_DEFAULT_FILTER_CONFIG();
    const touch_event_callbacks_t callbacks = {.on_active = touch_active, .on_inactive = touch_inactive};
    size_t selected = 0;
    for (size_t i = 0; i < TOUCH_CHANNEL_LIMIT; ++i) touch_indices[i] = UINT8_MAX;
    if (touch_sensor_new_controller(&config, &touch_controller) != ESP_OK) goto fail;
    for (size_t i = 1; i < count; ++i) {
        if (!(mask & (1u << pin_ids[i]))) continue;
        if (touch_sensor_new_channel(touch_controller, pin_ids[i], &channel_config, &touch_channels[i]) != ESP_OK)
            goto fail;
        ++selected;
    }
    if (touch_sensor_config_filter(touch_controller, &filter) != ESP_OK ||
        touch_sensor_enable(touch_controller) != ESP_OK) goto fail;
    touch_enabled = true;
    /* The SDK may wait a FreeRTOS tick per channel during calibration. */
    const int scan_timeout_ms = (int)(selected + 2) * portTICK_PERIOD_MS + 100;
    for (unsigned i = 0; i < TOUCH_INITIAL_SCANS; ++i)
        if (touch_sensor_trigger_oneshot_scanning(touch_controller, scan_timeout_ms) != ESP_OK) goto fail;
    if (touch_sensor_disable(touch_controller) != ESP_OK) goto fail;
    touch_enabled = false;
    bool any = false;
    for (size_t i = 1; i < count; ++i) {
        if (!touch_channels[i]) continue;
        uint32_t baseline = 0;
        if (touch_channel_read_data(touch_channels[i], TOUCH_CHAN_DATA_TYPE_BENCHMARK, &baseline) != ESP_OK ||
            !baseline) {
            if (touch_sensor_del_channel(touch_channels[i]) != ESP_OK) goto fail;
            touch_channels[i] = NULL;
            park_touch_pins(UINT64_C(1) << pin_ids[i]);
            continue;
        }
        channel_config.active_thresh[0] = (uint32_t)(((uint64_t)baseline * TOUCH_THRESHOLD_PERMILLE + 999) / 1000);
        if (touch_sensor_reconfig_channel(touch_channels[i], &channel_config) != ESP_OK) goto fail;
        touch_indices[pin_ids[i]] = (uint8_t)i;
        any = true;
    }
    if (!any || touch_sensor_register_callbacks(touch_controller, &callbacks, NULL) != ESP_OK ||
        touch_sensor_enable(touch_controller) != ESP_OK) goto fail;
    touch_enabled = true;
    touch_accept_after_us = esp_timer_get_time() + TOUCH_SETTLE_US;
    if (touch_sensor_start_continuous_scanning(touch_controller) != ESP_OK) goto fail;
    touch_running = true;
    return true;
fail:
    (void)stop_touch();
    return false;
}

void board_buttons_set_main_key(uint8_t gpio)
{
    if (!started) return;
    const uint32_t mask = gpio < TOUCH_CHANNEL_LIMIT ? (UINT32_C(1) << gpio) & touch_capable_mask() : 0;
    if (mask == touch_requested) return;
    touch_requested = mask;
    static uint32_t next_generation;
    atomic_store_explicit(&touch_generation, 0, memory_order_release);
    const bool stopped = stop_touch();
    atomic_store_explicit(&touch_levels, 0, memory_order_release);
    const int64_t now = esp_timer_get_time();
    /* A new channel configuration cannot complete an old gesture. Preserve
     * BOOT state and its queued edges while replacing the touch channels. */
    for (size_t i = 1; i < count; ++i) board_gesture_resync(&pins[i], false, now);
    if (stopped && !mask) return;
    if (stopped && enable_touch(mask)) {
        if (++next_generation == 0) ++next_generation;
        atomic_store_explicit(&touch_generation, next_generation, memory_order_release);
    } else {
        ESP_LOGW("steadkey", "Touch input unavailable; BOOT remains active");
    }
}

static bool enable_interrupts(void)
{
    /* BOOT is the only regular digital input. Other pins use T1...T14. */
    const gpio_num_t boot = (gpio_num_t)pin_ids[0];
    esp_err_t rc = gpio_install_isr_service(0);
    if (rc != ESP_OK && rc != ESP_ERR_INVALID_STATE) return false;
    if (gpio_set_intr_type(boot, GPIO_INTR_DISABLE) != ESP_OK ||
        gpio_isr_handler_add(boot, button_irq, &pin_ids[0]) != ESP_OK) return false;
    if (gpio_set_intr_type(boot, GPIO_INTR_ANYEDGE) == ESP_OK && gpio_intr_enable(boot) == ESP_OK)
        return true;
    (void)gpio_set_intr_type(boot, GPIO_INTR_DISABLE);
    (void)gpio_isr_handler_remove(boot);
    (void)xQueueReset(edge_queue);
    atomic_store_explicit(&edge_gap, false, memory_order_relaxed);
    return false;
}

steadkey_result board_buttons_start(void)
{
    if (started) return STEADKEY_OK;
    const size_t n = board_hardware_confirm_pins(pin_ids + 1);
    if (n > STEADKEY_CONFIRM_PIN_CAPACITY) return STEADKEY_ERR_INVALID_ARGUMENT;
    pin_ids[0] = board_hardware_boot_pin();
    for (size_t i = 1; i <= n; ++i)
        if (!pin_ids[i] || pin_ids[i] >= TOUCH_CHANNEL_LIMIT) return STEADKEY_ERR_INVALID_ARGUMENT;
    const uint8_t boot = pin_ids[0];
    const int64_t now = esp_timer_get_time();
    board_gesture_reset(&pins[0], boot, hardware_down(boot), now);
    count = n + 1;
    park_touch_pins(touch_capable_mask());
    for (size_t i = 0; i < n; ++i)
        board_gesture_reset(&pins[i + 1], pin_ids[i + 1], false, now);

    edge_queue = xQueueCreateStatic(EDGE_CAPACITY, sizeof(button_edge), edge_storage, &queue_storage);
    if (!edge_queue) return STEADKEY_ERR_STATE_CONFLICT;
    irq_ready = enable_interrupts();
    /* Startup levels are a baseline, never a synthetic gesture. Any edge
     * delivered after the baseline below is processed normally. */
    const int64_t baseline = esp_timer_get_time();
    for (size_t i = 0; i < count; ++i)
        board_gesture_resync(&pins[i], hardware_down(pins[i].gpio), baseline);
    discard_before_us = baseline;
    sample_due_us = baseline;
    started = true;
    return STEADKEY_OK;
}

bool board_buttons_uses_interrupts(void) { return irq_ready; }

void board_buttons_attach_consumer(void)
{
    atomic_store_explicit(&consumer, xTaskGetCurrentTaskHandle(), memory_order_release);
}

void board_buttons_set_single_only(bool single_only)
{
    for (size_t i = 0; i < count; ++i) board_gesture_set_single_only(&pins[i], single_only);
}

void board_buttons_set_click_ms(uint16_t ms)
{
    for (size_t i = 0; i < count; ++i) board_gesture_set_click_ms(&pins[i], ms);
}

static board_gesture_state *find_pin(uint8_t gpio)
{
    for (size_t i = 0; i < count; ++i) if (pins[i].gpio == gpio) return &pins[i];
    return NULL;
}

void board_buttons_set_hold_ms(uint8_t gpio, uint32_t ms)
{
    board_gesture_state *s = find_pin(gpio);
    if (s) s->next_hold_ms = ms;
}



static void service_through(int64_t through_us, board_button_sink sink, int64_t *gap_through_us,
                            bool sample_live)
{
    if (gap_through_us) *gap_through_us = -1;
    if (!started) return;
    const int64_t current = esp_timer_get_time();
    const int64_t now = through_us < current ? through_us : current;
    if (atomic_exchange_explicit(&edge_gap, false, memory_order_acq_rel)) {
        /* Take a new baseline without resetting an active ISR queue. */
        for (size_t i = 0; i < count; ++i)
            board_gesture_resync(&pins[i], hardware_down(pins[i].gpio), current);
        discard_before_us = current;
        if (gap_through_us) *gap_through_us = current;
        return;
    }

    button_edge edge;
    for (size_t i = 0; i < EDGE_CAPACITY; ++i) {
        if (xQueuePeek(edge_queue, &edge, 0) != pdPASS || edge.at_us > now) break;
        if (xQueueReceive(edge_queue, &edge, 0) != pdPASS) break;
        if (edge.at_us > discard_before_us &&
            (!edge.index || (edge.generation &&
                edge.generation == atomic_load_explicit(&touch_generation, memory_order_acquire))))
            board_gesture_observe(&pins[edge.index], edge.down, edge.at_us, sink);
    }
    /* Do not synthesize timer transitions while older edges remain undrained. */
    if (atomic_load_explicit(&edge_gap, memory_order_acquire) ||
        (xQueuePeek(edge_queue, &edge, 0) == pdPASS && edge.at_us <= now)) return;
    for (size_t i = irq_ready ? 0 : 1; i < count; ++i)
        board_gesture_tick(&pins[i], now, sink);

    /* If BOOT IRQ setup failed, only BOOT is sampled. Touch still keeps its
     * own ordered IRQ history and never falls back to level polling. */
    if (!irq_ready && (sample_live || now == current || !sink) && current >= sample_due_us) {
        const bool gap = current - sample_due_us >= STEADKEY_BUTTON_DEBOUNCE_MS * INT64_C(1000);
        const bool down = hardware_down(pins[0].gpio);
        if (gap) {
            board_gesture_resync(&pins[0], down, current);
            if (gap_through_us) *gap_through_us = current;
        } else {
            board_gesture_sample(&pins[0], down, current, sink);
        }
        sample_due_us = current + BUTTON_IRQ_FALLBACK_SAMPLE_US;
    }
}

void board_buttons_service_through(int64_t through_us, board_button_sink sink, int64_t *gap)
{
    service_through(through_us, sink, gap, false);
}

void board_buttons_consume_through(int64_t through_us, board_button_sink sink, int64_t *gap)
{
    service_through(through_us, sink, gap, true);
}

void board_buttons_service(board_button_sink sink, int64_t *gap)
{
    service_through(INT64_MAX, sink, gap, true);
}

int64_t board_buttons_next_deadline_us(void)
{
    if (!started) return -1;
    int64_t result = irq_ready ? -1 : sample_due_us;
    for (size_t i = 0; i < count; ++i)
        result = board_button_earliest(result, board_gesture_deadline(&pins[i]));
    return result;
}

void board_buttons_wait_until(int64_t until_us)
{
    if (!started) return;
    const int64_t due = board_button_earliest(until_us, board_buttons_next_deadline_us());
    const int64_t now = esp_timer_get_time();
    if (due >= 0 && due <= now) return;
    const uint64_t tick_us = UINT64_C(1000000) / configTICK_RATE_HZ;
    const uint64_t ticks = due < 0 ? portMAX_DELAY :
        ((uint64_t)(due - now) - 1) / tick_us + 1;
    const TickType_t wait = ticks >= portMAX_DELAY ? portMAX_DELAY : (TickType_t)ticks;
    button_edge edge;
    (void)xQueuePeek(edge_queue, &edge, wait);
}
