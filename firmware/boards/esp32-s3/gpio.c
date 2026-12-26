#include "hal/board_capabilities.h"
#include "hal/board_hardware.h"

#include <stdatomic.h>

#include "driver/gpio.h"
#include "driver/rmt_tx.h"
#include "esp_attr.h"
#include "esp_log.h"
#include "esp_pm.h"

enum { BOARD_RGB_PIN = 48 };

static rmt_channel_handle_t led_channel;
static rmt_encoder_handle_t led_encoder;
static atomic_flag led_submit_lock = ATOMIC_FLAG_INIT;
static atomic_bool led_in_flight;
static uint8_t led_mask = UINT8_MAX;
// Reset + 24 color bits + reset. The payload must outlive an asynchronous
// transmission, and is reused only after the driver's TX completion event.
static rmt_symbol_word_t led_frame[26];

static bool IRAM_ATTR led_sent(rmt_channel_handle_t channel, const rmt_tx_done_event_data_t *event, void *context)
{
    (void)channel;
    (void)event;
    (void)context;
    atomic_store_explicit(&led_in_flight, false, memory_order_release);
    return false;
}

static void init_led(void)
{
    rmt_channel_handle_t channel = NULL;
    rmt_encoder_handle_t encoder = NULL;
    const rmt_tx_channel_config_t tx = {
        .gpio_num = BOARD_RGB_PIN,
        .clk_src = RMT_CLK_SRC_XTAL, // Stable while the CPU frequency changes.
        .resolution_hz = 10000000,
        .mem_block_symbols = 48,
        .trans_queue_depth = 1,
    };
    const rmt_copy_encoder_config_t copy = {};
    const rmt_tx_event_callbacks_t events = {.on_trans_done = led_sent};
    esp_err_t rc = rmt_new_tx_channel(&tx, &channel);
    if (rc == ESP_OK) rc = rmt_new_copy_encoder(&copy, &encoder);
    if (rc == ESP_OK) rc = rmt_tx_register_event_callbacks(channel, &events, NULL);
    if (rc == ESP_OK) rc = rmt_enable(channel);
    if (rc == ESP_OK) {
        led_encoder = encoder;
        led_channel = channel;
        board_hardware_lights(0);
        return;
    }
    if (encoder) rmt_del_encoder(encoder);
    if (channel) rmt_del_channel(channel);
    // Keep GPIO48 low if the RGB driver could not start. In particular, do
    // not drive this shared data pin continuously high as a power LED.
    const gpio_config_t idle = {.pin_bit_mask = UINT64_C(1) << BOARD_RGB_PIN, .mode = GPIO_MODE_OUTPUT};
    gpio_set_level(BOARD_RGB_PIN, 0);
    gpio_config(&idle);
    ESP_LOGW("steadkey", "SuperMini status LED unavailable: %s", esp_err_to_name(rc));
}

void board_hardware_init(void)
{
    const gpio_config_t button = {.mode = GPIO_MODE_INPUT, .pull_up_en = GPIO_PULLUP_ENABLE,
        .pin_bit_mask = UINT64_C(1) << board_hardware_boot_pin()};
    gpio_config(&button);
    const esp_pm_config_t clock = {.min_freq_mhz = 80,
        .max_freq_mhz = 240, .light_sleep_enable = false};
    esp_err_t rc = esp_pm_configure(&clock);
    if (rc != ESP_OK) ESP_LOGW("steadkey", "Board power management unavailable: %s", esp_err_to_name(rc));
    init_led();
    // The USB device driver owns the internal PHY and USB Serial/JTAG mux.
    // GPIO initialization does not alter USB, VBUS sensing, or the charger.
}

bool board_hardware_lights_exclusive(void) { return true; }

void board_hardware_lights(uint8_t mask)
{
    if (!led_channel || atomic_flag_test_and_set_explicit(&led_submit_lock, memory_order_acquire)) return;
    if (mask != led_mask && !atomic_load_explicit(&led_in_flight, memory_order_acquire)) {
        const bool white = (mask & (1U << LIGHT_WHITE)) != 0;
        const bool orange = (mask & (1U << LIGHT_ORANGE)) != 0;
        const uint8_t rgb[] = {
            white || orange || (mask & (1U << LIGHT_RED)) ? 20 : 0,
            white || (mask & (1U << LIGHT_GREEN)) ? 20 : orange ? 5 : 0,
            white || (mask & (1U << LIGHT_BLUE)) ? 20 : 0,
        };
        // WS2812B: GRB, most significant bit first, and a low reset interval.
        const uint32_t grb = ((uint32_t)rgb[1] << 16) | ((uint32_t)rgb[0] << 8) | rgb[2];
        const rmt_symbol_word_t reset = {.duration0 = 1600, .duration1 = 1600};
        led_frame[0] = led_frame[25] = reset;
        for (unsigned i = 0; i < 24; ++i) {
            const bool one = (grb & (1UL << (23 - i))) != 0;
            led_frame[i + 1] = (rmt_symbol_word_t){.level0 = 1, .duration0 = one ? 8 : 3,
                .level1 = 0, .duration1 = one ? 4 : 9};
        }
        const rmt_transmit_config_t config = {.flags.queue_nonblocking = 1};
        atomic_store_explicit(&led_in_flight, true, memory_order_relaxed);
        if (rmt_transmit(led_channel, led_encoder, led_frame, sizeof(led_frame), &config) == ESP_OK) {
            led_mask = mask;
        } else {
            atomic_store_explicit(&led_in_flight, false, memory_order_release);
        }
    }
    atomic_flag_clear_explicit(&led_submit_lock, memory_order_release);
}
