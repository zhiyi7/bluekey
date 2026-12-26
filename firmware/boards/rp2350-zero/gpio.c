#include "hal/board_capabilities.h"
#include "hal/board_hardware.h"
#include "ws2812.pio.h"
#include "hardware/clocks.h"
#include "hardware/regs/addressmap.h"
#include "hardware/structs/ioqspi.h"
#include "hardware/structs/sio.h"
#include "hardware/sync.h"
#include "pico/stdlib.h"

enum { BOARD_BOOT_PIN = 254, BOARD_RGB_PIN = 16 };

uint8_t board_hardware_default_confirm_pin(void) { return UINT8_MAX; }
uint8_t board_hardware_boot_pin(void) { return BOARD_BOOT_PIN; }
size_t board_hardware_confirm_pins(uint8_t out[STEADKEY_CONFIRM_PIN_CAPACITY])
{
    (void)out;
    return 0;
}
uint8_t board_hardware_light_colors(void) { return (1U << STEADKEY_LIGHT_COLORS) - 1; }

static const steadkey_light_sequence default_lights[STEADKEY_LIGHT_EVENTS] = {
    [LIGHT_PAIRING] = {0, 1, {{LIGHT_BLUE, 150, 150}}},
    [LIGHT_PAIRING_SUCCESS] = {2, 1, {{LIGHT_GREEN, 250, 250}}},
    [LIGHT_PAIRING_TIMEOUT] = {2, 1, {{LIGHT_RED, 250, 250}}},
    [LIGHT_WAITING] = {0, 2, {{LIGHT_GREEN, 500, 100}, {LIGHT_WHITE, 500, 100}}},
    [LIGHT_AUTH_FAILURE] = {2, 1, {{LIGHT_RED, 150, 150}}},
    [LIGHT_CREDENTIAL_WRITTEN] = {2, 1, {{LIGHT_GREEN, 150, 150}}},
    [LIGHT_MANAGEMENT] = {0, 3, {{LIGHT_WHITE, 100, 250}, {LIGHT_WHITE, 100, 250}, {LIGHT_WHITE, 100, 1000}}},
    [LIGHT_SUCCESS] = {2, 1, {{LIGHT_GREEN, 150, 150}}},
    [LIGHT_PIN_LOCKED] = {2, 1, {{LIGHT_RED, 500, 500}}},
    [LIGHT_PIN_ENTRY] = {0, 1, {{LIGHT_WHITE, 1000, 1000}}},
};

const steadkey_light_sequence *board_hardware_default_lights(void) { return default_lights; }

static uint led_sm;

void board_hardware_init(void)
{
    const uint pin = BOARD_RGB_PIN;
    led_sm = pio_claim_unused_sm(pio0, true);
    uint offset = pio_add_program(pio0, &steadkey_ws2812_program);
    pio_gpio_init(pio0, pin);
    pio_sm_set_consecutive_pindirs(pio0, led_sm, pin, 1, true);
    pio_sm_config config = steadkey_ws2812_program_get_default_config(offset);
    sm_config_set_sideset_pins(&config, pin);
    sm_config_set_out_shift(&config, false, true, 24);
    sm_config_set_fifo_join(&config, PIO_FIFO_JOIN_TX);
    sm_config_set_clkdiv(&config, (float)clock_get_hz(clk_sys) / (800000 * 10));
    pio_sm_init(pio0, led_sm, offset, &config);
    pio_sm_set_enabled(pio0, led_sm, true);
    pio_sm_put(pio0, led_sm, 0);
}

// BOOT is wired to QSPI CSn. Use the Pico SDK example's SRAM/IRQ isolation.
// Core 1 remains stopped and no DMA channel reads XIP while sampling.
bool __no_inline_not_in_flash_func(rp2350_boot_button_pressed)(void)
{
    static int64_t last_sample_us;
    static bool last_pressed;
    static bool sampled;
    int64_t now = (int64_t)time_us_64();
    if (sampled && (uint64_t)(now - last_sample_us) < 4000u) return last_pressed;
    uint32_t flags = save_and_disable_interrupts();
    io_rw_32 *control = &ioqspi_hw->io[1].ctrl;
    uint32_t previous = *control;
    *control = (previous & ~IO_QSPI_GPIO_QSPI_SS_CTRL_OEOVER_BITS) |
               (GPIO_OVERRIDE_LOW << IO_QSPI_GPIO_QSPI_SS_CTRL_OEOVER_LSB);
    for (volatile unsigned wait = 0; wait < 1000; wait++) {}
    bool pressed = !(sio_hw->gpio_hi_in & SIO_GPIO_HI_IN_QSPI_CSN_BITS);
    *control = previous;
    restore_interrupts(flags);
    last_sample_us = now;
    last_pressed = pressed;
    sampled = true;
    return pressed;
}

bool board_hardware_lights_exclusive(void) { return true; }

void board_hardware_lights(uint8_t mask)
{
    static uint8_t previous;
    if (mask == previous || pio_sm_is_tx_fifo_full(pio0, led_sm)) return;
    previous = mask;
    const uint8_t white = mask & (1u << LIGHT_WHITE);
    const uint8_t orange = mask & (1u << LIGHT_ORANGE);
    uint32_t green = (white || (mask & (1u << LIGHT_GREEN))) ? 20 : orange ? 5 : 0;
    uint32_t red = (white || orange || (mask & (1u << LIGHT_RED))) ? 20 : 0;
    uint32_t blue = (white || (mask & (1u << LIGHT_BLUE))) ? 20 : 0;
    pio_sm_put(pio0, led_sm, (red << 24) | (green << 16) | (blue << 8));
}
