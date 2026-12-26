#include "hal/crypto_platform.h"
#include "hal/platform_runtime.h"
#include "mbedtls/platform_util.h"

#include <string.h>
#include "hardware/regs/addressmap.h"
#include "hardware/regs/otp_data.h"
#include "hardware/resets.h"
#include "hardware/structs/trng.h"
#include "../../platform/common/entropy_fallback.h"
#include "hardware/sync.h"
#include "hardware/watchdog.h"
#include "pico/stdlib.h"

const char *platform_board_name(void) { return "rp2350-zero"; }

int64_t platform_time_us(void) { return (int64_t)time_us_64(); }
void platform_restart(void) { watchdog_reboot(0, 0, 1); for (;;) tight_loop_contents(); }

// All firmware and USB callbacks execute on core 0. Interrupts only queue USB events.
bool platform_random_lock_init(void) { return true; }
bool platform_random_lock_take(void) { return true; }
void platform_random_lock_release(void) {}
void platform_private_link_lock(void) {}
void platform_private_link_unlock(void) {}

steadkey_result platform_device_id(uint8_t id[6])
{
    const volatile uint16_t *otp_ecc = (const volatile uint16_t *)OTP_DATA_BASE;
    bool all_zero = true, all_ff = true;
    for (unsigned i = 0; i < 3; i++) {
        uint16_t word = otp_ecc[OTP_DATA_CHIPID0_ROW + i];
        id[i * 2] = (uint8_t)(word & 0xffu);
        id[i * 2 + 1] = (uint8_t)(word >> 8);
        if (word != 0x0000u) all_zero = false;
        if (word != 0xffffu) all_ff = false;
    }
    if (all_zero || all_ff) {
        memset(id, 0, 6);
        return STEADKEY_ERR_IO_FAILURE;
    }
    return STEADKEY_OK;
}

void platform_read_device_info(platform_device_info *info)
{
    memset(info, 0, sizeof(*info));
    *info = (platform_device_info){
        .version = PICO_PROGRAM_VERSION_STRING, .date = __DATE__, .time = __TIME__,
        .sdk = PICO_SDK_VERSION_STRING, .model = "RP2350A",
        .reset_reason = watchdog_caused_reboot() ? "watchdog" : "power-on",
        .cores = 1, .image_confirmed = true, .storage_backend = "LittleFS",
        .flash_bytes = PICO_FLASH_SIZE_BYTES
    };
    platform_device_id(info->radio_id);
}

static bool trng_sample(unsigned source, uint32_t words[6])
{
    const uint32_t ready = TRNG_RNG_ISR_EHR_VALID_BITS;
    const uint32_t errors = TRNG_RNG_ISR_VN_ERR_BITS | TRNG_RNG_ISR_CRNGT_ERR_BITS |
                            TRNG_RNG_ISR_AUTOCORR_ERR_BITS;
    trng_hw->rnd_source_enable = 0;
    trng_hw->trng_sw_reset = 1;
    trng_hw->trng_debug_control = 0;
    trng_hw->trng_config = source;
    trng_hw->rng_imr = ready | errors;
    trng_hw->sample_cnt1 = 256;
    trng_hw->rng_icr = ready | errors;
    trng_hw->rnd_source_enable = 1;
    int64_t until = platform_time_us() + 50000;
    uint32_t state;
    do {
        state = trng_hw->rng_isr;
    } while (!(state & (ready | errors)) && platform_time_us() < until);
    bool valid = (state & ready) && !(state & errors);
    if (valid) {
        trng_hw->rng_icr = ready;
        for (unsigned word = 0; word < 6; word++) {
            words[word] = trng_hw->ehr_data[word];
        }
    }
    trng_hw->rnd_source_enable = 0;
    return valid;
}

steadkey_result platform_hardware_entropy(uint8_t output[32])
{
    unreset_block_wait(RESETS_RESET_TRNG_BITS);
    uint32_t first[6], next[6];
    unsigned accepted = 0;
    // Discard hardware health-check failures and move to the next oscillator.
    // Never feed failed samples into the software DRBG.
    for (unsigned attempt = 0; attempt < 8; attempt++) {
        if (!trng_sample(attempt % 4, next)) continue;
        if (!accepted) {
            memcpy(first, next, sizeof(first));
            accepted++;
        } else if (memcmp(first, next, sizeof(first))) {
            memcpy(output, first, sizeof(first));
            memcpy(output + sizeof(first), next, 32 - sizeof(first));
            accepted++;
            break;
        }
    }
    mbedtls_platform_zeroize(first, sizeof(first));
    mbedtls_platform_zeroize(next, sizeof(next));
    return accepted == 2 || board_entropy_fallback_read(output, false, 0) == ESP_OK
        ? STEADKEY_OK : STEADKEY_ERR_RANDOM_GENERATION_FAILED;
}

void platform_report_startup(steadkey_startup_event event, long detail)
{
    (void)event;
    (void)detail;
}

void platform_report_reset_failure(uint8_t stage, steadkey_result result)
{ (void)stage; (void)result; }

bool platform_secure_notes_supported(void) { return STEADKEY_SECURE_NOTES; }
unsigned platform_credential_capacity(void)
{
#ifdef CREDENTIAL_CAPACITY
    return CREDENTIAL_CAPACITY;
#else
    return 512; /* Existing information report default, not a write quota. */
#endif
}
