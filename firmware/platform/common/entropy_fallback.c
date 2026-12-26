#include "entropy_fallback.h"
#include "hal/crypto.h"
#include "hal/crypto_platform.h"
#include "hal/platform_runtime.h"
#include "root_key/root_service.h"
#include "record/boot_record.h"
#include "mbedtls/platform_util.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

enum { CONTEXT_BYTES = 40, COUNTER_BYTES = 8, RECORD_BYTES = CONTEXT_BYTES + COUNTER_BYTES };

static bool advance_counter(uint8_t counter[COUNTER_BYTES])
{
    for (size_t i = COUNTER_BYTES; i > 0; --i)
        if (++counter[i - 1] != 0) return true;
    return false;
}

static void clock_context(uint8_t record[RECORD_BYTES], bool have_cycles, uint32_t cycles, uint64_t millis)
{
    memset(record, 0, RECORD_BYTES);
    if (have_cycles)
        snprintf((char *)record, CONTEXT_BYTES, "%" PRIu32 ":%" PRIu64, cycles, millis);
    else
        snprintf((char *)record, CONTEXT_BYTES, ":%" PRIu64, millis);
}

esp_err_t board_entropy_fallback_read(uint8_t output[32], bool have_cycles, uint32_t cycles)
{
    /* Serialized by the DRBG; during startup it has only one caller. */
    memset(output, 0, 32);
    const uint64_t millis = (uint64_t)platform_time_us() / 1000;
    uint8_t input[CONTEXT_BYTES + 6 + COUNTER_BYTES], record[RECORD_BYTES];
    if (platform_device_id(input + CONTEXT_BYTES) != STEADKEY_OK) return ESP_ERR_INVALID_STATE;

    bool committed = false;
    entropy_seed_counter seed;
    const steadkey_result saved = entropy_seed_counter_find_unique(&seed);
    if (saved == STEADKEY_ERR_ENTROPY_SEED_COUNTER_NOT_FOUND) {
        clock_context(record, have_cycles, cycles, millis);
        memcpy(seed.initial_material, record, CONTEXT_BYTES);
        memcpy(seed.counter_be, record + CONTEXT_BYTES, COUNTER_BYTES);
    }
    if ((saved == STEADKEY_ERR_ENTROPY_SEED_COUNTER_NOT_FOUND || saved == STEADKEY_OK) &&
        advance_counter(seed.counter_be)) {
        committed = entropy_seed_counter_upsert(&seed) == STEADKEY_OK;
        if (committed) {
            memcpy(record, seed.initial_material, CONTEXT_BYTES);
            memcpy(record + CONTEXT_BYTES, seed.counter_be, COUNTER_BYTES);
        }
    }
    mbedtls_platform_zeroize(&seed, sizeof(seed));
    if (!committed) {
        clock_context(record, have_cycles, cycles, millis);
        /* Keep a millisecond value distinct from a committed counter. */
        record[CONTEXT_BYTES - 1] = 1;
        for (size_t i = 0; i < COUNTER_BYTES; ++i)
            record[CONTEXT_BYTES + i] = (uint8_t)(millis >> ((COUNTER_BYTES - 1 - i) * 8));
    }
    memcpy(input, record, CONTEXT_BYTES);
    memcpy(input + CONTEXT_BYTES + 6, record + CONTEXT_BYTES, COUNTER_BYTES);
    const steadkey_result mac = root_service_entropy_mac(input, sizeof(input), output);
    if (mac == STEADKEY_OK ||
        (mac == STEADKEY_ERR_RANDOM_GENERATION_FAILED && steadkey_sha256(input, sizeof(input), output) == STEADKEY_OK))
        return ESP_OK;
    mbedtls_platform_zeroize(output, 32);
    return ESP_ERR_INVALID_STATE;
}
