#include "hal/crypto_platform.h"
#include "entropy_fallback.h"
#include "record/boot_record.h"
#include "root_key/root_service.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

enum { CONTEXT = 40, COUNTER = 8 };
static uint8_t disk[CONTEXT + COUNTER], previous[32];
static bool present, hardware_root = true, fail_write, fail_hmac, expect_clock;
static unsigned output_hmacs, writes, reads, hashes;

int64_t platform_time_us(void) { return 17000; }

steadkey_result platform_device_id(uint8_t id[6])
{
    memcpy(id, "dev123", 6);
    return STEADKEY_OK;
}

static void check_input(const uint8_t *input, size_t length)
{
    assert(length == CONTEXT + 6 + COUNTER);
    assert(!memcmp(input + CONTEXT, "dev123", 6));
    if (expect_clock) {
        assert(input[CONTEXT - 1] == 1 && input[length - 1] == 17);
        for (size_t i = CONTEXT + 6; i < length - 1; ++i) assert(input[i] == 0);
    } else {
        assert(present && !memcmp(input, disk, CONTEXT));
        assert(!memcmp(input + CONTEXT + 6, disk + CONTEXT, COUNTER));
    }
}

steadkey_result root_service_entropy_mac(const void *data, size_t length, uint8_t out[32])
{
    const uint8_t *input = data;
    check_input(input, length);
    ++output_hmacs;
    if (fail_hmac || !hardware_root) {
        memset(out, 0xff, 32);
        return fail_hmac ? STEADKEY_ERR_CRYPTO_PROVIDER_STATE_INVALID : STEADKEY_ERR_RANDOM_GENERATION_FAILED;
    }
    memset(out, input[length - 1], 32);
    return STEADKEY_OK;
}

steadkey_result steadkey_sha256(const uint8_t *data, size_t length, uint8_t out[32])
{
    assert(!hardware_root);
    check_input(data, length);
    ++hashes;
    memset(out, data[length - 1], 32);
    return STEADKEY_OK;
}

steadkey_result entropy_seed_counter_find_unique(entropy_seed_counter *out)
{
    ++reads;
    if (!present) return STEADKEY_ERR_ENTROPY_SEED_COUNTER_NOT_FOUND;
    memcpy(out->initial_material, disk, CONTEXT);
    memcpy(out->counter_be, disk + CONTEXT, COUNTER);
    return STEADKEY_OK;
}

steadkey_result entropy_seed_counter_upsert(const entropy_seed_counter *state)
{
    ++writes;
    if (fail_write) return STEADKEY_ERR_IO_FAILURE;
    memcpy(disk, state->initial_material, CONTEXT);
    memcpy(disk + CONTEXT, state->counter_be, COUNTER);
    present = true;
    return STEADKEY_OK;
}

int main(void)
{
    uint8_t out[32], zero[32] = {0};
    fail_write = expect_clock = true;
    assert(board_entropy_fallback_read(out, true, 312) == ESP_OK && output_hmacs == 1 && !present);
    assert(out[0] == 17);
    hardware_root = false;
    assert(board_entropy_fallback_read(out, false, 0) == ESP_OK && hashes == 1 && out[0] == 17);
    hardware_root = true;
    fail_write = expect_clock = false;
    const unsigned reads_before = reads;
    assert(board_entropy_fallback_read(out, true, 312) == ESP_OK && present && disk[47] == 1);
    assert(!strcmp((const char *)disk, "312:17"));
    assert(reads == reads_before + 1); /* Load, then commit without read-back. */
    memcpy(previous, out, sizeof(previous));
    assert(board_entropy_fallback_read(out, false, 0) == ESP_OK && disk[47] == 2);
    assert(!strcmp((const char *)disk, "312:17"));
    assert(memcmp(previous, out, sizeof(previous)) != 0);
    fail_hmac = true;
    assert(board_entropy_fallback_read(out, false, 0) != ESP_OK && !memcmp(out, zero, sizeof(out)) && disk[47] == 3);
    fail_hmac = false;
    hardware_root = false;
    assert(board_entropy_fallback_read(out, false, 0) == ESP_OK && hashes == 2);
    hardware_root = true;
    assert(board_entropy_fallback_read(out, false, 0) == ESP_OK && hashes == 2);
    memset(disk + CONTEXT, 0xff, COUNTER);
    const unsigned previous_writes = writes;
    expect_clock = true;
    assert(board_entropy_fallback_read(out, false, 0) == ESP_OK && writes == previous_writes);
    assert(out[0] == 17);
    puts("PASS board entropy fallback: committed count preferred, millisecond value on write failure, existing HMAC/SHA selection");
}
