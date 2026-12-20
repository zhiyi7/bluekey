#include "s3_radio_entropy.h"

#include <stdatomic.h>

static atomic_flag entropy_gate = ATOMIC_FLAG_INIT;

bool s3_radio_entropy_claim(void)
{
    return !atomic_flag_test_and_set_explicit(&entropy_gate, memory_order_acquire);
}

void s3_radio_entropy_release(void)
{
    atomic_flag_clear_explicit(&entropy_gate, memory_order_release);
}
