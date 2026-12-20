#pragma once
#include <stdbool.h>
#include <stdint.h>

/* The USB worker pumps the connection while an admitted application waits for
 * a physical button event. The application owns its validity epoch. */
bool usb_card_confirm_touch(int64_t timeout_us, bool (*still_valid)(uint32_t), uint32_t epoch);
