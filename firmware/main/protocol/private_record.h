#pragma once

#include "protocol/private_link.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef size_t (*bluekey_private_dispatch)(void *context, const bluekey_private_link *link,
                                          bool encrypted, const char *operation, const uint8_t *message,
                                          size_t length, uint8_t *response, size_t capacity);
typedef bool (*bluekey_private_send_record)(void *context, const uint8_t *record, size_t length);

// The carrier supplies complete records, one at a time, from its worker.
void bluekey_private_receive(const bluekey_private_link *link, const uint8_t *record, size_t length,
                             bluekey_private_dispatch dispatch, bluekey_private_send_record send,
                             void *context);
void bluekey_private_tick(void);
/* Session lifecycle invalidates the associated authenticated fragments. */
void bluekey_private_record_clear_assembly(void);
