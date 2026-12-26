#pragma once

#include "protocol/private_link.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef size_t (*steadkey_private_dispatch)(void *context, const steadkey_private_link *link,
                                          bool encrypted, const char *operation, const uint8_t *message,
                                          size_t length, uint8_t *response, size_t capacity);
typedef bool (*steadkey_private_send_record)(void *context, const uint8_t *record, size_t length);

// The carrier supplies complete records, one at a time, from its worker.
void steadkey_private_receive(const steadkey_private_link *link, const uint8_t *record, size_t length,
                             steadkey_private_dispatch dispatch, steadkey_private_send_record send,
                             void *context);
void steadkey_private_tick(void);
/* Session lifecycle invalidates the associated authenticated fragments. */
void steadkey_private_record_clear_assembly(void);
