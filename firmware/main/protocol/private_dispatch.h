#pragma once

#include "auth/ctap_context.h"
#include "auth/private_session.h"

size_t steadkey_private_dispatch_message(const steadkey_private_link *link, bool encrypted, const char *operation,
                                       const uint8_t *message, size_t length, uint8_t *response,
                                       size_t capacity, const ctap_ui *ui);
