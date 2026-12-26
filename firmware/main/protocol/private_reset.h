#pragma once
#include "protocol/private_message.h"
#include "auth/ctap_context.h"
#include "protocol/ctap_wire.h"

size_t steadkey_private_reset_dispatch(const steadkey_private_reset_request *request,
    uint8_t response[CTAP_LIMIT], const ctap_ui *ui);
