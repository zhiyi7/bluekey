#pragma once
#include "protocol/ctap_wire.h"
uint8_t steadkey_process_client_pin(cbor_item args, cbor_writer *writer, const uint8_t *mac_peer,
    bool for_management, bool standard_pin, bool usb_fido, bool *issued_ppuat);
