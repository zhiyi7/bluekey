#pragma once
#include "hal/mlkem768.h"
#include "protocol/private_link.h"
#include <stdbool.h>

/* Monotonic terminal time of this binding, or zero if not known to be ended. */
int64_t steadkey_private_session_ended_at(const uint8_t session_id[16]);
/* Returns the current ready session binding for firmware lifecycle checks.
 * The session identifier never leaves firmware through this API. */
bool steadkey_private_session_current(uint8_t session_id[16]);
/* Read-only liveness check usable while an authenticated command is running.
 * The command owns the binding copied by the private dispatcher. */
bool steadkey_private_session_is_current(const uint8_t session_id[16]);

bool steadkey_private_handshake_begin(const steadkey_private_link *link,
                                     const uint8_t client_random[32], const uint8_t client_public[65],
                                     const uint8_t client_kem_public[STEADKEY_MLKEM768_PK_BYTES],
                                     uint8_t device_random[32], uint8_t device_public[65],
                                     uint8_t kem_ciphertext[STEADKEY_MLKEM768_CT_BYTES], uint8_t session_id[16]);
bool steadkey_private_handshake_finish(const steadkey_private_link *link,
                                      const uint8_t session_id[16], const uint8_t proof[32],
                                      uint8_t device_proof[32]);
/* Returns the current transport session identifier only to firmware code that
 * already owns the authenticated link. */
bool steadkey_private_session_binding(const steadkey_private_link *link, uint8_t session_id[16]);

void steadkey_private_disconnect(uint8_t carrier, uint16_t connection, uint32_t generation);
