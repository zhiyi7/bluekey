#pragma once

#include "auth/ctap_grants.h"

#define CTAP_PEER_ID_SIZE 7

typedef enum { CTAP_TOUCHED, CTAP_CANCELLED, CTAP_TIMED_OUT } ctap_touch;
typedef struct {
    void *context;
    ctap_touch (*touch)(void *context);
    bool (*cancelled)(void *context);
    void (*succeeded)(void);
    void (*open_management)(void);
    const uint8_t *mac_peer_id; // Private peer binding. Only BLE identities can bind a keyboard or relay.
    bool standard_fido;
    bool usb_fido;
    int64_t reset_allowed_until;
    ctap_pin_cache *pin_cache;
    int64_t management_until;
    uint16_t max_frame;
    /* Set only by the private encrypted dispatcher.  The identifier is an
     * internal session binding, not a client-visible transport key. */
    const uint8_t *private_session_id;
    bool private_session_ready;
} ctap_ui;
