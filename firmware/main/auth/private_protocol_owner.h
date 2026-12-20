#pragma once

#include <stdbool.h>
#include <stdint.h>

typedef struct {
    bool valid;
    bool disconnected;
    uint32_t connection;
    uint32_t generation;
} bluekey_private_owner_state;

static inline bool bluekey_private_owner_is(const bluekey_private_owner_state *state,
                                             uint32_t connection, uint32_t generation)
{
    return state->valid && state->connection == connection && state->generation == generation;
}

static inline void bluekey_private_owner_publish(bluekey_private_owner_state *state,
                                                 uint32_t connection, uint32_t generation)
{
    state->valid = true;
    state->disconnected = false;
    state->connection = connection;
    state->generation = generation;
}

static inline void bluekey_private_owner_disconnect(bluekey_private_owner_state *state,
                                                     uint32_t connection, uint32_t generation)
{
    if (bluekey_private_owner_is(state, connection, generation)) state->disconnected = true;
}

static inline bool bluekey_private_owner_take_disconnect(bluekey_private_owner_state *state,
                                                          uint32_t connection, uint32_t generation)
{
    if (!bluekey_private_owner_is(state, connection, generation) || !state->disconnected) return false;
    state->disconnected = false;
    return true;
}

static inline void bluekey_private_owner_release(bluekey_private_owner_state *state,
                                                  uint32_t connection, uint32_t generation)
{
    if (bluekey_private_owner_is(state, connection, generation)) {
        state->valid = false;
        state->disconnected = false;
    }
}
