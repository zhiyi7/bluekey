#pragma once

#include <stdbool.h>
#include <stdint.h>

typedef struct {
    bool valid;
    bool disconnected;
    uint32_t connection;
    uint32_t generation;
} steadkey_private_owner_state;

static inline bool steadkey_private_owner_is(const steadkey_private_owner_state *state,
                                             uint32_t connection, uint32_t generation)
{
    return state->valid && state->connection == connection && state->generation == generation;
}

static inline void steadkey_private_owner_publish(steadkey_private_owner_state *state,
                                                 uint32_t connection, uint32_t generation)
{
    state->valid = true;
    state->disconnected = false;
    state->connection = connection;
    state->generation = generation;
}

static inline void steadkey_private_owner_disconnect(steadkey_private_owner_state *state,
                                                     uint32_t connection, uint32_t generation)
{
    if (steadkey_private_owner_is(state, connection, generation)) state->disconnected = true;
}

static inline bool steadkey_private_owner_take_disconnect(steadkey_private_owner_state *state,
                                                          uint32_t connection, uint32_t generation)
{
    if (!steadkey_private_owner_is(state, connection, generation) || !state->disconnected) return false;
    state->disconnected = false;
    return true;
}

static inline void steadkey_private_owner_release(steadkey_private_owner_state *state,
                                                  uint32_t connection, uint32_t generation)
{
    if (steadkey_private_owner_is(state, connection, generation)) {
        state->valid = false;
        state->disconnected = false;
    }
}
