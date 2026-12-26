#pragma once

#include "auth/oath_session.h"
#include "protocol/oath_wire.h"
#include "record/types_record.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint8_t name[OATH_NAME_MAX], seed[OATH_SEED_MAX];
    uint8_t name_length, seed_length, digits, algorithm;
    bool touch;
} smartcard_oath_entry;

typedef enum {
    OATH_ENTRY_OK, OATH_ENTRY_END, OATH_ENTRY_UNAVAILABLE, OATH_ENTRY_AMBIGUOUS
} smartcard_oath_read_result;
typedef enum { OATH_ACCESS_SET, OATH_ACCESS_UNSET, OATH_ACCESS_UNAVAILABLE } smartcard_oath_access_result;
typedef enum { OATH_WRITE_OK, OATH_WRITE_FULL, OATH_WRITE_NOT_FOUND, OATH_WRITE_EXISTS, OATH_WRITE_INVALID, OATH_WRITE_UNAVAILABLE } smartcard_oath_write_result;

typedef struct {
    void *context;
    smartcard_oath_access_result (*access)(void *context, uint8_t id[8], uint8_t key[OATH_AUTH_KEY_BYTES]);
    uint32_t (*auth_epoch)(void *context);
    bool (*set_access)(void *context, const uint8_t key[OATH_AUTH_KEY_BYTES]);
    bool (*unlock)(void *context);
    bool (*challenge)(void *context, uint8_t output[OATH_CHALLENGE_BYTES]);
    smartcard_oath_read_result (*read)(void *context, vault_item_cursor *cursor, smartcard_oath_entry *entry);
    /* Resolve exactly one account by name; OATH_ENTRY_END means not found. */
    smartcard_oath_read_result (*lookup)(void *context, const uint8_t *name, size_t length,
                                         smartcard_oath_entry *entry);
    smartcard_oath_write_result (*put)(void *context, const smartcard_oath_entry *entry);
    smartcard_oath_write_result (*remove)(void *context, const uint8_t *name, size_t length);
    smartcard_oath_write_result (*rename)(void *context, const uint8_t *old_name, size_t old_length,
                                          const uint8_t *new_name, size_t new_length);
    bool (*erase)(void *context);
    bool (*confirm)(void *context);
} smartcard_oath_storage;

typedef struct {
    steadkey_oath_card_auth auth;
    uint8_t counter[OATH_CHALLENGE_BYTES];
    uint8_t operation, mode;
    vault_item_cursor cursor;
} smartcard_oath_session;

void smartcard_oath_reset(smartcard_oath_session *session);

size_t smartcard_oath_run(smartcard_oath_session *session, const smartcard_oath_storage *storage,
                          const smartcard_apdu *request, uint8_t *output, size_t capacity);
