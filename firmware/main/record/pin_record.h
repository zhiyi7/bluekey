#pragma once
#include "hal/vault_storage.h"
#include <stdbool.h>

typedef enum { VAULT_AREA_PRIMARY = 0, VAULT_AREA_SECONDARY = 1 } vault_item_area;
typedef struct { uint8_t bytes[16]; } vault_operation_id;
enum { PIN_CHECK_ENVELOPE_MAX = 96 };
typedef struct {
    vault_item_area area;
    uint8_t code_points; /* Zero for legacy checks. */
    uint8_t envelope_length, encrypted_check[PIN_CHECK_ENVELOPE_MAX];
} pin_check_record;
typedef struct { uint8_t failure_count; } pin_retry_state;

/* Board-internal. The caller authorizes first setup and prepares the record. */
steadkey_result pin_check_create(const pin_check_record *prepared_check);

/* Board-only operations. Caller holds the existing board business lock. */
steadkey_result pin_check_update(const pin_check_record *data);
steadkey_result pin_check_upsert(const pin_check_record *data);
steadkey_result pin_retry_find_unique(pin_retry_state *out);
steadkey_result pin_retry_create(const pin_retry_state *data);
steadkey_result pin_retry_update(const pin_retry_state *data);
steadkey_result pin_retry_upsert(const pin_retry_state *data);
/* Explicit repair; normal upsert never treats damaged data as absent. */
steadkey_result pin_retry_repair(const pin_retry_state *data);
typedef enum { PIN_CHANGE_RECORD_OLD, PIN_CHANGE_RECORD_NEW } pin_change_record_role;
typedef struct {
    vault_item_area source_area;
    vault_operation_id change_id;
    uint8_t check_binding[32];
    vault_item_key data_key;
    pin_check_record prepared_check; /* Only NEW; zero for OLD. */
} pin_change_record;

bool pin_check_record_valid(const pin_check_record *check);
steadkey_result pin_check_record_binding(const pin_check_record *check, uint8_t digest[32]);
steadkey_result pin_change_record_exists(pin_change_record_role role);
steadkey_result pin_change_record_create(pin_change_record_role role, const pin_change_record *data);
steadkey_result pin_check_find_unique(pin_check_record *out);
/* Caller must clear the operation-local key when finished. */
steadkey_result pin_change_record_find_unique(pin_change_record_role role, pin_change_record *out);
steadkey_result pin_change_record_delete(pin_change_record_role role);
steadkey_result pin_check_delete(void);
steadkey_result pin_retry_delete(void);
steadkey_result pin_check_find_active_area(vault_item_area *out);
