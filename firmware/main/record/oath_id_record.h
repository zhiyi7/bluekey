#pragma once

#include "types_record.h"
#include "hal/oath_crypto.h"

enum { OATH_APP_ID_BYTES = 8 };
typedef struct { uint8_t bytes[OATH_APP_ID_BYTES]; } oath_application_id;

steadkey_result oath_id_find_unique(oath_application_id *out);
steadkey_result oath_id_upsert(const oath_application_id *id);

steadkey_result oath_id_delete(void);

typedef struct {
    uint8_t area, has_password, access_key[OATH_AUTH_KEY_BYTES];
} oath_check_record;

typedef struct {
    uint8_t source;
    uint8_t operation[16];
    vault_item_key key;
    oath_check_record next;
} oath_change_record;

steadkey_result oath_check_find_unique(oath_check_record *out);
steadkey_result oath_check_upsert(const oath_check_record *data);
steadkey_result oath_check_delete(void);
steadkey_result oath_change_find_unique(bool next, oath_change_record *out);
steadkey_result oath_change_create(bool next, const oath_change_record *data);
steadkey_result oath_change_delete(bool next);
