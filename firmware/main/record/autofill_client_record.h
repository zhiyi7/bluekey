#pragma once

#include "types_record.h"

typedef struct { uint8_t bytes[7]; } autofill_client_id;
typedef struct { uint8_t public_key[65]; } autofill_client_registration;

/* This DEVICE-authenticated table does not expose its key to callers. */
steadkey_result autofill_client_find_unique(const autofill_client_id *id, autofill_client_registration *out);
steadkey_result autofill_client_upsert(const autofill_client_id *id, const autofill_client_registration *registration);
steadkey_result autofill_client_clear_all(void);
