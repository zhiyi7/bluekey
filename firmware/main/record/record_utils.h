#pragma once

#include "types_record.h"
#include "root_key/root_key_service.h"
#include <stdbool.h>

/* Caller supplies the group, and holds the existing execution lock through
 * insertion. NULL/empty prefix is allowed; otherwise 1–14 [a-z0-9] characters.
 * Only a confirmed free name is returned; this does not reserve the path. */
steadkey_result record_generate_filename(const char *namespace_path, const char *prefix,
    vault_item_filename *out);

/* Shared sampler for IDs that have additional bytes beyond the filename. */
steadkey_result record_random_alnum(uint8_t *out, size_t length);

/* Internal path builders: callers pass a validated area, a banked constant
 * from steadkey_record_namespace.h, and an already validated record name.
 * Provide room for area + '/' + group, plus '/' + name for the item form,
 * and the terminating NUL. */
size_t record_banked_namespace(char *out, char area, const char *group);
void record_banked_item_path(char *out, char area, const char *group,
    const uint8_t *name, size_t name_length);
bool record_is_alnum(const uint8_t *bytes, size_t length);

/* Resolve a record protection purpose through the shared root service. */
steadkey_result record_prepare_root_key(steadkey_scope scope, const char *name, vault_item_key *key);
/* Read one fixed-length record with the caller's prepared key. */
steadkey_result record_read_exact(const char *path, const vault_item_key *key, uint8_t *wire,
    size_t size, steadkey_result missing);
bool record_banked_context_valid(const vault_record_context *storage);
bool record_entry_id_valid(const vault_entry_id *id);

/* Length prefix used by optional text fields. */
enum { RECORD_TEXT_FIELD_ABSENT = UINT16_MAX };
void record_write_optional_text_length(uint8_t out[2], vault_text_view field);
/* Caller has already checked output capacity. Preserve absent vs empty. */
vault_text_view record_copy_text_field(vault_text_view field, uint8_t *workspace, size_t offset);

/* Map native storage errors for variable-length typed records. */
steadkey_result record_read_payload(const char *path, const vault_item_key *key,
    uint8_t *wire, size_t capacity, size_t *length);

/* Read one native name with a shared enumeration contract. A successful step
 * must return exactly one name. Errors do not advance the caller's cursor.
 * Internal callers supply a valid namespace and non-NULL cursor/output. */
steadkey_result record_next_filename(const char *namespace_path,
    vault_namespace_cursor *cursor, vault_item_filename *out);
/* Ordinary 15-character IDs. Formats with extra rules call record_next_filename. */
steadkey_result record_next_banked_id(char area, const char *group,
    vault_namespace_cursor *cursor, steadkey_result invalid_id, vault_entry_id *out);
steadkey_result record_find_many_banked(const vault_record_context *storage, const char *group,
    vault_item_cursor *cursor, steadkey_result invalid_id, vault_entry_id *out);

steadkey_result record_mix_key(const vault_item_key *base, const void *info, size_t length, vault_item_key *out);

/* Per-record errors that can be isolated in a read-only search. */
static inline bool record_is_damaged(steadkey_result rc)
{
    return rc == STEADKEY_ERR_RECORD_FORMAT_INVALID || rc == STEADKEY_ERR_RECORD_BINDING_MISMATCH ||
        rc == STEADKEY_ERR_VAULT_RECORD_AUTHENTICATION_FAILED || rc == STEADKEY_ERR_VAULT_ENVELOPE_FORMAT_INVALID ||
        rc == STEADKEY_ERR_VAULT_NATIVE_OBJECT_TYPE_MISMATCH;
}
