#pragma once

#include "types_record.h"
#include <stdbool.h>

enum { LOGIN_WIRE_LIMIT = 8192, LOGIN_INDEX_BUCKET_LIMIT = 32 * 1024, LOGIN_LOOKUP_KEY_BYTES = 254 };

typedef enum { LOGIN_TARGET_WEB, LOGIN_TARGET_ANDROID, LOGIN_TARGET_IOS, LOGIN_TARGET_LINK_ONLY } login_target_kind;
typedef enum {
    LOGIN_MATCH_BASE_DOMAIN, LOGIN_MATCH_HOST, LOGIN_MATCH_URL_EXACT,
    LOGIN_MATCH_URL_PREFIX, LOGIN_MATCH_EXACT_APP, LOGIN_MATCH_NEVER_FILL
} login_match_mode;
typedef enum {
    LOGIN_FIELD_TEXT, LOGIN_FIELD_CONCEALED, LOGIN_FIELD_EMAIL,
    LOGIN_FIELD_PHONE, LOGIN_FIELD_URL, LOGIN_FIELD_DATE
} login_field_kind;

typedef struct {
    login_target_kind kind;
    login_match_mode mode;
    vault_text_view reference, label, lookup_key;
} login_item_target;
typedef struct { login_field_kind kind; vault_text_view label, value; } login_item_field;
typedef struct {
    vault_item_buffer workspace;
    uint32_t revision;
    vault_text_view title, username, password, notes;
    uint8_t target_count, tag_count, extra_count;
    login_item_target targets[8];
    vault_text_view tags[16];
    login_item_field extra[16];
} login_item_data;
typedef struct {
    uint64_t revision;
    uint8_t target_digest[32];
    size_t next_match;
} login_item_query_cursor;

/* Borrowed views on write; on read all returned bytes belong to out->workspace.
 * Callers hold the existing execution lock. Derive the key from a target
 * using the caller's existing URL/App rules; zero bytes means no mapping.
 * The Record layer uses it for indexing, never persists it in the body. */
typedef size_t (*login_key_fn)(const login_item_target *target, login_target_kind *kind,
    char key[LOGIN_LOOKUP_KEY_BYTES]);
steadkey_result login_find_unique(const vault_record_context *storage, const vault_entry_id *id,
    uint32_t expected_revision, login_item_data *out);
/* NULL id generates one; a supplied ID must be unused. No overwrite. */
steadkey_result login_create(const vault_record_context *storage, const vault_entry_id *id,
    const login_item_data *data, login_key_fn derive, vault_item_write_result *result);
steadkey_result login_update(const vault_record_context *storage, const vault_entry_id *id,
    const login_item_data *data, const vault_item_write_request *request, login_key_fn derive, vault_item_write_result *result);
steadkey_result login_upsert(const vault_record_context *storage, const vault_entry_id *id,
    const login_item_data *data, const vault_item_write_request *request, login_key_fn derive, vault_item_write_result *result);
steadkey_result login_delete(const vault_record_context *storage, const vault_entry_id *id,
    const vault_item_write_request *request, login_key_fn derive, vault_item_write_result *result);
steadkey_result login_find_many(const vault_record_context *storage, vault_item_cursor *cursor, vault_entry_id *out);
steadkey_result login_check_index_sizes(char area);
/* Find by exact kind + complete lookup_key. Other target fields are ignored. */
steadkey_result login_find_many_by_site(const vault_record_context *storage,
    const login_item_target *target, login_key_fn derive, login_item_query_cursor *cursor, vault_entry_id *out);

/* Autofill supplies collect_candidate for one page. ID-only queries use
 * copy_site_id. Views expire on return, and visitors must not mutate storage.
 * CURSOR_END may follow successful visits when fewer than limit rows match. */
typedef steadkey_result (*login_site_visitor)(const vault_entry_id *id, const login_item_data *row,
    void *context, bool *stop);
steadkey_result login_visit_site(const vault_record_context *storage, const login_item_target *target,
    login_key_fn derive, login_item_query_cursor *cursor, size_t limit, login_site_visitor visit, void *context);
