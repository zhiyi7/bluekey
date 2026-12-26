#include "steadkey_record_namespace.h"
#include "login_record.h"
#include "hal/crypto.h"
#include "record_utils.h"
#include "mbedtls/platform_util.h"

#include <stdlib.h>
#include <string.h>

enum {
    PATH_CAP = 2 * VAULT_ITEM_NAME_BYTES + 2,
    LOOKUP_KEY_LIMIT = LOGIN_LOOKUP_KEY_BYTES - 1,
    ABSENT_TEXT = UINT16_MAX,
    BODY_HEADER = 8,
    INDEX_HEADER = 4
};

static const uint8_t body_magic[BODY_HEADER - 4] = {'L', 'O', 'G', 2};
static const uint8_t index_magic[INDEX_HEADER] = {'L', 'I', 'X', 1};
/* Protected by the same caller-held execution lock as the records. */
static uint64_t query_revision[2] = {1, 1};

typedef struct { uint8_t *bytes; size_t size, capacity; } blob;
typedef struct { uint8_t *bytes; size_t size, at; bool decode; } wire;

static void body_path(char area, const vault_entry_id *id, char path[PATH_CAP])
{
    record_banked_item_path(path, area, STEADKEY_RECORD_NS_LOGIN, id->bytes, sizeof(id->bytes));
}

static const char *const index_groups[] = {STEADKEY_RECORD_NS_LOGIN_INDEX_WEB,
    STEADKEY_RECORD_NS_LOGIN_INDEX_ANDROID, STEADKEY_RECORD_NS_LOGIN_INDEX_IOS};

steadkey_result login_check_index_sizes(char area)
{
    if (area != 'a' && area != 'b') return STEADKEY_ERR_INVALID_ARGUMENT;
    for (size_t i = 0; i < sizeof(index_groups) / sizeof(*index_groups); ++i) {
        char ns[VAULT_ITEM_NAME_BYTES + 1];
        record_banked_namespace(ns, area, index_groups[i]);
        const steadkey_result rc = vault_check_namespace_sizes(ns, LOGIN_INDEX_BUCKET_LIMIT);
        if (rc != STEADKEY_OK) return rc;
    }
    return STEADKEY_OK;
}

static bool index_path(char area, login_target_kind kind, vault_text_view key, char path[PATH_CAP])
{
    if ((unsigned)kind >= sizeof(index_groups) / sizeof(*index_groups) ||
        !key.bytes || !key.length || key.length > LOOKUP_KEY_LIMIT) return false;
    const size_t count = key.length < VAULT_ITEM_NAME_BYTES ? key.length : VAULT_ITEM_NAME_BYTES;
    const size_t start = kind == LOGIN_TARGET_WEB ? 0 : key.length - count;
    const size_t label = record_banked_namespace(path, area, index_groups[kind]) + 1;
    path[label - 1] = '/';
    for (size_t i = 0; i < key.length; ++i) {
        unsigned c = key.bytes[i];
        if (c == ':' && kind == LOGIN_TARGET_WEB) c = '_';
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
              c == '.' || c == '-' || c == '_')) return false;
        if (i >= start && i - start < count) path[label + i - start] = (char)c;
    }
    path[label + count] = 0;
    return strcmp(path + label, ".") && strcmp(path + label, "..");
}

static bool same(vault_text_view a, vault_text_view b)
{
    return a.length == b.length && (!a.length || (a.bytes && b.bytes && memcmp(a.bytes, b.bytes, a.length) == 0));
}

static void discard(blob *b)
{
    if (b->bytes) mbedtls_platform_zeroize(b->bytes, b->capacity);
    free(b->bytes);
    *b = (blob){0};
}

static steadkey_result load_blob(const char *path, const vault_item_key *key, size_t limit, blob *out)
{
    steadkey_result rc = vault_load_item(path, key, limit, &out->bytes, &out->size);
    out->capacity = out->size;
    return rc;
}

static bool wire_u8(wire *w, uint8_t *n)
{
    if (w->at >= w->size) return false;
    if (w->decode) *n = w->bytes[w->at];
    else if (w->bytes) w->bytes[w->at] = *n;
    ++w->at;
    return true;
}

/* Also serves as the structure/length validator. No field content policy. */
static bool wire_text(wire *w, vault_text_view *v, size_t limit)
{
    if (w->size - w->at < 2) return false;
    size_t n;
    if (w->decode) {
        n = ((size_t)w->bytes[w->at] << 8) | w->bytes[w->at + 1];
    } else {
        if (v->length > limit || (!v->bytes && v->length)) return false;
        n = v->bytes ? v->length : ABSENT_TEXT;
        if (w->bytes) {
            w->bytes[w->at] = (uint8_t)(n >> 8);
            w->bytes[w->at + 1] = (uint8_t)n;
        }
    }
    w->at += 2;
    if (n == ABSENT_TEXT) {
        if (w->decode) *v = (vault_text_view){0};
        return true;
    }
    if (n > limit || n > w->size - w->at) return false;
    if (w->decode) *v = (vault_text_view){w->bytes + w->at, n};
    else if (n && w->bytes) memcpy(w->bytes + w->at, v->bytes, n);
    w->at += n;
    return true;
}

static bool visit_body(wire *w, login_item_data *row, bool legacy)
{
    if (!wire_u8(w, &row->target_count) || row->target_count > 8 ||
        !wire_u8(w, &row->tag_count) || row->tag_count > 16 ||
        !wire_u8(w, &row->extra_count) || row->extra_count > 16 ||
        !wire_text(w, &row->title, 128) || !wire_text(w, &row->username, 1024) ||
        !wire_text(w, &row->password, 1024) || !wire_text(w, &row->notes, 1024)) return false;

    for (size_t i = 0; i < row->target_count; ++i) {
        login_item_target *t = &row->targets[i];
        if (!w->decode && ((unsigned)t->kind > LOGIN_TARGET_LINK_ONLY ||
                           (unsigned)t->mode > LOGIN_MATCH_NEVER_FILL)) return false;
        uint8_t kind = (uint8_t)t->kind, mode = (uint8_t)t->mode;
        if (!wire_u8(w, &kind) || kind > LOGIN_TARGET_LINK_ONLY ||
            !wire_u8(w, &mode) || mode > LOGIN_MATCH_NEVER_FILL ||
            !wire_text(w, &t->reference, 2048) || !wire_text(w, &t->label, 64)) return false;
        t->kind = (login_target_kind)kind;
        t->mode = (login_match_mode)mode;
        if (legacy) {
            vault_text_view ignored = {0};
            if (!wire_text(w, &ignored, LOOKUP_KEY_LIMIT)) return false;
        }
    }
    for (size_t i = 0; i < row->tag_count; ++i)
        if (!wire_text(w, &row->tags[i], 64)) return false;
    for (size_t i = 0; i < row->extra_count; ++i) {
        login_item_field *f = &row->extra[i];
        if (!w->decode && (unsigned)f->kind > LOGIN_FIELD_DATE) return false;
        uint8_t kind = (uint8_t)f->kind;
        if (!wire_u8(w, &kind) || kind > LOGIN_FIELD_DATE || !wire_text(w, &f->label, 64) ||
            !wire_text(w, &f->value, 1024)) return false;
        f->kind = (login_field_kind)kind;
    }
    return true;
}

static void put_revision(uint8_t *p, uint32_t n)
{
    for (size_t i = 0; i < 4; ++i) p[i] = (uint8_t)(n >> (24 - i * 8));
}

static steadkey_result encode_body(const login_item_data *data, blob *out)
{
    login_item_data fields = *data;
    wire measure = {NULL, SIZE_MAX, BODY_HEADER, false};
    if (!visit_body(&measure, &fields, false)) return STEADKEY_ERR_INVALID_ARGUMENT;
    if (measure.at > LOGIN_WIRE_LIMIT) return STEADKEY_ERR_LOGIN_RECORD_ENCODED_SIZE_LIMIT_EXCEEDED;
    out->bytes = malloc(measure.at);
    if (!out->bytes) return STEADKEY_ERR_NO_MEMORY;
    out->capacity = measure.at;
    memcpy(out->bytes, body_magic, sizeof(body_magic));
    wire w = {out->bytes, out->capacity, BODY_HEADER, false};
    if (!visit_body(&w, &fields, false)) {
        discard(out);
        return STEADKEY_ERR_INVALID_ARGUMENT;
    }
    out->size = w.at;
    return STEADKEY_OK;
}

static steadkey_result decode_body(blob *b, login_item_data *row)
{
    if (b->size < BODY_HEADER || memcmp(b->bytes, body_magic, sizeof(body_magic) - 1) ||
        (b->bytes[3] != 1 && b->bytes[3] != body_magic[3])) return STEADKEY_ERR_RECORD_FORMAT_INVALID;
    *row = (login_item_data){0};
    for (size_t i = sizeof(body_magic); i < BODY_HEADER; ++i)
        row->revision = (row->revision << 8) | b->bytes[i];
    wire w = {b->bytes, b->size, BODY_HEADER, true};
    return row->revision && visit_body(&w, row, b->bytes[3] == 1) && w.at == w.size ?
        STEADKEY_OK : STEADKEY_ERR_RECORD_FORMAT_INVALID;
}

static steadkey_result load_body(const vault_record_context *storage, const vault_entry_id *id,
    blob *b, login_item_data *row)
{
    char path[PATH_CAP];
    body_path(storage->area, id, path);
    steadkey_result rc = load_blob(path, storage->record_key, LOGIN_WIRE_LIMIT, b);
    if (rc == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND) return STEADKEY_ERR_RECORD_NOT_FOUND;
    if (rc == STEADKEY_OK) rc = decode_body(b, row);
    return rc;
}

steadkey_result login_find_unique(const vault_record_context *storage, const vault_entry_id *id,
    uint32_t expected_revision, login_item_data *out)
{
    if (!record_banked_context_valid(storage) || !record_entry_id_valid(id) || !out ||
        (!out->workspace.bytes && out->workspace.capacity)) return STEADKEY_ERR_INVALID_ARGUMENT;
    blob b = {0};
    login_item_data row;
    steadkey_result rc = load_body(storage, id, &b, &row);
    if (rc == STEADKEY_OK && expected_revision && row.revision != expected_revision)
        rc = STEADKEY_ERR_STATE_CONFLICT;
    if (rc == STEADKEY_OK) {
        /* Copy only field contents; preserve missing vs present-empty views. */
        vault_text_view *views[4 + 2 * 8 + 16 + 2 * 16] =
            {&row.title, &row.username, &row.password, &row.notes};
        size_t n = 4, needed = 0;
        for (size_t i = 0; i < row.target_count; ++i) {
            views[n++] = &row.targets[i].reference;
            views[n++] = &row.targets[i].label;
        }
        for (size_t i = 0; i < row.tag_count; ++i) views[n++] = &row.tags[i];
        for (size_t i = 0; i < row.extra_count; ++i) {
            views[n++] = &row.extra[i].label;
            views[n++] = &row.extra[i].value;
        }
        for (size_t i = 0; i < n; ++i) needed += views[i]->length;
        out->workspace.required = needed;
        if (needed > out->workspace.capacity) rc = STEADKEY_ERR_BUFFER_TOO_SMALL;
        else {
            size_t offset = 0;
            for (size_t i = 0; i < n; ++i) {
                const vault_text_view source = *views[i];
                *views[i] = record_copy_text_field(source, out->workspace.bytes, offset);
                offset += source.length;
            }
            row.workspace = out->workspace;
            *out = row;
        }
    }
    discard(&b);
    return rc;
}

typedef struct { vault_entry_id id; vault_text_view key; size_t next; } mapping;

static bool mapping_at(const blob *b, size_t pos, mapping *out)
{
    if (pos > b->size || b->size - pos < sizeof(out->id.bytes) + 1) return false;
    memcpy(out->id.bytes, b->bytes + pos, sizeof(out->id.bytes));
    pos += sizeof(out->id.bytes);
    const size_t n = b->bytes[pos++];
    if (!n || n > LOOKUP_KEY_LIMIT || n > b->size - pos || !record_entry_id_valid(&out->id)) return false;
    out->key = (vault_text_view){b->bytes + pos, n};
    out->next = pos + n;
    return true;
}

static steadkey_result load_bucket(const char *path, login_target_kind kind, const vault_item_key *key, blob *b)
{
    steadkey_result rc = load_blob(path, key, LOGIN_INDEX_BUCKET_LIMIT, b);
    if (rc != STEADKEY_OK) return rc;
    if (b->size <= INDEX_HEADER || memcmp(b->bytes, index_magic, INDEX_HEADER))
        return STEADKEY_ERR_LOGIN_INDEX_BUCKET_FORMAT_INVALID;
    for (size_t pos = INDEX_HEADER; pos < b->size;) {
        mapping m;
        char actual[PATH_CAP];
        if (!mapping_at(b, pos, &m) || !index_path(path[0], kind, m.key, actual))
            return STEADKEY_ERR_LOGIN_INDEX_BUCKET_FORMAT_INVALID;
        if (strcmp(path, actual)) return STEADKEY_ERR_LOGIN_INDEX_BUCKET_BINDING_MISMATCH;
        pos = m.next;
    }
    return STEADKEY_OK;
}

static steadkey_result rebuild_bucket(const vault_record_context *storage, login_target_kind kind, const char *path,
    login_key_fn derive);

/* Only rebuild a bucket whose authenticated contents are structurally wrong.
 * An absent bucket can legitimately have no mappings. Do not turn a normal
 * miss, an authentication error or an I/O failure into a full Login scan. */
static steadkey_result load_index(const vault_record_context *s, const char *path,
    login_target_kind kind, blob *b, bool *rebuilt, login_key_fn derive)
{
    if (rebuilt) *rebuilt = false;
    steadkey_result rc = load_bucket(path, kind, s->index_key, b);
    if (rc != STEADKEY_ERR_LOGIN_INDEX_BUCKET_FORMAT_INVALID &&
        rc != STEADKEY_ERR_LOGIN_INDEX_BUCKET_BINDING_MISMATCH) return rc;
    discard(b);
    rc = rebuild_bucket(s, kind, path, derive);
    if (rc != STEADKEY_OK) return rc;
    if (rebuilt) *rebuilt = true;
    return load_bucket(path, kind, s->index_key, b);
}

/* In-memory append only; the bucket itself is written once per edit/rebuild. */
static steadkey_result append_mapping(blob *b, const vault_entry_id *id, vault_text_view key)
{
    const size_t used = b->size ? b->size : INDEX_HEADER;
    const size_t added = sizeof(id->bytes) + 1 + key.length;
    if (used > LOGIN_INDEX_BUCKET_LIMIT - added) return STEADKEY_ERR_VAULT_RECORD_TOO_LARGE;
    if (b->capacity < used + added) {
        const size_t grown = b->capacity <= SIZE_MAX / 2 ? b->capacity * 2 : b->capacity;
        const size_t wanted = grown > used + added ? grown : used + added;
        const size_t cap = wanted < LOGIN_INDEX_BUCKET_LIMIT ? wanted : LOGIN_INDEX_BUCKET_LIMIT;
        /* Contains only public lookup identifiers and record IDs. */
        uint8_t *p = realloc(b->bytes, cap);
        if (!p) return STEADKEY_ERR_NO_MEMORY;
        b->bytes = p;
        b->capacity = cap;
    }
    if (!b->size) memcpy(b->bytes, index_magic, INDEX_HEADER);
    memcpy(b->bytes + used, id->bytes, sizeof(id->bytes));
    b->bytes[used + sizeof(id->bytes)] = (uint8_t)key.length;
    memcpy(b->bytes + used + sizeof(id->bytes) + 1, key.bytes, key.length);
    b->size = used + added;
    return STEADKEY_OK;
}

static steadkey_result save_bucket(const char *path, const vault_item_key *key, const blob *b)
{
    if (b->size > INDEX_HEADER) return vault_write_item(path, key, b->bytes, b->size);
    const steadkey_result rc = vault_delete_item(path);
    /* The desired final state of this derived bucket is absent. */
    return rc == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND ? STEADKEY_OK : rc;
}

/* Cache only for one index operation. Keys never enter the body encoder. */
typedef struct {
    login_item_data row;
    char keys[8][LOGIN_LOOKUP_KEY_BYTES];
} indexed_login;

static void derive_targets(indexed_login *entry, login_key_fn derive)
{
    for (size_t i = 0; i < entry->row.target_count; ++i) {
        login_item_target *t = &entry->row.targets[i];
        const size_t n = derive(t, &t->kind, entry->keys[i]);
        t->lookup_key = n ? (vault_text_view){(const uint8_t *)entry->keys[i], n} : (vault_text_view){0};
    }
}

static bool body_has_mapping(const login_item_data *row, const login_item_target *target, login_key_fn derive)
{
    char key[LOGIN_LOOKUP_KEY_BYTES];
    for (size_t i = 0; i < row->target_count; ++i) {
        const login_item_target *t = &row->targets[i];
        login_target_kind kind = t->kind;
        const size_t n = derive(t, &kind, key);
        if (n && kind == target->kind && same((vault_text_view){(const uint8_t *)key, n}, target->lookup_key))
            return true;
    }
    return false;
}

static bool has_mapping(const login_item_data *row, const login_item_target *target, size_t before)
{
    for (size_t i = 0; row && i < before; ++i)
        if (row->targets[i].kind == target->kind && same(row->targets[i].lookup_key, target->lookup_key))
            return true;
    return false;
}

/* Apply one bucket's changes in one write. "from" is the list driving the
 * delta, "other" is the record at the other side of the edit. */
static steadkey_result edit_bucket(const vault_record_context *s, const vault_entry_id *id,
    const char *path, login_target_kind kind, const login_item_data *from,
    const login_item_data *other, bool add, login_key_fn derive)
{
    blob b = {0};
    steadkey_result rc = load_index(s, path, kind, &b, NULL, derive);
    if (rc == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND) rc = STEADKEY_OK;
    bool changed = false;
    for (size_t i = 0; rc == STEADKEY_OK && i < from->target_count; ++i) {
        const login_item_target *t = &from->targets[i];
        if (!t->lookup_key.bytes || t->kind != kind || has_mapping(from, t, i) ||
            (other && has_mapping(other, t, other->target_count))) continue;
        char p[PATH_CAP];
        if (!index_path(s->area, t->kind, t->lookup_key, p)) {
            rc = STEADKEY_ERR_RECORD_FORMAT_INVALID;
            break;
        }
        if (strcmp(path, p)) continue;
        bool found = false;
        for (size_t pos = INDEX_HEADER; pos < b.size;) {
            mapping m;
            if (!mapping_at(&b, pos, &m)) {
                rc = STEADKEY_ERR_LOGIN_INDEX_BUCKET_FORMAT_INVALID;
                break;
            }
            if (same(t->lookup_key, m.key) && !memcmp(id->bytes, m.id.bytes, sizeof(id->bytes))) {
                found = true;
                if (add) break;
                memmove(b.bytes + pos, b.bytes + m.next, b.size - m.next);
                b.size -= m.next - pos;
                changed = true;
            } else pos = m.next;
        }
        if (rc == STEADKEY_OK && add && !found) {
            rc = append_mapping(&b, id, t->lookup_key);
            changed = true;
        }
    }
    if (rc == STEADKEY_OK && changed) rc = save_bucket(path, s->index_key, &b);
    discard(&b);
    return rc;
}

static steadkey_result edit_index(const vault_record_context *s, const vault_entry_id *id,
    const login_item_data *from, const login_item_data *other, bool add, login_key_fn derive)
{
    if (!from) return STEADKEY_OK;
    char done[8][PATH_CAP];
    size_t count = 0;
    for (size_t i = 0; i < from->target_count; ++i) {
        const login_item_target *t = &from->targets[i];
        if (!t->lookup_key.bytes || (other && has_mapping(other, t, other->target_count))) continue;
        char path[PATH_CAP];
        if (!index_path(s->area, t->kind, t->lookup_key, path)) return STEADKEY_ERR_RECORD_FORMAT_INVALID;
        bool handled = false;
        for (size_t j = 0; j < count; ++j) if (!strcmp(done[j], path)) handled = true;
        if (handled) continue;
        const steadkey_result rc = edit_bucket(s, id, path, t->kind, from, other, add, derive);
        if (rc != STEADKEY_OK) return rc;
        strcpy(done[count++], path);
    }
    return STEADKEY_OK;
}

static bool has_index(const login_item_data *row)
{
    for (size_t i = 0; row && i < row->target_count; ++i) if (row->targets[i].lookup_key.bytes) return true;
    return false;
}

static void invalidate_query(char area)
{
    uint64_t *rev = &query_revision[area == 'b'];
    if (!++*rev) ++*rev;
}

typedef enum { INSERT, UPDATE, UPSERT, DELETE } mutation;

static steadkey_result mutate(const vault_record_context *s, const vault_entry_id *id, const login_item_data *data,
    uint32_t expected, mutation op, login_key_fn derive, vault_item_write_result *result)
{
    if (!record_banked_context_valid(s) || !record_entry_id_valid(id) || !derive ||
        (op != DELETE && (!data || data->target_count > 8))) return STEADKEY_ERR_INVALID_ARGUMENT;
    blob previous = {0}, next = {0};
    indexed_login *rows = calloc(2, sizeof(*rows));
    if (!rows) return STEADKEY_ERR_NO_MEMORY;
    login_item_data *old = &rows[0].row, *current = &rows[1].row;
    char path[PATH_CAP];
    body_path(s->area, id, path);
    steadkey_result rc;
    if (op == INSERT) {
        rc = vault_item_exists(path);
        if (rc == STEADKEY_OK) rc = STEADKEY_ERR_ALREADY_EXISTS;
        else if (rc == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND) rc = STEADKEY_OK;
        old = NULL;
    } else {
        rc = load_body(s, id, &previous, old);
        if (rc == STEADKEY_ERR_RECORD_NOT_FOUND && op == UPSERT && !expected) {
            old = NULL;
            rc = STEADKEY_OK;
        }
        if (rc == STEADKEY_OK && old && expected && expected != old->revision) rc = STEADKEY_ERR_STATE_CONFLICT;
    }
    uint32_t revision = old ? old->revision : 0;
    if (rc == STEADKEY_OK && revision == UINT32_MAX) rc = STEADKEY_ERR_LOGIN_REVISION_LIMIT_REACHED;
    if (rc == STEADKEY_OK && old) derive_targets(&rows[0], derive);
    if (rc == STEADKEY_OK && data) {
        *current = *data;
        derive_targets(&rows[1], derive);
        rc = encode_body(current, &next);
        if (rc == STEADKEY_OK) put_revision(next.bytes + sizeof(body_magic), revision + 1);
    } else current = NULL;

    if (rc == STEADKEY_OK && (has_index(old) || has_index(current)) && !s->index_key)
        rc = STEADKEY_ERR_INVALID_ARGUMENT;
    if (rc == STEADKEY_OK) {
        invalidate_query(s->area);
        /* Add first. Until the body commits, lookup cross-checks each mapping
         * against the confirmed body, so a failed write cannot expose a false hit. */
        rc = edit_index(s, id, current, old, true, derive);
        if (rc == STEADKEY_OK) rc = data ?
            vault_write_item(path, s->record_key, next.bytes, next.size) : vault_delete_item(path);
        if (rc == STEADKEY_OK) {
            const steadkey_result cleanup = edit_index(s, id, old, current, false, derive);
            if (cleanup != STEADKEY_OK) rc = STEADKEY_ERR_LOGIN_INDEX_CLEANUP_INCOMPLETE;
            else if (result) *result = (vault_item_write_result){*id, revision + 1, op == DELETE};
        }
    }
    discard(&next);
    discard(&previous);
    free(rows);
    return rc;
}

steadkey_result login_create(const vault_record_context *storage, const vault_entry_id *id,
    const login_item_data *data, login_key_fn derive, vault_item_write_result *result)
{
    if (!record_banked_context_valid(storage) || !data || !result) return STEADKEY_ERR_INVALID_ARGUMENT;
    if (id) return mutate(storage, id, data, 0, INSERT, derive, result);
    char group[VAULT_ITEM_NAME_BYTES + 1];
    record_banked_namespace(group, storage->area, STEADKEY_RECORD_NS_LOGIN);
    vault_item_filename name;
    steadkey_result rc = record_generate_filename(group, NULL, &name);
    if (rc != STEADKEY_OK) return rc;
    vault_entry_id generated;
    memcpy(generated.bytes, name.text, sizeof(generated.bytes));
    return mutate(storage, &generated, data, 0, INSERT, derive, result);
}

steadkey_result login_update(const vault_record_context *storage, const vault_entry_id *id,
    const login_item_data *data, const vault_item_write_request *request, login_key_fn derive, vault_item_write_result *result)
{
    if (!request || !result) return STEADKEY_ERR_INVALID_ARGUMENT;
    return mutate(storage, id, data, request->expected_revision, UPDATE, derive, result);
}

steadkey_result login_upsert(const vault_record_context *storage, const vault_entry_id *id,
    const login_item_data *data, const vault_item_write_request *request, login_key_fn derive, vault_item_write_result *result)
{
    if (!request || !result) return STEADKEY_ERR_INVALID_ARGUMENT;
    return mutate(storage, id, data, request->expected_revision, UPSERT, derive, result);
}

steadkey_result login_delete(const vault_record_context *storage, const vault_entry_id *id,
    const vault_item_write_request *request, login_key_fn derive, vault_item_write_result *result)
{
    if (!request || !result) return STEADKEY_ERR_INVALID_ARGUMENT;
    return mutate(storage, id, NULL, request->expected_revision, DELETE, derive, result);
}

steadkey_result login_find_many(const vault_record_context *storage, vault_item_cursor *cursor, vault_entry_id *out)
{
    return record_find_many_banked(storage, STEADKEY_RECORD_NS_LOGIN, cursor,
        STEADKEY_ERR_LOGIN_RECORD_KEY_FORMAT_INVALID, out);
}

steadkey_result login_visit_site(const vault_record_context *storage, const login_item_target *target,
    login_key_fn derive, login_item_query_cursor *cursor, size_t limit, login_site_visitor visit, void *context)
{
    char path[PATH_CAP];
    if (!record_banked_context_valid(storage) || !storage->index_key || !target || !derive || !cursor || !limit || !visit ||
        !index_path(storage->area, target->kind, target->lookup_key, path) ||
        (!cursor->revision && cursor->next_match)) return STEADKEY_ERR_INVALID_ARGUMENT;
    uint8_t token[2 + LOOKUP_KEY_LIMIT] = {(uint8_t)storage->area, (uint8_t)target->kind};
    memcpy(token + 2, target->lookup_key.bytes, target->lookup_key.length);
    uint8_t digest[32];
    if (steadkey_sha256(token, 2 + target->lookup_key.length, digest) != STEADKEY_OK)
        return STEADKEY_ERR_CRYPTO_OPERATION_FAILED;
    uint64_t rev = query_revision[storage->area == 'b'];
    if (cursor->revision && (cursor->revision != rev || memcmp(cursor->target_digest, digest, sizeof(digest))))
        return STEADKEY_ERR_STALE_CURSOR;

    blob b = {0};
    bool rebuilt;
    steadkey_result rc = load_index(storage, path, target->kind, &b, &rebuilt, derive);
    if (rebuilt && (rc == STEADKEY_OK || rc == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND)) {
        if (cursor->revision) {
            discard(&b);
            return STEADKEY_ERR_STALE_CURSOR;
        }
        rev = query_revision[storage->area == 'b'];
    }
    size_t pos = cursor->next_match ? cursor->next_match : INDEX_HEADER;
    if (rc == STEADKEY_OK) {
        rc = STEADKEY_CURSOR_END;
        while (pos < b.size) {
            mapping m;
            if (!mapping_at(&b, pos, &m)) {
                rc = STEADKEY_ERR_LOGIN_INDEX_BUCKET_FORMAT_INVALID;
                break;
            }
            pos = m.next;
            if (!same(m.key, target->lookup_key)) continue;
            blob body = {0};
            login_item_data row;
            rc = load_body(storage, &m.id, &body, &row);
            const bool hit = rc == STEADKEY_OK && body_has_mapping(&row, target, derive);
            bool stop = false;
            if (hit) rc = visit(&m.id, &row, context, &stop);
            discard(&body);
            if (hit) {
                if (rc != STEADKEY_OK || stop || !--limit) break;
            } else if (rc != STEADKEY_OK && rc != STEADKEY_ERR_RECORD_NOT_FOUND && !record_is_damaged(rc)) {
                break;
            }
            rc = STEADKEY_CURSOR_END;
        }
    } else if (rc == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND) rc = STEADKEY_CURSOR_END;
    discard(&b);
    if (rc == STEADKEY_OK || rc == STEADKEY_CURSOR_END) {
        cursor->revision = rev;
        memcpy(cursor->target_digest, digest, sizeof(digest));
        cursor->next_match = pos;
    }
    return rc;
}

static steadkey_result copy_site_id(const vault_entry_id *id, const login_item_data *row,
    void *context, bool *stop)
{
    (void)row;
    (void)stop;
    *(vault_entry_id *)context = *id;
    return STEADKEY_OK;
}

steadkey_result login_find_many_by_site(const vault_record_context *storage,
    const login_item_target *target, login_key_fn derive, login_item_query_cursor *cursor, vault_entry_id *out)
{
    return out ? login_visit_site(storage, target, derive, cursor, 1, copy_site_id, out) : STEADKEY_ERR_INVALID_ARGUMENT;
}

static steadkey_result rebuild_bucket(const vault_record_context *storage, login_target_kind kind, const char *path,
    login_key_fn derive)
{
    blob index = {0};
    vault_namespace_cursor scan = {0};
    vault_entry_id id;
    indexed_login *entry = malloc(sizeof(*entry));
    if (!entry) return STEADKEY_ERR_NO_MEMORY;
    steadkey_result rc;
    while ((rc = record_next_banked_id(storage->area, STEADKEY_RECORD_NS_LOGIN, &scan,
        STEADKEY_ERR_LOGIN_RECORD_KEY_FORMAT_INVALID, &id)) == STEADKEY_OK) {
        blob body = {0};
        rc = load_body(storage, &id, &body, &entry->row);
        if (rc == STEADKEY_OK) {
            derive_targets(entry, derive);
            for (size_t i = 0; i < entry->row.target_count; ++i) {
                const login_item_target *t = &entry->row.targets[i];
                char p[PATH_CAP];
                if (t->kind != kind || !t->lookup_key.bytes || has_mapping(&entry->row, t, i)) continue;
                if (!index_path(storage->area, t->kind, t->lookup_key, p)) {
                    rc = STEADKEY_ERR_RECORD_FORMAT_INVALID;
                    break;
                }
                if (!strcmp(path, p)) rc = append_mapping(&index, &id, t->lookup_key);
                if (rc != STEADKEY_OK) break;
            }
        }
        discard(&body);
        if (rc != STEADKEY_OK) break;
    }
    if (rc == STEADKEY_CURSOR_END) {
        invalidate_query(storage->area);
        rc = save_bucket(path, storage->index_key, &index);
    }
    discard(&index);
    free(entry);
    return rc;
}
