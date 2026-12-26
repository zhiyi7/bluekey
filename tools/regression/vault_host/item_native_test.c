#include "bootstrap.h"
#include "protocol/steadkey_status.h"
#include "usecase/device.h"
/* Host-only native KV double; actual item wire, use cases, and Record implementations. */
#include "protocol/private_items.h"
#include "protocol/steadkey_private_protocol.generated.h"
#include "auth/private_management.h"
#include "auth/autofill_selection.h"
#include "protocol/private_settings.h"
#include "usecase/settings.h"
#include "usecase/shortcut.h"
#include "usecase/device_backup.h"
#include "usecase/fido.h"
#include "usecase/oath.h"
#include "hal/board_hardware.h"
#include "auth/credential_sessions.h"
#include "usecase/autofill.h"
#include "usecase/pin_vault.h"
#include "hal/crypto.h"
#include "hal/random.h"
#include "hal/vault_storage_private.h"
#include "root_key/root_service.h"
#include "record/steadkey_record_namespace.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static struct row {
    char path[40];
    size_t length;
    uint8_t data[17000];
    vault_item_key key;
} rows[24];

static struct row *lookup(const char *path)
{
    for (size_t i = 0; i < sizeof(rows) / sizeof(rows[0]); ++i)
        if (!strcmp(rows[i].path, path)) return rows + i;
    return NULL;
}

steadkey_result vault_item_exists(const char *path)
{
    return lookup(path) ? STEADKEY_OK : STEADKEY_ERR_VAULT_ITEM_NOT_FOUND;
}

steadkey_result vault_delete_item(const char *path)
{
    struct row *row = lookup(path);
    if (!row) return STEADKEY_ERR_VAULT_ITEM_NOT_FOUND;
    memset(row, 0, sizeof(*row));
    return STEADKEY_OK;
}

steadkey_result vault_read_item(const char *path, const vault_item_key *key, uint8_t *plain, size_t size, size_t *length)
{
    const struct row *row = lookup(path);
    if (!row) return STEADKEY_ERR_VAULT_ITEM_NOT_FOUND;
    if (memcmp(key, &row->key, sizeof(*key))) return STEADKEY_ERR_VAULT_RECORD_AUTHENTICATION_FAILED;
    *length = row->length;
    if (size < row->length) return STEADKEY_ERR_BUFFER_TOO_SMALL;
    memcpy(plain, row->data, row->length);
    return STEADKEY_OK;
}

steadkey_result vault_read_item_limited(const char *path, const vault_item_key *key,
    uint8_t *out, size_t capacity, size_t limit, size_t *length)
{
    const struct row *row = lookup(path);
    *length = 0;
    if (row && row->length > limit) return STEADKEY_ERR_RECORD_FORMAT_INVALID;
    return vault_read_item(path, key, out, capacity, length);
}

static unsigned login_loads, bucket_loads;
static bool fail_login_read;
steadkey_result vault_load_item(const char *path, const vault_item_key *key,
    size_t limit, uint8_t **out, size_t *length)
{
    *out = NULL;
    if (!strncmp(path, "a/login/", 8)) {
        ++login_loads;
        if (fail_login_read) return STEADKEY_ERR_IO_FAILURE;
    }
    if (!strncmp(path, "a/loginidxweb/", 14)) ++bucket_loads;
    uint8_t unused;
    steadkey_result rc = vault_read_item_limited(path, key, &unused, 0, limit, length);
    if (rc != STEADKEY_ERR_BUFFER_TOO_SMALL) return rc;
    uint8_t *data = malloc(*length);
    if (!data) return STEADKEY_ERR_NO_MEMORY;
    rc = vault_read_item(path, key, data, *length, length);
    if (rc == STEADKEY_OK) *out = data;
    else free(data);
    return rc;
}

steadkey_result vault_write_item(const char *path, const vault_item_key *key, const uint8_t *data, size_t size)
{
    struct row *row = lookup(path);
    if (!row)
        for (size_t i = 0; i < sizeof(rows) / sizeof(rows[0]); ++i)
            if (!rows[i].path[0]) { row = rows + i; break; }
    if (!row) return STEADKEY_ERR_NO_SPACE;
    assert(strlen(path) < sizeof(row->path) && size <= sizeof(row->data));
    strcpy(row->path, path);
    row->length = size;
    row->key = *key;
    memcpy(row->data, data, size);
    return STEADKEY_OK;
}

steadkey_result vault_check_namespace_sizes(const char *ns, size_t limit)
{
    const size_t n = strlen(ns);
    for (size_t i = 0; i < sizeof(rows) / sizeof(rows[0]); ++i)
        if (!strncmp(rows[i].path, ns, n) && rows[i].path[n] == '/' && rows[i].length > limit)
            return STEADKEY_ERR_RECORD_FORMAT_INVALID;
    return STEADKEY_OK;
}

steadkey_result vault_list_namespace(const char *ns, vault_namespace_cursor *cursor,
    vault_item_filename *names, size_t limit, size_t *count)
{
    *count = 0;
    const size_t n = strlen(ns);
    while (*count < limit) {
        const char *next = NULL;
        for (size_t i = 0; i < sizeof(rows) / sizeof(rows[0]); ++i) {
            const char *path = rows[i].path;
            if (strncmp(path, ns, n) || path[n] != '/') continue;
            const char *name = path + n + 1;
            if (strcmp(name, cursor->after.text) > 0 && (!next || strcmp(name, next) < 0)) next = name;
        }
        if (!next) break;
        strcpy(names[*count].text, next);
        cursor->after = names[(*count)++];
    }
    return *count ? STEADKEY_OK : STEADKEY_CURSOR_END;
}

steadkey_result vault_count_namespace(const char *ns, uint32_t *count)
{
    const size_t n = strlen(ns);
    *count = 0;
    for (size_t i = 0; i < sizeof(rows) / sizeof(rows[0]); ++i)
        if (!strncmp(rows[i].path, ns, n) && rows[i].path[n] == '/') ++*count;
    return STEADKEY_OK;
}

steadkey_result vault_delete_namespace(const char *ns)
{
    uint32_t count;
    vault_count_namespace(ns, &count);
    return count ? STEADKEY_ERR_NAMESPACE_NOT_EMPTY : STEADKEY_ERR_VAULT_NAMESPACE_NOT_FOUND;
}

steadkey_result vault_read_item_with_proof(const char *path, const vault_item_key *key,
    uint8_t *data, size_t size, size_t *length, const vault_item_key *proof_key, uint8_t *proof, size_t proof_len)
{
    (void)path; (void)key; (void)data; (void)size; (void)length; (void)proof_key; (void)proof; (void)proof_len;
    assert(!"item records do not use the FIDO proof");
    return STEADKEY_ERR_IO_FAILURE;
}

steadkey_result vault_write_item_with_proof(const char *path, const vault_item_key *key,
    const uint8_t *data, size_t size, const vault_item_key *proof_key, const uint8_t *proof, size_t proof_len)
{
    (void)path; (void)key; (void)data; (void)size; (void)proof_key; (void)proof; (void)proof_len;
    assert(!"item records do not use the FIDO proof");
    return STEADKEY_ERR_IO_FAILURE;
}

static uint32_t digest(uint32_t x, const uint8_t *p, size_t n)
{
    while (n--) x = (x ^ *p++) * 16777619;
    return x;
}

static void expand(uint32_t x, uint8_t out[32])
{
    for (size_t i = 0; i < 32; ++i) {
        x = x * 1103515245 + 12345;
        out[i] = x >> 24;
    }
}

steadkey_result steadkey_sha256(const uint8_t *input, size_t n, uint8_t out[32])
{
    expand(digest(2166136261u, input, n), out);
    return STEADKEY_OK;
}

static uint8_t fake_device;
steadkey_result root_service_named_record_key(steadkey_scope scope, const char *name, uint8_t out[32])
{
    if (strlen(name) > VAULT_ITEM_NAME_BYTES) return STEADKEY_ERR_INVALID_ARGUMENT;
    expand(digest((uint32_t)scope + fake_device * 256u, (const uint8_t *)name, strlen(name)), out);
    return STEADKEY_OK;
}

steadkey_result steadkey_hmac(steadkey_hash hash, const uint8_t *key, size_t k,
    const uint8_t *p, size_t size, uint8_t *out)
{
    uint8_t data[32];
    expand(digest(digest(hash, key, k), p, size), data);
    assert(hash != STEADKEY_HASH_SHA512);
    memcpy(out, data, hash == STEADKEY_HASH_SHA1 ? 20 : 32);
    return STEADKEY_OK;
}

steadkey_result random_bytes(void *out, size_t n)
{
    static uint32_t x;
    for (size_t i = 0; i < n; ++i) {
        x = x * 1103515245 + 12345;
        ((uint8_t *)out)[i] = x >> 24;
    }
    return STEADKEY_OK;
}


steadkey_result root_service_scope_enc_key(steadkey_scope scope, uint8_t out[32])
{
    return root_service_named_record_key(scope, "", out);
}

bool pin_open = true;
steadkey_result pin_vault_copy_key(vault_item_key *out, vault_item_area *area)
{
    if (!pin_open) return STEADKEY_ERR_ACCESS_DENIED;
    *out = (vault_item_key){.bytes = {7, 3, fake_device}};
    if (area) *area = fake_device ? VAULT_AREA_SECONDARY : VAULT_AREA_PRIMARY;
    return STEADKEY_OK;
}

int mbedtls_ct_memcmp(const void *a, const void *b, size_t n) { return memcmp(a, b, n); }
void mbedtls_platform_zeroize(void *p, size_t n) { memset(p, 0, n); }

static vault_text_view text(const char *s)
{
    return (vault_text_view){(const uint8_t *)s, strlen(s)};
}

static steadkey_result collect_site_id(const vault_entry_id *id, const login_item_data *row,
    void *context, bool *stop)
{
    (void)row;
    (void)stop;
    *(vault_entry_id *)context = *id;
    return STEADKEY_OK;
}

static void login_and_fill(void)
{
    login_item_data in = {.title = text("Demo"), .username = text("Alice"), .password = text("fixture only"),
        .target_count = 1, .targets = {{.kind = LOGIN_TARGET_WEB, .mode = LOGIN_MATCH_BASE_DOMAIN,
            .reference = text("https://git.example.com")}}};
    vault_item_write_result created, updated;
    assert(steadkey_login_save(NULL, 0, &in, &created) == STEADKEY_OK && created.revision == 1);
    /* Exercise the previous body format (one target, no tags/extra).
     * The obsolete stored key is ignored; the reference is authoritative. */
    char path[40];
    snprintf(path, sizeof(path), "a/login/%.*s", (int)sizeof(created.id.bytes), created.id.bytes);
    struct row *legacy = lookup(path);
    assert(legacy && legacy->data[3] == 2);
    static const uint8_t obsolete_key[] = {0, 11, 'o','b','s','o','l','e','t','e','.','i','o'};
    legacy->data[3] = 1;
    memcpy(legacy->data + legacy->length, obsolete_key, sizeof(obsolete_key));
    legacy->length += sizeof(obsolete_key);
    assert(steadkey_login_save(&created.id, 0, &in, &updated) == STEADKEY_ERR_ALREADY_EXISTS);
    assert(steadkey_login_save(&created.id, 2, &in, &updated) == STEADKEY_ERR_STATE_CONFLICT);

    steadkey_login_target site;
    assert(steadkey_login_parse_web_target("https://www.example.com", 23, false, &site));
    uint8_t scratch[LOGIN_WORKSPACE_BYTES];
    login_item_data reading = {.workspace = {.bytes = scratch, .capacity = sizeof(scratch)}};
    const uint8_t nonce[STEADKEY_AUTOFILL_QUERY_BYTES] = {1};
    const char service[] = "https://www.example.com";
    steadkey_autofill_request query;
    steadkey_autofill_page page;
    steadkey_autofill_choice choice;
    steadkey_autofill_credential credential;
    assert(steadkey_autofill_prepare(5, nonce, true, STEADKEY_AUTOFILL_WEB, service, sizeof(service)-1, &query) == STEADKEY_OK);
    login_loads = bucket_loads = 0;
    assert(steadkey_autofill_page_read(&query, &page) == STEADKEY_OK && page.count == 1);
    assert(login_loads == 1 && bucket_loads == 1 && !page.more);
    assert(!memcmp(&page.rows[0].selection.id, &created.id, sizeof(created.id)));
    steadkey_autofill_clear();
    login_item_data exact = in;
    exact.targets[0].reference = text(service);
    vault_item_write_result other;
    assert(steadkey_login_save(NULL, 0, &exact, &other) == STEADKEY_OK);
    login_loads = bucket_loads = 0;
    assert(steadkey_autofill_page_read(&query, &page) == STEADKEY_OK && page.count == 2);
    assert(!memcmp(&page.rows[0].selection.id, &other.id, sizeof(other.id)));
    assert(!memcmp(&page.rows[1].selection.id, &created.id, sizeof(created.id)));
    assert(login_loads == 2 && bucket_loads == 1);
    fail_login_read = true;
    assert(steadkey_autofill_page_read(&query, &page) == STEADKEY_ERR_IO_FAILURE);
    fail_login_read = false;
    assert(steadkey_login_remove(&other.id, 1, &updated) == STEADKEY_OK);
    assert(steadkey_autofill_page_read(&query, &page) == STEADKEY_OK && page.count == 1);
    assert(page.rows[0].selection.ordinal == 0 && page.rows[0].selection.revision == 1);
    assert(steadkey_autofill_select(6, nonce, 0, &choice) == STEADKEY_ERR_ACCESS_DENIED);
    assert(steadkey_autofill_select(5, nonce, 0, &choice) == STEADKEY_OK);
    assert(steadkey_autofill_release(5, &choice, reading.workspace, &credential) == STEADKEY_ERR_STALE_CURSOR);
    assert(steadkey_autofill_claim_release(5, &choice) && !steadkey_autofill_claim_release(5, &choice));
    assert(steadkey_autofill_release(5, &choice, reading.workspace, &credential) == STEADKEY_OK);
    assert(credential.password.length == in.password.length && !memcmp(credential.password.bytes, in.password.bytes, in.password.length));
    assert(steadkey_autofill_release(5, &choice, reading.workspace, &credential) == STEADKEY_ERR_STALE_CURSOR);
    assert(steadkey_autofill_prepare(5, nonce, true, STEADKEY_AUTOFILL_WEB, service, sizeof(service)-1, &query) == STEADKEY_OK);
    assert(steadkey_autofill_page_read(&query, &page) == STEADKEY_OK && page.count == 1);
    assert(steadkey_autofill_select(5, nonce, 0, &choice) == STEADKEY_OK && steadkey_autofill_claim_release(5, &choice));

    in.target_count = 2;
    in.targets[1] = (login_item_target){.kind = LOGIN_TARGET_WEB, .mode = LOGIN_MATCH_NEVER_FILL,
        .reference = text("https://www.example.com")};
    assert(steadkey_login_save(&created.id, 1, &in, &updated) == STEADKEY_OK && updated.revision == 2);
    assert(steadkey_autofill_release(5, &choice, reading.workspace, &credential) == STEADKEY_ERR_STALE_CURSOR);
    assert(steadkey_login_read(&created.id, 2, &reading) == STEADKEY_OK);
    assert(steadkey_login_match(&reading, &site) == STEADKEY_LOGIN_WEB_NONE);
    steadkey_autofill_clear();

    pin_open = false;
    assert(steadkey_login_read(&created.id, 0, &reading) == STEADKEY_ERR_ACCESS_DENIED);
    pin_open = true;
    assert(steadkey_login_remove(&created.id, 1, &updated) == STEADKEY_ERR_STATE_CONFLICT);
    assert(steadkey_login_remove(&created.id, 2, &updated) == STEADKEY_OK);
    assert(steadkey_login_remove(&created.id, 2, &updated) == STEADKEY_ERR_RECORD_NOT_FOUND);
}

static void card_and_note(void)
{
    vault_item_write_result card, deleted;
    card_item_data in = {.number = text("1234567890"), .cvv = text("003"), .has_expiry = true,
        .expiry_year = 2024, .expiry_month = 1};
    assert(steadkey_card_save(NULL, 0, &in, &card) == STEADKEY_OK);
    uint8_t scratch[CARD_WORKSPACE_BYTES];
    card_item_data out = {.workspace = {.bytes = scratch, .capacity = sizeof(scratch)}};
    assert(steadkey_card_read(&card.id, 1, &out) == STEADKEY_OK && out.cvv.length == 3 &&
        !memcmp(out.cvv.bytes, "003", 3));
    in.number = text("123x");
    assert(steadkey_card_save(NULL, 0, &in, &card) == STEADKEY_ERR_INVALID_ARGUMENT);
    assert(steadkey_card_remove(&card.id, 1, &deleted) == STEADKEY_OK);

    if (!STEADKEY_SECURE_NOTES) return;
    vault_item_write_result note;
    uint8_t bytes[NOTE_BODY_MAX + 1], encoded[NOTE_WORKSPACE_BYTES + 64];
    memset(bytes, 'x', sizeof(bytes));
    note_item_data body = {.title = text("Note"), .body = {bytes, NOTE_BODY_MAX + 1}};
    assert(steadkey_note_save(NULL, 0, &body, &note) == STEADKEY_ERR_NOTE_BODY_SIZE_LIMIT_EXCEEDED);
    body.body.length--;
    assert(steadkey_note_save(NULL, 0, &body, &note) == STEADKEY_OK);
    vault_item_cursor cursor = {0};
    size_t length;
    assert(steadkey_device_backup_read_entry(DEVICE_BACKUP_NOTE, false, &cursor, encoded, sizeof(encoded), &length) == STEADKEY_OK);
    assert(steadkey_note_remove(&note.id, note.revision, &deleted) == STEADKEY_OK);
    assert(steadkey_device_backup_create_entry(DEVICE_BACKUP_NOTE, false, encoded, length) == STEADKEY_OK);
    assert(steadkey_device_backup_create_entry(DEVICE_BACKUP_NOTE, false, encoded, length) == STEADKEY_ERR_ALREADY_EXISTS);
    note_item_data restored = {0};
    assert(steadkey_note_load(&note.id, 1, &restored) == STEADKEY_OK &&
           restored.body.length == NOTE_BODY_MAX && !memcmp(restored.body.bytes, bytes, NOTE_BODY_MAX));
    note_release(&restored);
    assert(steadkey_note_remove(&note.id, 1, &deleted) == STEADKEY_OK);
}

/* Mock management/session admission only; per-category grants and data
 * restrictions are exercised through the actual protocol adapter. */
static steadkey_item_view_grant_set views;
steadkey_item_view_grant_set *steadkey_item_view_grants(void) { return &views; }
bool pin_vault_is_unlocked(void) { return pin_open; }
bool steadkey_management_authorized(const ctap_ui *ui, bool unlocked,
    const uint8_t proof[32], const uint8_t identity[16])
{ return ui && unlocked && proof && identity; }
bool steadkey_runtime_read_only(void) { return false; }
bool steadkey_runtime_available(void) { return true; }
bool steadkey_device_reset_pending(void) { return false; }
bool steadkey_reset_confirmation_armed(void) { return false; }
bool steadkey_device_reset_restarting(void) { return false; }
steadkey_confirmation_kind steadkey_management_confirmation_kind(void) { return STEADKEY_CONFIRMATION_NONE; }
int64_t platform_time_us(void) { return 1; }
const char *platform_board_name(void) { return "test"; }
steadkey_result vault_read_capacity(vault_storage_info *out)
{
    *out = (vault_storage_info){.partition_bytes = 65536, .writable_estimate_bytes = 61440};
    return STEADKEY_OK;
}

steadkey_confirmation_result steadkey_management_confirmation_begin(const ctap_ui *ui, steadkey_confirmation_kind type,
    int64_t deadline, int64_t now, const uint8_t *identity, const uint8_t *binding, size_t length)
{
    (void)ui; (void)type; (void)deadline; (void)now; (void)identity; (void)binding; (void)length;
    assert(!"touch coordination is outside this fixture"); return STEADKEY_ERR_INVALID_ARGUMENT;
}
steadkey_confirmation_result steadkey_management_confirmation_status(int64_t now, steadkey_confirmation_status *out)
{
    (void)now; (void)out; assert(!"touch coordination is outside this fixture"); return STEADKEY_ERR_INVALID_ARGUMENT;
}
steadkey_management_resume_result steadkey_management_confirmation_consume(const ctap_ui *ui, bool unlocked,
    int64_t now, const uint8_t id[16], const uint8_t identity[16], const uint8_t token[32], const uint8_t *binding, size_t length)
{
    (void)ui; (void)unlocked; (void)now; (void)id; (void)identity; (void)token; (void)binding; (void)length;
    assert(!"touch coordination is outside this fixture"); return STEADKEY_ERR_INVALID_ARGUMENT;
}
static void fill_registration_records(void)
{
    const uint8_t peer[7] = {1};
    uint8_t key[65] = {4, 2};
    autofill_client_registration registration = {0};
    autofill_client_id id;
    memcpy(id.bytes, peer, sizeof(id.bytes));
    pin_open = false;
    assert(autofill_client_find_unique(&id, &registration) == STEADKEY_ERR_FILL_CLIENT_NOT_FOUND);
    assert(steadkey_autofill_client_register(peer, key) == STEADKEY_OK);
    assert(autofill_client_find_unique(&id, &registration) == STEADKEY_OK &&
        !memcmp(key, registration.public_key, sizeof(key)));
    assert(steadkey_autofill_client_register(peer, key) == STEADKEY_OK);
    key[1] = 3;
    assert(steadkey_autofill_client_register(peer, key) == STEADKEY_OK);
    assert(autofill_client_find_unique(&id, &registration) == STEADKEY_OK &&
        !memcmp(key, registration.public_key, sizeof(key)));
    assert(steadkey_autofill_forget_clients() == STEADKEY_OK);
    assert(steadkey_autofill_forget_clients() == STEADKEY_OK);
    assert(autofill_client_find_unique(&id, &registration) == STEADKEY_ERR_FILL_CLIENT_NOT_FOUND);
    pin_open = true;
    puts("PASS native Autofill registration, update and erase without a main PIN");
}

static cbor_item request(uint8_t kind, bool list, const uint8_t grant[16], const vault_entry_id *id, uint8_t bytes[128])
{
    cbor_writer writer = {.data = bytes, .capacity = 128};
    cbor_head(&writer, 5, list ? 5 : 6);
    cbor_int(&writer, 2); cbor_int(&writer, kind);
    if (list) { cbor_int(&writer, 10); cbor_int(&writer, 0); }
    else {
        cbor_int(&writer, 3); steadkey_item_write_id(&writer, id);
        cbor_int(&writer, 4); cbor_int(&writer, 1);
    }
    cbor_int(&writer, 97); cbor_bytes(&writer, (uint8_t[16]){1}, 16);
    cbor_int(&writer, 98); cbor_bytes(&writer, grant, 16);
    cbor_int(&writer, 99); cbor_bytes(&writer, (uint8_t[32]){2}, 32);
    cbor_item out;
    assert(!writer.bad && cbor_parse(bytes, writer.length, &out));
    return out;
}

static void login_wire_boundary(void)
{
    static const char url[] = "https://items.test.example/";
    static uint8_t long_url[2048], fields[8192], wire[8448], reply_bytes[8448], expected[8192];
    static char value[1025];
    memset(value, 'x', 1024);
    memset(long_url, 't', sizeof(long_url));
    memcpy(long_url, url, sizeof(url) - 1);
    steadkey_wire_item row = {.login = {
        .title = text("Boundary"), .username = text(value), .password = text(value), .notes = text(value),
        .target_count = 3}};
    for (size_t i = 0; i < 3; ++i) row.login.targets[i] = (login_item_target){
        .kind = LOGIN_TARGET_WEB, .mode = LOGIN_MATCH_HOST, .reference = {long_url, sizeof(long_url)}};
    const vault_entry_id example = {.bytes = "abcdefghijklmno"};
    cbor_writer measured = {.capacity = SIZE_MAX};
    steadkey_item_write_fields(&measured, STEADKEY_ITEM_LOGIN, &row, &example, 1);
    assert(!measured.bad && measured.length > 8192 &&
        row.login.targets[2].reference.length > (measured.length - 8192) + 256);
    row.login.targets[2].reference.length -= measured.length - 8192;
    cbor_writer encoded = {.data = expected, .capacity = sizeof(expected)};
    steadkey_item_write_fields(&encoded, STEADKEY_ITEM_LOGIN, &row, &example, 1);
    assert(!encoded.bad && encoded.length == sizeof(expected));

    cbor_writer business = {.data = fields, .capacity = sizeof(fields)};
    steadkey_item_write_fields(&business, STEADKEY_ITEM_LOGIN, &row, NULL, 0);
    assert(!business.bad);
    cbor_writer req = {.data = wire, .capacity = sizeof(wire)};
    cbor_head(&req, 5, 4);
    cbor_int(&req, 2); cbor_int(&req, STEADKEY_ITEM_LOGIN);
    cbor_int(&req, 5); cbor_raw(&req, fields, business.length);
    cbor_int(&req, 97); cbor_bytes(&req, (uint8_t[16]){1}, 16);
    cbor_int(&req, 99); cbor_bytes(&req, (uint8_t[32]){2}, 32);
    const ctap_ui ui = {.mac_peer_id = (const uint8_t[7]){1}};
    cbor_writer reply = {.data = reply_bytes, .capacity = sizeof(reply_bytes)};
    cbor_item args, result;
    assert(!req.bad && cbor_parse(wire, req.length, &args));
    assert(steadkey_private_item_request(STEADKEY_PRIVATE_BUSINESS_ITEM_SAVE, args, &reply, &ui) == 0);
    assert(cbor_parse(reply_bytes, reply.length, &result));
    vault_entry_id saved;
    assert(steadkey_item_wire_id(cbor_key(result, 1), &saved));
    char path[40];
    snprintf(path, sizeof(path), "a/login/%.*s", (int)sizeof(saved.bytes), saved.bytes);
    const struct row *body = lookup(path);
    assert(body && body->length == 8157 && body->data[3] == 2);
    assert(lookup("a/loginidxweb/items.test.exam"));

    uint8_t grant[16] = {23};
    assert(steadkey_item_view_set(&views, STEADKEY_ITEM_LOGIN, grant));
    args = request(STEADKEY_ITEM_LOGIN, false, grant, &saved, wire);
    reply.length = 0;
    assert(steadkey_private_item_request(STEADKEY_PRIVATE_BUSINESS_ITEM_READ, args, &reply, &ui) == 0);
    assert(cbor_parse(reply_bytes, reply.length, &result));
    cbor_reader ranges = cbor_children(cbor_key(result, 6));
    cbor_item range;
    assert(cbor_read(&ranges, &range));
    const cbor_item read = cbor_key(range, 2);
    encoded.length = 0;
    steadkey_item_write_fields(&encoded, STEADKEY_ITEM_LOGIN, &row, &saved, 1);
    assert(!encoded.bad && read.length == sizeof(expected) && cbor_key(result, 5).value == read.length);
    assert(!memcmp(read.data, expected, sizeof(expected)));
    /* Rebuild the old bucket from the URL, then move this record to a new bucket. */
    struct row *bucket = lookup("a/loginidxweb/items.test.exam");
    bucket->data[0] ^= 1;
    steadkey_login_target site;
    assert(steadkey_login_parse_web_target(url, sizeof(url) - 1, false, &site));
    login_item_query_cursor cursor = {0};
    vault_entry_id found;
    assert(steadkey_login_visit_site(&site, &cursor, 1, collect_site_id, &found) == STEADKEY_OK &&
        !memcmp(&found, &saved, sizeof(saved)));
    const char new_url[] = "https://replacement.example.com";
    row.login.target_count = 1;
    row.login.targets[0].reference = text(new_url);
    vault_item_write_result changed;
    assert(steadkey_login_save(&saved, 1, &row.login, &changed) == STEADKEY_OK && changed.revision == 2);
    assert(!lookup("a/loginidxweb/items.test.exam") && lookup("a/loginidxweb/example.com"));
    memset(&cursor, 0, sizeof(cursor));
    assert(steadkey_login_visit_site(&site, &cursor, 1, collect_site_id, &found) == STEADKEY_CURSOR_END);
    assert(steadkey_login_parse_web_target(new_url, sizeof(new_url) - 1, false, &site));
    memset(&cursor, 0, sizeof(cursor));
    assert(steadkey_login_visit_site(&site, &cursor, 1, collect_site_id, &found) == STEADKEY_OK &&
        !memcmp(&found, &saved, sizeof(saved)));
    assert(steadkey_login_remove(&saved, 2, &changed) == STEADKEY_OK);
    assert(!lookup("a/loginidxweb/example.com"));
    puts("PASS Login 8192-byte CBOR save and exact read-back, 8157-byte body, index rebuild/move/delete");
}

static void web_card_gate(void)
{
    const ctap_ui ui = {.mac_peer_id = (const uint8_t[7]){1}};
    const uint8_t card_grant[16] = {7}, login_grant[16] = {8};
    assert(steadkey_item_view_set(&views, STEADKEY_ITEM_CARD, card_grant));
    assert(steadkey_item_view_set(&views, STEADKEY_ITEM_LOGIN, login_grant));
    const card_item_data data = {.number = text("1234567890"), .cvv = text("003")};
    vault_item_write_result card, deleted;
    assert(steadkey_card_save(NULL, 0, &data, &card) == STEADKEY_OK);
    uint8_t wire[128], buf[512];
    cbor_writer reply = {.data = buf, .capacity = sizeof(buf)};
    cbor_item args = request(STEADKEY_ITEM_CARD, true, login_grant, NULL, wire);
    assert(steadkey_private_item_request(STEADKEY_PRIVATE_BUSINESS_ITEM_LIST, args, &reply, &ui) == STEADKEY_PRIVATE_STATUS_VIEWREQUIRED);
    args = request(STEADKEY_ITEM_CARD, true, card_grant, NULL, wire);
    assert(steadkey_private_item_request(STEADKEY_PRIVATE_BUSINESS_ITEM_LIST, args, &reply, &ui) == 0);
    cbor_item page;
    assert(cbor_parse(buf, reply.length, &page));
    const cbor_item row = cbor_key(page, 1), summary = cbor_key(row, 5);
    assert(row.value == 4 && !cbor_key(row, 4).encoded);
    assert(cbor_text_is(cbor_key(summary, 7), "7890") && !cbor_key(summary, 24).encoded);

    args = request(STEADKEY_ITEM_CARD, false, card_grant, &card.id, wire);
    reply.length = 0;
    assert(steadkey_private_item_request(STEADKEY_PRIVATE_BUSINESS_ITEM_READ, args, &reply, &ui) == 0);
    cbor_item range;
    assert(cbor_parse(buf, reply.length, &page));
    cbor_reader reader = cbor_children(cbor_key(page, 6));
    assert(cbor_read(&reader, &range));
    const cbor_item encoded = cbor_key(range, 2);
    assert(cbor_key(page, 5).value == encoded.length);
    assert(cbor_parse(encoded.data, encoded.length, &page) && cbor_text_is(cbor_key(page, 24), "003"));
    assert(steadkey_card_remove(&card.id, 1, &deleted) == STEADKEY_OK);

    if (!STEADKEY_SECURE_NOTES) return;
    const uint8_t note_grant[16] = {9};
    const note_item_data note = {.title = text("Note"), .body = text("Full note body")};
    vault_item_write_result saved;
    assert(steadkey_item_view_set(&views, STEADKEY_ITEM_NOTE, note_grant));
    assert(steadkey_note_save(NULL, 0, &note, &saved) == STEADKEY_OK);
    args = request(STEADKEY_ITEM_NOTE, true, note_grant, NULL, wire);
    reply.length = 0;
    assert(steadkey_private_item_request(STEADKEY_PRIVATE_BUSINESS_ITEM_LIST, args, &reply, &ui) == 0);
    assert(cbor_parse(buf, reply.length, &page));
    const cbor_item note_row = cbor_key(page, 1);
    assert(note_row.value == 4 && !cbor_key(note_row, 4).encoded);
    assert(cbor_text_is(cbor_key(cbor_key(note_row, 5), 5), "Note"));

    args = request(STEADKEY_ITEM_NOTE, false, note_grant, &saved.id, wire);
    reply.length = 0;
    assert(steadkey_private_item_request(STEADKEY_PRIVATE_BUSINESS_ITEM_READ, args, &reply, &ui) == 0);
    assert(cbor_parse(buf, reply.length, &page));
    reader = cbor_children(cbor_key(page, 6));
    assert(cbor_read(&reader, &range));
    const cbor_item note_encoded = cbor_key(range, 2);
    assert(cbor_key(page, 5).value == note_encoded.length);
    assert(cbor_parse(note_encoded.data, note_encoded.length, &page) &&
        cbor_text_is(cbor_key(page, 31), "Full note body"));
    assert(steadkey_note_remove(&saved.id, saved.revision, &deleted) == STEADKEY_OK);
}

static void fill_selection_binding(void)
{
    const uint8_t key[STEADKEY_AUTOFILL_SELECTION_KEY_BYTES] = {17};
    uint8_t token[STEADKEY_AUTOFILL_SELECTION_BYTES];
    const steadkey_autofill_selection candidate = {
        .session = {1}, .grant = {2}, .query = {3}, .id = "abcdefghijklmno",
        .source_hash = {4}, .epoch = 5, .revision = 1, .ordinal = 0
    };
    assert(steadkey_autofill_selection_seal(key, &candidate, token));
    assert(steadkey_autofill_selection_verify(key, &candidate, token));
    steadkey_autofill_selection changed;
#define CHECK_CHANGED(field) do { changed = candidate; ++changed.field; \
    assert(!steadkey_autofill_selection_verify(key, &changed, token)); } while (0)
    CHECK_CHANGED(session[0]);
    CHECK_CHANGED(grant[0]);
    CHECK_CHANGED(query[0]);
    CHECK_CHANGED(id[0]);
    CHECK_CHANGED(source_hash[0]);
    CHECK_CHANGED(epoch);
    CHECK_CHANGED(revision);
    CHECK_CHANGED(ordinal);
#undef CHECK_CHANGED
}

static void note_capability(void)
{
    uint8_t buf[2048];
    cbor_writer reply = {.data = buf, .capacity = sizeof(buf)};
    cbor_item parsed;
    assert(steadkey_item_capabilities(&reply) == 0 && cbor_parse(buf, reply.length, &parsed));
    const cbor_item kinds = cbor_key(parsed, 5);
    assert(kinds.type == 4 && kinds.value == (STEADKEY_SECURE_NOTES ? 3 : 2));
    if (!STEADKEY_SECURE_NOTES) {
        uint8_t wire[128];
        const ctap_ui ui = {.mac_peer_id = (const uint8_t[7]){1}};
        cbor_item args = request(STEADKEY_ITEM_NOTE, true, (const uint8_t[16]){1}, NULL, wire);
        reply.length = 0;
        assert(steadkey_private_item_request(STEADKEY_PRIVATE_BUSINESS_ITEM_LIST, args, &reply, &ui) ==
            STEADKEY_PRIVATE_STATUS_UNSUPPORTED);
    }
}

/* Board/credential doubles, with real settings, shortcuts, archive and protocol. */
static const steadkey_light_sequence board_lights_default[STEADKEY_LIGHT_EVENTS];
static unsigned preview, revoke_count;
bool steadkey_credential_sessions_ready(void) { return true; }
void steadkey_revoke_fido_grants(void) { ++revoke_count; }
bool steadkey_device_data_erase_pending(void) { return false; }
uint8_t board_hardware_default_confirm_pin(void) { return 7; }
uint8_t board_hardware_boot_pin(void) { return 0; }
uint8_t board_hardware_light_colors(void) { return 1; }
const steadkey_light_sequence *board_hardware_default_lights(void) { return board_lights_default; }
size_t board_hardware_confirm_pins(uint8_t *out) { const uint8_t pins[] = {1, 2, 3, 7}; memcpy(out, pins, sizeof(pins)); return sizeof(pins); }
void board_test_light(int event) { preview = event + 1; }
void board_test_stop(void) { preview = 0; }
steadkey_result pin_check_find_active_area(vault_item_area *area)
{ *area = VAULT_AREA_PRIMARY; return STEADKEY_OK; }
static unsigned device_bond_deletes;
steadkey_device_hello steadkey_device_read_hello(void)
{ return (steadkey_device_hello){.name = "device fixture"}; }
steadkey_device_info steadkey_device_read_info(void)
{
    return (steadkey_device_info){.version = "", .date = "", .time = "", .sdk = "", .model = "", .reset_reason = "",
        .partition_bytes = 65536, .resident_known = true, .resident = 2, .used_bytes = 512};
}
steadkey_result steadkey_device_list_bonds(steadkey_device_bonds *out)
{
    const uint8_t id[STEADKEY_DEVICE_BOND_ID_BYTES] = {1, 2, 3, 4, 5, 6, 7};
    *out = (steadkey_device_bonds){.count = 5, .ids = malloc(5 * sizeof(*out->ids))};
    assert(out->ids);
    for (size_t i = 0; i < out->count; ++i) {
        memcpy(out->ids[i], id, sizeof(id));
        out->ids[i][6] += (uint8_t)i;
    }
    return STEADKEY_OK;
}
steadkey_result steadkey_device_delete_bond(const uint8_t id[STEADKEY_DEVICE_BOND_ID_BYTES])
{
    ++device_bond_deletes;
    return id[0] == 1 ? STEADKEY_OK : STEADKEY_ERR_RECORD_NOT_FOUND;
}

static cbor_item setting_request(unsigned op, int value, bool proof, uint8_t wire[128])
{
    cbor_writer writer = {.data = wire, .capacity = 128};
    cbor_head(&writer, 5, proof ? 4 : 2);
    cbor_int(&writer, 1); cbor_int(&writer, op);
    cbor_int(&writer, 2); cbor_int(&writer, value);
    if (proof) {
        cbor_int(&writer, 97); cbor_bytes(&writer, (uint8_t[16]){1}, 16);
        cbor_int(&writer, 99); cbor_bytes(&writer, (uint8_t[32]){2}, 32);
    }
    cbor_item out;
    assert(cbor_parse(wire, writer.length, &out));
    return out;
}

static void device_wire(void)
{
    const ctap_ui ui = {.mac_peer_id = (const uint8_t[7]){7}, .max_frame = 1024};
    uint8_t wire[128], buf[2048];
    cbor_writer reply = {.data = buf, .capacity = sizeof(buf)};
    cbor_item out;
    assert(steadkey_private_device_hello(&reply, NULL) == STEADKEY_CTAP_STATUS_INVALID_COMMAND);
    assert(steadkey_private_device_hello(&reply, &ui) == STEADKEY_CTAP_STATUS_OK);
    assert(cbor_parse(buf, reply.length, &out) && cbor_text_is(cbor_key(out, 1), "device fixture") &&
           cbor_int_is(cbor_key(out, 2), 1024) && cbor_int_is(cbor_key(out, 3), 0));

    reply.length = 0;
    assert(steadkey_private_settings_request(setting_request(STEADKEY_PRIVATE_BUSINESS_DEVICE_INFO,
        0, false, wire), &reply, &ui) == STEADKEY_CTAP_STATUS_PIN_REQUIRED);
    assert(steadkey_private_settings_request(setting_request(STEADKEY_PRIVATE_BUSINESS_DEVICE_INFO,
        0, true, wire), &reply, &ui) == STEADKEY_CTAP_STATUS_OK);
    /* This outbound map is larger than the firmware request parser's
     * 32-key admission bound. Check its definite wire header and every field. */
    assert(!reply.bad && reply.length > 2 && buf[0] == 0xb8 && buf[1] == 35);
    cbor_reader device = {.next = buf + 2, .end = buf + reply.length};
    for (int i = 1; i <= 35; ++i) {
        cbor_item name, value;
        assert(cbor_read(&device, &name) && cbor_int_is(name, i) && cbor_read(&device, &value));
        if (i == 18) assert(cbor_int_is(value, 2));
        if (i == 19) assert(value.type == 7 && value.value == 22);
        if (i == 35) {
            assert(cbor_text_is(cbor_key(value, 1), "unknown") && cbor_int_is(cbor_key(value, 2), 65536));
            const cbor_item used = cbor_key(value, 3);
            assert(used.type == 7 && used.value == 22);
        }
    }
    assert(device.next == device.end);

    reply.length = 0;
    assert(steadkey_private_settings_request(setting_request(STEADKEY_PRIVATE_BUSINESS_DEVICE_BONDS_LIST,
        0, true, wire), &reply, &ui) == STEADKEY_CTAP_STATUS_OK);
    assert(cbor_parse(buf, reply.length, &out));
    const cbor_item array = cbor_key(out, 1);
    cbor_reader peers = cbor_children(array);
    cbor_item peer;
    assert(array.type == 4 && array.value == 5);
    for (uint8_t i = 0; i < 5; ++i) {
        assert(cbor_read(&peers, &peer) && peer.type == 2 && peer.length == 7);
        assert(!memcmp(peer.data, (uint8_t[]){1, 2, 3, 4, 5, 6, (uint8_t)(7 + i)}, 7));
    }

    reply.length = 0;
    assert(steadkey_private_settings_request(setting_request(STEADKEY_PRIVATE_BUSINESS_DEVICE_BONDS_DELETE,
        0, true, wire), &reply, &ui) == STEADKEY_PRIVATE_STATUS_NOTFOUND && !device_bond_deletes);
    cbor_writer request = {.data = wire, .capacity = sizeof(wire)};
    cbor_head(&request, 5, 4);
    cbor_int(&request, 1); cbor_int(&request, STEADKEY_PRIVATE_BUSINESS_DEVICE_BONDS_DELETE);
    cbor_int(&request, 2); cbor_bytes(&request, (uint8_t[]){1, 2, 3, 4, 5, 6, 7}, 7);
    cbor_int(&request, 97); cbor_bytes(&request, (uint8_t[16]){1}, 16);
    cbor_int(&request, 99); cbor_bytes(&request, (uint8_t[32]){2}, 32);
    assert(!request.bad && cbor_parse(wire, request.length, &out));
    assert(steadkey_private_settings_request(out, &reply, &ui) == STEADKEY_PRIVATE_STATUS_OK && device_bond_deletes == 1);
}

static void settings_and_shortcuts(void)
{
    steadkey_load_settings();
    assert(steadkey_config.confirm_pin == 7);
    steadkey_settings off = steadkey_config;
    off.confirm_pin = UINT8_MAX;
    assert(steadkey_save_settings(&off));
    steadkey_load_settings();
    assert(steadkey_config.confirm_pin == UINT8_MAX);
    const ctap_ui ui = {.mac_peer_id = (const uint8_t[7]){7}};
    uint8_t wire[128], buf[2048];
    cbor_writer reply = {.data = buf, .capacity = sizeof(buf)};
    assert(steadkey_private_settings_request(setting_request(STEADKEY_PRIVATE_BUSINESS_SETTINGS_PINCACHE_WRITE,
        0, false, wire), &reply, &ui) == STEADKEY_CTAP_STATUS_PIN_REQUIRED);
    assert(steadkey_config.pin_cache_seconds == STEADKEY_PIN_CACHE_DEFAULT);
    assert(steadkey_private_settings_request(setting_request(STEADKEY_PRIVATE_BUSINESS_SETTINGS_PINCACHE_WRITE,
        0, true, wire), &reply, &ui) == STEADKEY_CTAP_STATUS_OK);
    assert(steadkey_config.pin_cache_seconds == 0 && revoke_count == 1 && lookup("settings/pin_cache_sec"));
    assert(steadkey_private_settings_request(setting_request(STEADKEY_PRIVATE_BUSINESS_DEVICE_LIGHT_TEST,
        LIGHT_SUCCESS, true, wire), &reply, &ui) == STEADKEY_CTAP_STATUS_OK && preview == LIGHT_SUCCESS + 1);
    assert(steadkey_private_settings_request(setting_request(STEADKEY_PRIVATE_BUSINESS_DEVICE_LIGHT_STOP,
        0, true, wire), &reply, &ui) == STEADKEY_CTAP_STATUS_OK && !preview);
    assert(steadkey_shortcut_bind_keyboard(true, ui.mac_peer_id) == STEADKEY_OK);
    assert(steadkey_settings_set_wireless(false) && !steadkey_settings_wireless_enabled());
    assert(steadkey_settings_usb_apps_write(0x220) == STEADKEY_OK);
    uint16_t apps;
    pin_open = false;
    steadkey_load_settings();
    assert(!steadkey_config.pin_cache_seconds && steadkey_config.keyboard_bound && steadkey_config.keyboard_peer[0] == 7);
    assert(steadkey_settings_usb_apps_read(&apps) == STEADKEY_OK && apps == 0x220);
    assert(!steadkey_shortcut_grant());
    pin_open = true;

    uint32_t count;
    steadkey_macro out;
    assert(steadkey_shortcut_save(0, (const uint8_t *)"test", 4) == STEADKEY_OK);
    const uint32_t grant = steadkey_shortcut_grant();
    assert(steadkey_shortcut_output(0, grant, &out) && out.length == 4 && !memcmp(out.text, "test", 4));
#ifdef STEADKEY_APP_BLE
    uint8_t report[8];
    const int64_t now = 1;
    steadkey_ble_shortcut_begin(0);
    assert(steadkey_ble_shortcut_report(now, report));
    assert(report[0] == 0 && report[2] == 0x17); /* t press */
    steadkey_ble_shortcut_report_sent(now, true);
    assert(!steadkey_ble_shortcut_report(now + 1, report));
    steadkey_shortcut_revoke();
    assert(steadkey_ble_shortcut_report(now + 2, report));
    assert(!memcmp(report, (const uint8_t[8]){0}, 8)); /* release even after revoke */
    steadkey_ble_shortcut_report_sent(now + 2, true);
    assert(!steadkey_ble_shortcut_report(now + 3, report));
    steadkey_ble_shortcut_begin(0);
    assert(steadkey_ble_shortcut_report(now + 4, report));
    steadkey_ble_shortcut_report_sent(now + 4, false);
    assert(!steadkey_ble_shortcut_report(now + 5, report)); /* no stale output after send failure */
#endif
    vault_item_cursor cursor = {0};
    size_t length;
    assert(steadkey_device_backup_read_entry(DEVICE_BACKUP_SHORTCUT, false, &cursor, buf, sizeof(buf), &length) == STEADKEY_OK);
    assert(steadkey_shortcut_save(0, NULL, 0) == STEADKEY_OK);
    assert(!steadkey_shortcut_valid(grant) && !steadkey_shortcut_output(0, steadkey_shortcut_grant(), &out));
    assert(steadkey_shortcut_read(0, &out) == STEADKEY_ERR_RECORD_NOT_FOUND);
    assert(steadkey_shortcut_save(0, NULL, 0) == STEADKEY_OK);
    assert(steadkey_shortcut_count(&count) == STEADKEY_OK && count == 0);
    vault_item_cursor empty_cursor = {0};
    size_t empty_length = 0;
    assert(steadkey_device_backup_read_entry(DEVICE_BACKUP_SHORTCUT, false, &empty_cursor,
                                           (uint8_t[1]){0}, 1, &empty_length) == STEADKEY_CURSOR_END);
    assert(steadkey_device_backup_create_entry(DEVICE_BACKUP_SHORTCUT, false, buf, length) == STEADKEY_OK);
    assert(steadkey_device_backup_create_entry(DEVICE_BACKUP_SHORTCUT, false, buf, length) != STEADKEY_OK);
    assert(steadkey_shortcut_read(0, &out) == STEADKEY_OK && out.length == 4);

    assert(steadkey_shortcut_save(3, (const uint8_t *)"pin", 3) == STEADKEY_ERR_INVALID_ARGUMENT);
    assert(steadkey_shortcut_save(STEADKEY_SHORTCUT_LONG, (const uint8_t *)"long", 4) == STEADKEY_OK);
    assert(steadkey_shortcut_read(STEADKEY_SHORTCUT_LONG, &out) == STEADKEY_OK && out.length == 4);
    steadkey_settings next = steadkey_config;
    next.confirm_pin = 7;
    assert(steadkey_settings_apply(&next) == STEADKEY_OK);
    assert(steadkey_shortcut_read(STEADKEY_SHORTCUT_LONG, &out) == STEADKEY_OK && out.length == 4);
    assert(steadkey_settings_clear() == STEADKEY_OK);
    steadkey_load_settings();
    assert(steadkey_config.pin_cache_seconds == STEADKEY_PIN_CACHE_DEFAULT && !steadkey_config.keyboard_bound);
    assert(steadkey_settings_wireless_enabled() && steadkey_shortcut_read(0, &out) == STEADKEY_OK);
    puts("PASS settings without PIN, typed management gate, shortcut output/revocation/backup and separate settings reset");
}

/* FIDO and OATH use-case stand-ins isolate the real archive and transfer,
 * while Login/Card/Note/Shortcut go through their native Record modules. */
static const passkey_credential_id fixture_credential = {.bytes = "a379a6tial0123456789abcdefghijkl"};
static passkey_item_data fixture_passkey = {
    .algorithm = STEADKEY_SECURE_NOTES ? PASSKEY_EDDSA : PASSKEY_ES256, .uv_policy = PASSKEY_UV_REQUIRED,
    .rp_id = "example.com", .rp_id_length = 11, .user_id = {1}, .user_id_length = 1,
    .key_material = {[31] = 19}, .has_hmac_secret = true, .has_large_blob_key = true
};
static passkey_algorithm expected_restored_algorithm;
static bool test_passkey_present, passkey_recreated;
steadkey_result fido_inventory_next(vault_item_cursor *cursor, passkey_credential_id *out)
{
    if (!test_passkey_present || cursor->query_kind++) return STEADKEY_CURSOR_END;
    *out = fixture_credential;
    return STEADKEY_OK;
}
steadkey_result fido_find(const uint8_t *id, size_t n, const passkey_rp_id_hash *rp, bool verified, passkey_item_data *out)
{
    assert(!rp && verified && n == sizeof(fixture_credential.bytes) && !memcmp(id, fixture_credential.bytes, n));
    *out = fixture_passkey;
    return STEADKEY_OK;
}
steadkey_result fido_create_resident(const passkey_credential_id *id, const passkey_item_data *item)
{
    assert(!memcmp(id, &fixture_credential, sizeof(*id)) &&
        item->algorithm == (expected_restored_algorithm ? expected_restored_algorithm : fixture_passkey.algorithm) &&
        !memcmp(item->key_material, fixture_passkey.key_material, passkey_key_bytes(item->algorithm)) && item->has_large_blob_key && item->has_hmac_secret &&
        item->uv_policy == PASSKEY_UV_REQUIRED);
    passkey_recreated = true;
    return STEADKEY_OK;
}
steadkey_result pin_vault_get_status(pin_vault_status *out)
{ *out = (pin_vault_status){.configured = true}; return STEADKEY_OK; }
steadkey_result oath_count(uint32_t *out)
{ return totp_count(fake_device ? 'b' : 'a', out); }
steadkey_result oath_access(bool *protected, oath_application_id *id, uint8_t key[OATH_AUTH_KEY_BYTES])
{ (void)id; (void)key; *protected = false; return STEADKEY_OK; }
steadkey_result oath_next(bool granted, vault_item_cursor *cursor, vault_entry_id *id, totp_item_data *out)
{
    (void)granted;
    vault_item_key key;
    assert(totp_prepare_key(NULL, &key) == STEADKEY_OK);
    const vault_record_context ctx = {.area = fake_device ? 'b' : 'a', .record_key = &key};
    const steadkey_result rc = totp_find_many(&ctx, cursor, id);
    return rc ? rc : totp_find_unique(&ctx, id, NULL, 0, NULL, out);
}
steadkey_result oath_create(bool granted, const vault_entry_id *id, const totp_item_data *data, vault_entry_id *saved)
{
    (void)granted;
    vault_item_key key;
    assert(totp_prepare_key(NULL, &key) == STEADKEY_OK);
    const vault_record_context ctx = {.area = fake_device ? 'b' : 'a', .record_key = &key};
    return totp_create(&ctx, id, data, saved);
}

/* Authenticated-seal model scoped to the fixture; production uses HAL AES-GCM. */
steadkey_result steadkey_gcm(bool encrypt, const uint8_t key[32], const uint8_t nonce[12],
    const void *aad, size_t aad_length, const void *input, size_t input_length, void *output, size_t capacity)
{
    const uint8_t *src = input;
    uint8_t *dest = output, tag[32];
    assert(encrypt || input_length >= DEVICE_BACKUP_TAG);
    const size_t n = input_length - (encrypt ? 0 : DEVICE_BACKUP_TAG);
    assert(capacity == n + (encrypt ? DEVICE_BACKUP_TAG : 0));
    uint32_t state = digest(digest(digest(17, key, 32), nonce, 12), aad, aad_length);
    if (encrypt) for (size_t i = 0; i < n; ++i) dest[i] = src[i] ^ key[i % 32] ^ nonce[i % 12];
    expand(digest(state, encrypt ? dest : src, n), tag);
    if (encrypt) memcpy(dest + n, tag, DEVICE_BACKUP_TAG);
    else {
        if (memcmp(src + n, tag, DEVICE_BACKUP_TAG)) return STEADKEY_ERR_CRYPTO_SIGNATURE_INVALID;
        for (size_t i = 0; i < n; ++i) dest[i] = src[i] ^ key[i % 32] ^ nonce[i % 12];
    }
    return STEADKEY_OK;
}

static login_item_data full_login(void)
{
    /* 179 native header/field bytes + 8013 text bytes. All variable CBOR
     * string lengths use the widest prefix their respective fields allow. */
    static uint8_t data[296], url[256];
    memset(data, 'x', sizeof(data));
    memset(url, 'p', sizeof(url));
    memcpy(url, "https://git.example.com/", 24);
    const vault_text_view label = {data, 24}, value = {data, 295};
    login_item_data row = {.title = label, .username = value, .password = value, .notes = value,
        .target_count = 8, .tag_count = 16, .extra_count = 16};
    for (size_t i = 0; i < row.target_count; ++i)
        row.targets[i] = (login_item_target){.kind = LOGIN_TARGET_WEB, .mode = LOGIN_MATCH_BASE_DOMAIN,
            .reference = {url, sizeof(url)}, .label = label};
    for (size_t i = 0; i < row.extra_count; ++i) {
        row.tags[i] = label;
        row.extra[i] = (login_item_field){.label = label, .value = {data, 256}};
    }
    return row;
}

static void check_full_login(const vault_entry_id *id, const login_item_data *login)
{
    const steadkey_private_item_message_budget *budget = steadkey_private_item_message_budget_for(STEADKEY_ITEM_LOGIN);
    uint8_t grant[16] = {23}, wire[128], bytes[8448], expected[8448];
    assert(steadkey_item_view_set(&views, STEADKEY_ITEM_LOGIN, grant));
    cbor_item args = request(STEADKEY_ITEM_LOGIN, false, grant, id, wire), result, range;
    const ctap_ui ui = {.mac_peer_id = (const uint8_t[7]){1}};
    assert(budget->read_response_max_bytes - 64 <= sizeof(bytes) && budget->backup_entry_max_bytes <= sizeof(bytes));
    cbor_writer reply = {.data = bytes, .capacity = budget->read_response_max_bytes - 64};
    assert(steadkey_private_item_request(STEADKEY_PRIVATE_BUSINESS_ITEM_READ, args, &reply, &ui) == 0);
    assert(!reply.bad && cbor_parse(bytes, reply.length, &result));
    cbor_reader ranges = cbor_children(cbor_key(result, 6));
    assert(cbor_read(&ranges, &range));
    const cbor_item read = cbor_key(range, 2);
    const steadkey_wire_item row = {.login = *login};
    cbor_writer encoded = {.data = expected, .capacity = sizeof(expected)};
    steadkey_item_write_fields(&encoded, STEADKEY_ITEM_LOGIN, &row, id, 1);
    assert(!encoded.bad && read.length == encoded.length && cbor_key(result, 5).value == read.length);
    assert(read.length > 8256 && !memcmp(read.data, expected, read.length));
    cbor_writer maximum = {.capacity = budget->detail_max_bytes};
    steadkey_item_write_fields(&maximum, STEADKEY_ITEM_LOGIN, &row, id, UINT32_MAX);
    assert(!maximum.bad && maximum.length == read.length + 4);
    vault_item_cursor cursor = {0};
    size_t length;
    assert(steadkey_device_backup_read_entry(DEVICE_BACKUP_LOGIN, false, &cursor, bytes,
        budget->backup_entry_max_bytes, &length) == STEADKEY_OK);
    assert(length > 8256 && length + 10 == maximum.length);
}

static void backup_between_devices(void)
{
    memset(rows, 0, sizeof(rows));
    const uint8_t key[32] = {4}, salt[16] = {5};
    uint8_t header[DEVICE_BACKUP_HEADER], tag[DEVICE_BACKUP_TAG];
    login_item_data login = full_login();
    vault_item_write_result created;
    ++login.notes.length;
    assert(steadkey_login_save(NULL, 0, &login, &created) == STEADKEY_ERR_LOGIN_RECORD_ENCODED_SIZE_LIMIT_EXCEEDED);
    --login.notes.length;
    assert(steadkey_login_save(NULL, 0, &login, &created) == STEADKEY_OK);
    char path[40];
    snprintf(path, sizeof(path), "a/login/%.*s", (int)sizeof(created.id.bytes), created.id.bytes);
    assert(lookup(path) && lookup(path)->length == 8192);
    check_full_login(&created.id, &login);
    const char old_index[] = "a/loginidxweb/example.com", new_index[] = "b/loginidxweb/example.com";
    assert(lookup(old_index));
    const vault_item_key source_index_key = lookup(old_index)->key;
    const totp_item_data otp = {.canonical_name = "issuer:example", .canonical_name_length = 14,
        .label = "example", .label_length = 7, .issuer = "issuer", .issuer_length = 6,
        .seed = {7, 8, 9}, .seed_length = 3, .digits = 6, .period_seconds = 30, .algorithm = TOTP_SHA1};
    vault_entry_id otp_id, restored_otp;
    assert(oath_create(false, NULL, &otp, &otp_id) == STEADKEY_OK);
    /* These are byte strings on the archive wire. CBOR parsing alone does
     * not validate them. Reject before attempting to insert the existing ID. */
    uint8_t archive[540];
    size_t length;
    vault_item_cursor scan = {0};
    assert(steadkey_device_backup_read_entry(DEVICE_BACKUP_OATH, false, &scan, archive,
        sizeof(archive), &length) == STEADKEY_OK);
    cbor_item fields, field;
    assert(cbor_parse(archive, length, &fields));
    cbor_reader reader = cbor_children(fields);
    assert(cbor_read(&reader, &field));
    for (unsigned i = 1; i <= 3; ++i) {
        assert(cbor_read(&reader, &field) && field.length);
        uint8_t *byte = archive + (field.data - archive);
        const uint8_t saved = *byte;
        *byte = i == 1 ? 0 : 0xff;
        assert(steadkey_device_backup_create_entry(DEVICE_BACKUP_OATH, false, archive, length) ==
            STEADKEY_ERR_RECORD_FORMAT_INVALID);
        *byte = saved;
    }
    const card_item_data card = {.title = text("Backup card"), .number = text("4111111111111111"), .cvv = text("123")};
    vault_item_write_result card_saved, note_saved;
    assert(steadkey_card_save(NULL, 0, &card, &card_saved) == STEADKEY_OK);
    assert(steadkey_shortcut_save(2, (const uint8_t *)"fixture shortcut", 16) == STEADKEY_OK);
    vault_item_cursor shortcuts = {0};
    vault_entry_id shortcut_source;
    shortcut_item_data shortcut_data;
    assert(steadkey_shortcut_export(&shortcuts, &shortcut_source, &shortcut_data) == STEADKEY_OK);
    assert(steadkey_settings_usb_apps_write(0x220) == STEADKEY_OK);
    test_passkey_present = true;
    assert(steadkey_device_backup_check_empty(1) == STEADKEY_ERR_BACKUP_TARGET_NOT_EMPTY);
    if (STEADKEY_SECURE_NOTES) {
        uint8_t bytes[NOTE_BODY_MAX];
        memset(bytes, 'n', sizeof(bytes));
        const note_item_data note = {.title = text("Note"), .body = {bytes, sizeof(bytes)}};
        assert(steadkey_note_save(NULL, 0, &note, &note_saved) == STEADKEY_OK);
    }
    assert(steadkey_device_backup_begin_export(key, salt, false, false, 1, header, tag) == STEADKEY_OK);
    assert(header[8] == 10);
    uint8_t old_header[sizeof(header)];
    memcpy(old_header, header, sizeof(old_header));
    old_header[8] = 9;
    assert(steadkey_device_backup_begin_restore(key, old_header, tag, 2) == STEADKEY_ERR_BACKUP_FORMAT_INVALID);
    static device_backup_export_frame frames[56];
    uint32_t sequence = 1;
    do {
        assert(sequence < sizeof(frames) / sizeof(*frames));
        assert(steadkey_device_backup_export_next(sequence, false, 1, frames + sequence) == STEADKEY_OK);
    } while (frames[sequence++].length != DEVICE_BACKUP_TAG);
    const uint32_t footer = sequence - 1;
    assert(steadkey_device_backup_begin_restore(key, header, tag, 2) == STEADKEY_ERR_BACKUP_TARGET_NOT_EMPTY);
    memset(rows, 0, sizeof(rows));
    test_passkey_present = false;
    fake_device = 1;
    assert(steadkey_device_backup_check_empty(2) == STEADKEY_OK);
    assert(steadkey_device_backup_begin_restore(key, header, tag, 2) == STEADKEY_OK);
    frames[1].bytes[0] ^= 1;
    assert(steadkey_device_backup_restore_next(1, frames[1].bytes, frames[1].length, false, false, 2) ==
        STEADKEY_ERR_BACKUP_AUTHENTICATION_FAILED);
    frames[1].bytes[0] ^= 1;
    assert(!passkey_recreated && steadkey_device_backup_check_empty(2) == STEADKEY_OK);

    assert(steadkey_device_backup_begin_restore(key, header, tag, 2) == STEADKEY_OK);
    vault_item_cursor after_abort = {0};
    totp_item_data partial = {0};
    bool committed = false;
    for (uint32_t n = 1; n < footer; ++n) {
        assert(steadkey_device_backup_restore_next(n, frames[n].bytes, frames[n].length, false, false, 2) == STEADKEY_OK);
        if (oath_next(false, &after_abort, &restored_otp, &partial) == STEADKEY_OK) {
            committed = true;
            break;
        }
        after_abort = (vault_item_cursor){0};
    }
    assert(committed && !memcmp(restored_otp.bytes, otp_id.bytes, sizeof(otp_id.bytes)) && partial.seed[0] == 7);
    steadkey_device_backup_abort();
    assert(!steadkey_device_backup_active(2));
    assert(steadkey_device_backup_begin_restore(key, header, tag, 2) == STEADKEY_ERR_BACKUP_TARGET_NOT_EMPTY);
    after_abort = (vault_item_cursor){0};
    assert(oath_next(false, &after_abort, &restored_otp, &partial) == STEADKEY_OK &&
        !memcmp(restored_otp.bytes, otp_id.bytes, sizeof(otp_id.bytes)) && partial.seed[0] == 7);
    /* Reset the isolated destination before a complete restore, not as part of abort. */
    memset(rows, 0, sizeof(rows));
    passkey_recreated = false;
    assert(steadkey_settings_usb_apps_write(0x200) == STEADKEY_OK);
    assert(steadkey_device_backup_begin_restore(key, header, tag, 2) == STEADKEY_OK);
    for (uint32_t n = 1; n <= footer; ++n)
        assert(steadkey_device_backup_restore_next(n, frames[n].bytes, frames[n].length, n == footer, false, 2) == STEADKEY_OK);
    assert(passkey_recreated && !steadkey_device_backup_active(2));
    check_full_login(&created.id, &login);
    assert(lookup(new_index) && memcmp(&lookup(new_index)->key, &source_index_key, sizeof(source_index_key)) &&
        !lookup(old_index));
    steadkey_login_target site;
    assert(steadkey_login_parse_web_target("https://www.example.com", 23, false, &site));
    login_item_query_cursor find = {0};
    vault_entry_id matched = {0};
    assert(steadkey_login_visit_site(&site, &find, 1, collect_site_id, &matched) == STEADKEY_OK &&
        !memcmp(matched.bytes, created.id.bytes, sizeof(matched.bytes)));
    vault_item_cursor walk = {0};
    totp_item_data decoded = {0};
    assert(oath_next(false, &walk, &restored_otp, &decoded) == STEADKEY_OK &&
        !memcmp(restored_otp.bytes, otp_id.bytes, sizeof(otp_id.bytes)) && decoded.seed[0] == 7);
    assert(steadkey_device_backup_begin_restore(key, header, tag, 2) == STEADKEY_ERR_BACKUP_TARGET_NOT_EMPTY);
    uint16_t apps;
    assert(steadkey_settings_usb_apps_read(&apps) == STEADKEY_OK && apps == 0x200);
    uint8_t card_scratch[CARD_WORKSPACE_BYTES];
    card_item_data restored_card = {.workspace = {.bytes = card_scratch, .capacity = sizeof(card_scratch)}};
    assert(steadkey_card_read(&card_saved.id, 0, &restored_card) == STEADKEY_OK &&
        restored_card.number.length == card.number.length &&
        !memcmp(restored_card.number.bytes, card.number.bytes, card.number.length));
    shortcuts = (vault_item_cursor){0};
    vault_entry_id shortcut_restored;
    assert(steadkey_shortcut_export(&shortcuts, &shortcut_restored, &shortcut_data) == STEADKEY_OK &&
        !memcmp(shortcut_restored.bytes, shortcut_source.bytes, sizeof(shortcut_source.bytes)) &&
        shortcut_data.binding == 2 && shortcut_data.length == 16 &&
        !memcmp(shortcut_data.text, "fixture shortcut", 16));
    if (STEADKEY_SECURE_NOTES) {
        uint8_t expected[NOTE_BODY_MAX];
        memset(expected, 'n', sizeof(expected));
        note_item_data restored = {0};
        assert(steadkey_note_load(&note_saved.id, 0, &restored) == STEADKEY_OK &&
            restored.body.length == sizeof(expected) && !memcmp(restored.body.bytes, expected, sizeof(expected)));
        note_release(&restored);
    }
    fake_device = 0;
    memset(rows, 0, sizeof(rows));
    const passkey_algorithm saved_alg = fixture_passkey.algorithm;
    const passkey_algorithm all_algs[] = {PASSKEY_ES256, PASSKEY_EDDSA, PASSKEY_ESP256, PASSKEY_ED25519, PASSKEY_ES384};
    for (size_t i = 0; i < sizeof(all_algs) / sizeof(all_algs[0]); ++i) {
        fixture_passkey.algorithm = all_algs[i];
        fixture_passkey.key_material[47] = all_algs[i] == PASSKEY_ES384 ? 0x73 : 0;
        expected_restored_algorithm = all_algs[i];
        test_passkey_present = true;
        passkey_recreated = false;
        vault_item_cursor alg_cursor = {0};
        uint8_t alg_wire[256];
        size_t alg_len = 0;
        assert(steadkey_device_backup_read_entry(DEVICE_BACKUP_PASSKEY, false, &alg_cursor,
            alg_wire, sizeof(alg_wire), &alg_len) == STEADKEY_OK);
        cbor_item arr, flag_item;
        assert(cbor_parse(alg_wire, alg_len, &arr) && arr.type == 4 && arr.value == 8);
        cbor_reader elems = cbor_children(arr);
        for (unsigned idx = 0; idx < 8; ++idx) assert(cbor_read(&elems, &flag_item));
        assert(flag_item.type == 0 && (flag_item.value >> 4) == i);
        assert(steadkey_device_backup_create_entry(DEVICE_BACKUP_PASSKEY, false, alg_wire, alg_len) == STEADKEY_OK);
        assert(passkey_recreated);
    }
    fixture_passkey.algorithm = saved_alg;
    expected_restored_algorithm = 0;
    test_passkey_present = false;
    puts("PASS direct backup restore across device roots/areas, retained IDs and FIDO2 key (incl. -7/-8/-9/-19/-35), rebuilt index, destination settings, empty guard, abort retention and tamper rejection");
}

static void backup_large_blob(void)
{
    memset(rows, 0, sizeof(rows));
    fake_device = 0;
    passkey_recreated = false;
    const uint8_t key[32] = {4}, salt[16] = {5};
    uint8_t header[DEVICE_BACKUP_HEADER], tag[DEVICE_BACKUP_TAG], hash[32];
    device_backup_export_frame frames[4];
    uint8_t empty[17] = {0x80};
    assert(steadkey_sha256(empty, 1, hash) == STEADKEY_OK);
    memcpy(empty + 1, hash, 16);
    assert(fido_large_blob_upsert(empty, sizeof(empty)) == STEADKEY_OK);
    assert(steadkey_device_backup_check_empty(1) == STEADKEY_OK);
    assert(steadkey_device_backup_begin_export(key, salt, false, false, 1, header, tag) == STEADKEY_OK);
    assert(steadkey_device_backup_export_next(1, false, 1, frames) == STEADKEY_OK);
    assert(frames[0].length == DEVICE_BACKUP_TAG);

    uint8_t blob[FIDO_LARGE_BLOB_MAX_BYTES] = {0x81, 0x59, 0x03, 0xec};
    assert(steadkey_sha256(blob, sizeof(blob) - 16, hash) == STEADKEY_OK);
    memcpy(blob + sizeof(blob) - 16, hash, 16);
    assert(fido_large_blob_upsert(blob, sizeof(blob)) == STEADKEY_OK);
    assert(steadkey_device_backup_check_empty(1) == STEADKEY_ERR_BACKUP_TARGET_NOT_EMPTY);
    struct row *stored = lookup(STEADKEY_RECORD_NS_STATE "/fido_lblob");
    assert(stored);
    stored->data[5] ^= 1;
    assert(steadkey_device_backup_begin_export(key, salt, false, false, 1, header, tag) == STEADKEY_OK);
    assert(steadkey_device_backup_export_next(1, false, 1, frames) == STEADKEY_ERR_RECORD_BINDING_MISMATCH);
    assert(steadkey_device_backup_begin_export(key, salt, false, true, 1, header, tag) == STEADKEY_OK);
    assert(steadkey_device_backup_export_next(1, false, 1, frames) == STEADKEY_OK);
    assert(frames[0].omitted && frames[0].record_kind == DEVICE_BACKUP_LARGE_BLOB);
    assert(steadkey_device_backup_export_next(1, false, 1, frames) == STEADKEY_OK);
    assert(frames[0].length == DEVICE_BACKUP_TAG && frames[0].omissions == 1);
    stored->data[5] ^= 1;
    test_passkey_present = true;
    assert(steadkey_device_backup_begin_export(key, salt, false, false, 1, header, tag) == STEADKEY_OK);
    for (unsigned i = 0; i < 4; ++i)
        assert(steadkey_device_backup_export_next(i + 1, false, 1, &frames[i]) == STEADKEY_OK);
    assert(frames[0].length == DEVICE_BACKUP_FRAME_MAX && frames[3].length == DEVICE_BACKUP_TAG);

    memset(rows, 0, sizeof(rows));
    test_passkey_present = false;
    fake_device = 1;
    blob[5] ^= 1;
    assert(steadkey_device_backup_create_entry(DEVICE_BACKUP_LARGE_BLOB, false, blob, sizeof(blob)) ==
        STEADKEY_ERR_RECORD_BINDING_MISMATCH);
    blob[5] ^= 1;
    assert(steadkey_device_backup_begin_restore(key, header, tag, 2) == STEADKEY_OK);
    assert(steadkey_device_backup_restore_next(1, frames[0].bytes, frames[0].length, false, false, 2) == STEADKEY_OK);
    steadkey_device_backup_abort();
    assert(steadkey_device_backup_check_empty(2) == STEADKEY_OK);
    assert(steadkey_device_backup_begin_restore(key, header, tag, 2) == STEADKEY_OK);
    for (unsigned i = 0; i < 4; ++i)
        assert(steadkey_device_backup_restore_next(i + 1, frames[i].bytes, frames[i].length,
            i == 3, false, 2) == STEADKEY_OK);
    assert(steadkey_device_backup_create_entry(DEVICE_BACKUP_LARGE_BLOB, false, blob, sizeof(blob)) ==
        STEADKEY_ERR_ALREADY_EXISTS);
    uint8_t restored[sizeof(blob)];
    size_t length;
    assert(fido_large_blob_find_unique(restored, sizeof(restored), &length) == STEADKEY_OK);
    assert(passkey_recreated && length == sizeof(blob) && !memcmp(restored, blob, length));
    puts("PASS encrypted large blob backup, omissions, partial restore and destination protection");
}

int main(void)
{
    fill_registration_records();
    device_wire();
    settings_and_shortcuts();
    fill_selection_binding();
    login_and_fill();
    card_and_note();
    login_wire_boundary();
    web_card_gate();
    note_capability();
    backup_between_devices();
    backup_large_blob();
    puts(STEADKEY_SECURE_NOTES ?
        "PASS native Login indexing and selection binding, Card view grants and 16 KiB Note backup" :
        "PASS native Login indexing and selection binding, Card view grants, Note omitted and rejected");
}

bool platform_secure_notes_supported(void) { return STEADKEY_SECURE_NOTES; }
