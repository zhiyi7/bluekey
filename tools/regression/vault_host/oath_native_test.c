#include "bootstrap.h"
#include "protocol/steadkey_status.h"
#include "protocol/usb_oath_dispatch.h"
#include "protocol/ccid_dispatch.h"
#include "protocol/usb_device.h"
/* Real OATH use case, record codecs, and copy-before-delete; only the board
 * crypto and native storage are replaced. No secrets or fixtures are in firmware. */
#include "usecase/oath.h"
#include "protocol/private_oath.h"
#include "protocol/steadkey_private_protocol.generated.h"
#include "auth/private_management.h"
#include "auth/oath_session.h"
#include "hal/usb_platform.h"
#include "auth/usb_card_presence.h"
#include "protocol/oath_wire.h"
#include "hal/crypto.h"
#include "hal/random.h"
#include "hal/vault_storage_private.h"
#include "root_key/root_key_service.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

static struct row {
    char path[40];
    size_t length;
    uint8_t data[600];
    vault_item_key key;
} rows[24];
static unsigned listings, inventories;
static const char *fail_delete;
static int fail_new;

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
    if (fail_delete && !strncmp(path, fail_delete, strlen(fail_delete))) return STEADKEY_ERR_IO_FAILURE;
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

steadkey_result vault_load_item(const char *path, const vault_item_key *key,
    size_t limit, uint8_t **out, size_t *length)
{
    *out = NULL;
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
    if (fail_new == 1 && strstr(path, "/oathchgnew")) return STEADKEY_ERR_IO_FAILURE;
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
    if (fail_new == 2 && strstr(path, "/oathchgnew")) return STEADKEY_ERR_IO_FAILURE;
    return STEADKEY_OK;
}

steadkey_result vault_list_namespace(const char *ns, vault_namespace_cursor *cursor,
    vault_item_filename *names, size_t limit, size_t *count)
{
    ++listings;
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
    ++inventories;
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
    assert(!"OATH records do not use the FIDO proof");
    return STEADKEY_ERR_IO_FAILURE;
}

steadkey_result vault_write_item_with_proof(const char *path, const vault_item_key *key,
    const uint8_t *data, size_t size, const vault_item_key *proof_key, const uint8_t *proof, size_t proof_len)
{
    (void)path; (void)key; (void)data; (void)size; (void)proof_key; (void)proof; (void)proof_len;
    assert(!"OATH records do not use the FIDO proof");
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

steadkey_result root_service_named_record_key(steadkey_scope scope, const char *name, uint8_t out[32])
{
    if (strlen(name) > VAULT_ITEM_NAME_BYTES) return STEADKEY_ERR_INVALID_ARGUMENT;
    expand(digest((uint32_t)scope, (const uint8_t *)name, strlen(name)), out);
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

steadkey_result steadkey_gcm(bool encrypt, const uint8_t key[32], const uint8_t nonce[12],
    const void *aad, size_t aad_len, const void *input, size_t n, void *output, size_t capacity)
{
    (void)nonce; (void)aad; (void)aad_len;
    assert(capacity == (encrypt ? n + 16 : n - 16));
    const size_t amount = encrypt ? n : capacity;
    for (size_t i = 0; i < amount; ++i) ((uint8_t *)output)[i] = ((const uint8_t *)input)[i] ^ key[i % 32];
    if (encrypt) memset((uint8_t *)output + amount, 0, 16);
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

size_t steadkey_hash_size(steadkey_hash hash) { return hash == STEADKEY_HASH_SHA1 ? 20 : hash == STEADKEY_HASH_SHA256 ? 32 : 64; }
bool usb_ccid_card_active(void) { return true; }
static bool physical_touch = true;
static unsigned touch_requests;
bool usb_card_confirm_touch(int64_t timeout, bool (*valid)(uint32_t), uint32_t epoch)
{ assert(timeout == INT64_C(10000000)); ++touch_requests; return physical_touch && valid(epoch); }
int64_t platform_time_us(void) { return 0; }
bool steadkey_runtime_read_only(void) { return false; }
bool steadkey_device_data_erase_pending(void) { return false; }
bool steadkey_runtime_available(void) { return true; }
bool steadkey_device_reset_restarting(void) { return false; }
bool steadkey_device_backup_active(int64_t now) { (void)now; return false; }

uint16_t steadkey_settings_usb_enabled_apps(void) { return 0x20; }
size_t usb_device_get_info(uint8_t out[USB_DEVICE_INFO_BYTES]) { (void)out; abort(); }
uint16_t usb_device_write_config(const uint8_t *data, size_t length) { (void)data; (void)length; abort(); }

static uint16_t card_command(uint8_t ins, uint8_t p1, uint8_t p2, const uint8_t *data, size_t size,
                             uint8_t *out, size_t *out_size)
{
    uint8_t request[262] = {0, ins, p1, p2, 0, 0, (uint8_t)size};
    assert(size <= 255);
    if (size) memcpy(request + 7, data, size);
    const size_t n = steadkey_ccid_dispatch_apdu(request, size ? size + 7 : 4, out, 128);
    assert(n >= 2);
    *out_size = n - 2;
    return (uint16_t)(out[n - 2] << 8 | out[n - 1]);
}

static uint16_t apdu(uint8_t ins, uint8_t p1, const uint8_t *data, size_t size, uint8_t *out, size_t *out_size)
{
    return card_command(ins, p1, 0, data, size, out, out_size);
}

static void authorize_usb_and_list(const uint8_t key[16], const uint8_t *name, size_t size)
{
    const uint8_t aid[] = {0xa0, 0, 0, 5, 0x27, 0x21, 1};
    uint8_t reply[128];
    size_t length;
    assert(apdu(0xa4, 4, aid, sizeof(aid), reply, &length) == 0x9000);
    const uint8_t *challenge = NULL;
    for (size_t i = 0; i + 2 <= length && i + 2 + reply[i + 1] <= length; i += 2 + reply[i + 1])
        if (reply[i] == 0x74 && reply[i + 1] == 8) challenge = reply + i + 2;
    assert(challenge);
    uint8_t validate[32] = {0x75, 20};
    assert(oath_make_proof(key, challenge, validate + 2));
    validate[22] = 0x74; validate[23] = 8; validate[24] = 1;
    assert(apdu(0xa1, 0, NULL, 0, reply, &length) == 0x6982);
    assert(apdu(0xa3, 0, validate, sizeof(validate), reply, &length) == 0x9000);
    uint8_t expected[20];
    assert(oath_make_proof(key, validate + 24, expected));
    assert(length == 22 && !memcmp(reply + 2, expected, sizeof(expected)));
    assert(apdu(0xa1, 0, NULL, 0, reply, &length) == 0x9000);
    assert(length == size + 3 && !memcmp(reply + 3, name, size));
}

/* Stub only independent management admission in this test. The Web OATH
   proof, result encoding, authorization and USB exchange are real code. */
bool steadkey_credential_sessions_ready(void) { return true; }
bool steadkey_device_reset_pending(void) { return false; }
bool pin_vault_is_unlocked(void) { return true; }
bool steadkey_reset_confirmation_armed(void) { return false; }
bool steadkey_management_authorized(const ctap_ui *ui, bool unlocked,
    const uint8_t proof[STEADKEY_MANAGEMENT_TOKEN_BYTES], const uint8_t id[STEADKEY_MANAGEMENT_ID_BYTES])
{ return ui && unlocked && proof && id; }
steadkey_confirmation_result steadkey_management_confirmation_begin(const ctap_ui *ui, steadkey_confirmation_kind kind,
    int64_t deadline, int64_t now, const uint8_t *id, const uint8_t *binding, size_t length)
{ (void)ui; (void)kind; (void)deadline; (void)now; (void)id; (void)binding; (void)length; assert(0); return STEADKEY_ERR_INVALID_ARGUMENT; }
steadkey_confirmation_result steadkey_management_confirmation_status(int64_t now, steadkey_confirmation_status *out)
{ (void)now; (void)out; assert(0); return STEADKEY_ERR_INVALID_ARGUMENT; }
steadkey_management_resume_result steadkey_management_confirmation_consume(const ctap_ui *ui, bool unlocked,
    int64_t now, const uint8_t id[16], const uint8_t identity[16], const uint8_t token[32], const uint8_t *binding, size_t length)
{ (void)ui; (void)unlocked; (void)now; (void)id; (void)identity; (void)token; (void)binding; (void)length; assert(0); return STEADKEY_ERR_INVALID_ARGUMENT; }

static unsigned web_offset;
static uint8_t web_request(uint64_t op, const uint8_t *proof, const uint8_t *client,
    const uint8_t *grant, uint8_t *reply, cbor_item *result)
{
    const uint8_t management[32] = {7}, identity[16] = {6}, peer[7] = {2};
    const ctap_ui ui = {.mac_peer_id = peer, .private_session_ready = true};
    uint8_t request[160];
    cbor_writer args = {.data = request, .capacity = sizeof(request)};
    cbor_head(&args, 5, 3 + (proof ? 2 : 0) + (grant ? 1 : 0) +
        (op == STEADKEY_PRIVATE_BUSINESS_TOTP_LIST ? 2 : 0));
    cbor_int(&args, 1); cbor_head(&args, 0, op);
    cbor_int(&args, 97); cbor_bytes(&args, identity, sizeof(identity));
    cbor_int(&args, 99); cbor_bytes(&args, management, sizeof(management));
    if (proof) {
        cbor_int(&args, 2); cbor_bytes(&args, proof, OATH_PROOF_BYTES);
        cbor_int(&args, 3); cbor_bytes(&args, client, OATH_CHALLENGE_BYTES);
    }
    if (grant) { cbor_int(&args, 98); cbor_bytes(&args, grant, STEADKEY_OATH_VIEW_BYTES); }
    if (op == STEADKEY_PRIVATE_BUSINESS_TOTP_LIST) {
        cbor_int(&args, 2); cbor_int(&args, 123);
        cbor_int(&args, 3); cbor_int(&args, web_offset);
    }
    cbor_item normalized;
    assert(!args.bad && cbor_parse(request, args.length, &normalized));
    cbor_writer out = {.data = reply, .capacity = 2047};
    const uint8_t status = steadkey_private_oath_request(normalized, request, args.length, &out, &ui, false);
    if (status == STEADKEY_CTAP_STATUS_OK && result) assert(cbor_parse(reply, out.length, result));
    return status;
}

static void authorize_web_and_list(const uint8_t key[16], const vault_entry_id *id)
{
    uint8_t out[2048], grant[16], proof[20], expected[20], client[8] = {9};
    cbor_item reply;
    assert(web_request(STEADKEY_PRIVATE_BUSINESS_TOTP_LIST, NULL, NULL, NULL, out, NULL) == STEADKEY_PRIVATE_STATUS_VIEWREQUIRED);
    assert(web_request(STEADKEY_PRIVATE_BUSINESS_TOTP_VIEW_OPEN, NULL, NULL, NULL, out, &reply) == STEADKEY_CTAP_STATUS_OK);
    const cbor_item challenge = cbor_key(reply, 4);
    assert(cbor_bytes_of(challenge, 8) && oath_make_proof(key, challenge.data, proof));
    assert(web_request(STEADKEY_PRIVATE_BUSINESS_TOTP_VIEW_OPEN, proof, client, NULL, out, &reply) == STEADKEY_CTAP_STATUS_OK);
    cbor_item token = cbor_key(reply, 1), receipt = cbor_key(reply, 5);
    assert(cbor_bytes_of(token, 16) && cbor_bytes_of(receipt, 20));
    assert(oath_make_proof(key, client, expected) && !memcmp(receipt.data, expected, 20));
    memcpy(grant, token.data, sizeof(grant));
    assert(web_request(STEADKEY_PRIVATE_BUSINESS_TOTP_LIST, NULL, NULL, grant, out, &reply) == STEADKEY_CTAP_STATUS_OK);
    const cbor_item rows = cbor_key(reply, 1);
    assert(rows.type == 4 && rows.value == 1);
    cbor_item entry;
    cbor_reader iter = cbor_children(rows);
    assert(cbor_read(&iter, &entry));
    const cbor_item original = cbor_key(entry, 7);
    assert(cbor_bytes_of(original, sizeof(id->bytes)) && !memcmp(original.data, id->bytes, sizeof(id->bytes)));
}

static vault_entry_id web_write(const uint8_t *grant, const vault_entry_id *existing, const char *label)
{
    const uint8_t management[32] = {7}, identity[16] = {6}, peer[7] = {2};
    const ctap_ui ui = {.mac_peer_id = peer, .private_session_ready = true};
    uint8_t input[160], reply[128];
    cbor_writer args = {.data = input, .capacity = sizeof(input)};
    cbor_head(&args, 5, 10);
    cbor_int(&args, 1); cbor_head(&args, 0, STEADKEY_PRIVATE_BUSINESS_TOTP_WRITE);
    cbor_int(&args, 2); cbor_text(&args, label);
    if (existing) { cbor_int(&args, 7); cbor_bytes(&args, existing->bytes, sizeof(existing->bytes)); }
    else { cbor_int(&args, 3); cbor_bytes(&args, (const uint8_t *)"0123456789", 10); }
    cbor_int(&args, 4); cbor_int(&args, 0);
    cbor_int(&args, 5); cbor_int(&args, 6);
    cbor_int(&args, 6); cbor_int(&args, 30);
    if (existing) { cbor_int(&args, 9); cbor_bool(&args, true); }
    else { cbor_int(&args, 8); cbor_text(&args, "Issuer"); }
    cbor_int(&args, 97); cbor_bytes(&args, identity, sizeof(identity));
    cbor_int(&args, 98); cbor_bytes(&args, grant, STEADKEY_OATH_VIEW_BYTES);
    cbor_int(&args, 99); cbor_bytes(&args, management, sizeof(management));
    cbor_item normalized, response;
    assert(!args.bad && cbor_parse(input, args.length, &normalized));
    cbor_writer out = {.data = reply, .capacity = sizeof(reply)};
    assert(steadkey_private_oath_request(normalized, input, args.length, &out, &ui, false) == STEADKEY_CTAP_STATUS_OK);
    assert(cbor_parse(reply, out.length, &response));
    const cbor_item key = cbor_key(response, 7);
    vault_entry_id result;
    assert(cbor_bytes_of(key, sizeof(result.bytes)));
    memcpy(result.bytes, key.data, sizeof(result.bytes));
    return result;
}

static void web_write_then_usb_touch(void)
{
    uint8_t reply[2048], token[STEADKEY_OATH_VIEW_BYTES];
    cbor_item response;
    assert(web_request(STEADKEY_PRIVATE_BUSINESS_TOTP_VIEW_OPEN, NULL, NULL, NULL, reply, &response) == STEADKEY_CTAP_STATUS_OK);
    const cbor_item grant = cbor_key(response, 1);
    assert(cbor_bytes_of(grant, sizeof(token)));
    memcpy(token, grant.data, sizeof(token));
    const vault_entry_id old = web_write(token, NULL, "before");
    const vault_entry_id fresh = web_write(token, &old, "after");
    assert(memcmp(old.bytes, fresh.bytes, sizeof(old.bytes)));
    totp_item_data item;
    assert(oath_find(false, &old, NULL, 0, NULL, &item) == STEADKEY_ERR_RECORD_NOT_FOUND);
    assert(oath_find(false, &fresh, NULL, 0, NULL, &item) == STEADKEY_OK);
    assert(item.touch_required && item.seed_length == 10 && !memcmp(item.seed, "0123456789", 10));
    const uint8_t applet[] = {0xa0, 0, 0, 5, 0x27, 0x21, 1};
    const uint8_t calculate[] = {0x71, 12, 'I', 's', 's', 'u', 'e', 'r', ':', 'a', 'f', 't', 'e', 'r', 0x74, 8, 0, 0, 0, 0, 0, 0, 0, 1};
    size_t length;
    assert(apdu(0xa4, 4, applet, sizeof(applet), reply, &length) == 0x9000);
    physical_touch = false;
    assert(apdu(0xa2, 0, calculate, sizeof(calculate), reply, &length) == 0x6982 && length == 0);
    physical_touch = true;
    assert(apdu(0xa2, 0, calculate, sizeof(calculate), reply, &length) == 0x9000 && length == 23);
    assert(touch_requests == 2);
    assert(oath_remove(false, &fresh, NULL, 0) == STEADKEY_OK);

    vault_entry_id ids[17];
    for (size_t i = 0; i < 17; ++i) {
        char label[] = "item-A";
        label[5] += i;
        ids[i] = web_write(token, NULL, label);
    }
    assert(web_request(STEADKEY_PRIVATE_BUSINESS_TOTP_LIST, NULL, NULL, token, reply, &response) == STEADKEY_OK);
    assert(cbor_key(response, 1).value == 16 && cbor_key(response, 3).value == 17);
    web_offset = cbor_key(response, 2).value;
    listings = inventories = 0;
    assert(web_request(STEADKEY_PRIVATE_BUSINESS_TOTP_LIST, NULL, NULL, token, reply, &response) == STEADKEY_OK);
    assert(cbor_key(response, 1).value == 1 && cbor_key(response, 2).value == 17);
    assert(listings == 1 && inventories == 0);
    web_offset = 0;
    for (size_t i = 0; i < 17; ++i) assert(oath_remove(false, &ids[i], NULL, 0) == STEADKEY_OK);
}

/* Leave a completed destination write and an original source record, as if
 * the device stopped between the two. Resume with no client proof or password. */
static void interrupted_change(bool authorized, const uint8_t *new_access, const char *source)
{
    fail_delete = source;
    assert(oath_set_access(authorized, new_access) == STEADKEY_ERR_IO_FAILURE);
    assert(oath_access(NULL, NULL, NULL) == STEADKEY_ERR_OATH_CHANGE_IN_PROGRESS);
    assert(vault_item_exists("state/oathchgold") == STEADKEY_OK);
    assert(vault_item_exists("state/oathchgnew") == STEADKEY_OK);
    fail_delete = NULL;
    usb_ccid_oath_reset();
    steadkey_oath_web_clear();
    assert(oath_bootstrap() == STEADKEY_OK);
    assert(vault_item_exists("state/oathchgold") == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND);
    assert(vault_item_exists("state/oathchgnew") == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND);
    uint32_t count;
    assert(oath_count(&count) == STEADKEY_OK && count == 1);
}

int main(void)
{
    assert(oath_bootstrap() == STEADKEY_OK);
    bool locked;
    uint32_t count;
    oath_application_id id, each;
    assert(oath_access(&locked, &id, NULL) == STEADKEY_OK && !locked);
    assert(oath_count(&count) == STEADKEY_OK && count == 0);
    web_write_then_usb_touch();
    totp_item_data entry = {.seed = {0xab, 0xcd}, .seed_length = 2, .digits = 6};
    const uint8_t name[] = "45/Test:Account";
    assert(oath_name_from_card(&entry, name, sizeof(name) - 1));
    vault_entry_id key;
    assert(oath_save(false, NULL, &entry, false, &key) == STEADKEY_OK);
    assert(oath_count(&count) == STEADKEY_OK && count == 1);
    assert(oath_save(false, NULL, &entry, false, &key) == STEADKEY_ERR_ALREADY_EXISTS);

    const uint8_t first[16] = {0x11}, second[16] = {0x22};
    char path[8 + VAULT_ITEM_NAME_BYTES] = "a/totp/";
    memcpy(path + 7, key.bytes, sizeof(key.bytes));
    vault_item_key first_mode = lookup(path)->key;
    fail_new = 1;
    assert(oath_set_access(false, first) == STEADKEY_ERR_IO_FAILURE);
    assert(oath_prepare_session() == STEADKEY_OK);
    fail_new = 0;
    interrupted_change(false, first, "a/totp/");
    assert(!lookup(path));
    path[0] = 'b';
    assert(lookup(path) && memcmp(&lookup(path)->key, &first_mode, sizeof(first_mode)));
    assert(oath_find(false, &key, NULL, 0, NULL, &entry) == STEADKEY_ERR_OATH_AUTHORIZATION_REQUIRED);
    assert(oath_set_access(false, second) == STEADKEY_ERR_OATH_AUTHORIZATION_REQUIRED);
    uint8_t account[] = {0x71, 1, 'X', 0x73, 4, 0x21, 6, 1, 2};
    uint8_t response[128];
    size_t response_size;
    const uint8_t aid[] = {0xa0, 0, 0, 5, 0x27, 0x21, 1};
    const uint8_t counter[] = {0x74, 8, 0, 0, 0, 0, 0, 0, 0, 1};
    const uint8_t management[] = {0xa0, 0, 0, 5, 0x27, 0x47, 0x11, 0x17};
    const uint8_t bad_proof[32] = {[0]=0x75, [1]=20, [22]=0x74, [23]=8};
    /* Authenticator closes an account detail and reselects OATH before
     * refreshing codes. No DELETE precedes this, and a subsequent PUT works. */
    const uint8_t calculate[] = {0x71, 1, 'X', 0x74, 8, 0, 0, 0, 0, 0, 0, 0, 1};
    const uint8_t rename_yz[] = {0x71, 1, 'Y', 0x71, 1, 'Z'};
    authorize_usb_and_list(first, name, sizeof(name) - 1);
    assert(apdu(1, 0, account, sizeof(account), response, &response_size) == 0x9000);
    assert(apdu(0xa2, 0, calculate, sizeof(calculate), response, &response_size) == 0x9000);
    assert(apdu(0xa4, 4, aid, sizeof(aid), response, &response_size) == 0x9000);
    assert(card_command(0xa4, 0, 1, counter, sizeof(counter), response, &response_size) == 0x9000);
    account[2] = 'Y';
    assert(apdu(1, 0, account, sizeof(account), response, &response_size) == 0x9000);
    assert(apdu(5, 0, rename_yz, sizeof(rename_yz), response, &response_size) == 0x9000);
    const uint8_t delete_z[] = {0x71, 1, 'Z'};
    assert(apdu(0xa4, 4, aid, sizeof(aid), response, &response_size) == 0x9000);
    /* Le=25 forces the two remaining accounts onto separate response pages. */
    const uint8_t refresh[] = {0, 0xa4, 0, 1, 10, 0x74, 8, 0, 0, 0, 0, 0, 0, 0, 1, 25};
    response_size = steadkey_ccid_dispatch_apdu(refresh, sizeof(refresh), response, sizeof(response));
    assert(response_size >= 2 && response[response_size-2] == 0x61 && response[response_size-1] == 0);
    assert(apdu(0xa5, 0, NULL, 0, response, &response_size) == 0x9000);
    assert(apdu(2, 0, delete_z, sizeof(delete_z), response, &response_size) == 0x9000);
    /* A DELETE followed by the normal GUI refresh must still work. */
    assert(apdu(0xa4, 4, aid, sizeof(aid), response, &response_size) == 0x9000);
    assert(card_command(0xa4, 0, 1, counter, sizeof(counter), response, &response_size) == 0x9000);
    account[2] = 'X';
    assert(apdu(2, 0, account, 3, response, &response_size) == 0x9000);
    assert(oath_count(&count) == STEADKEY_OK && count == 1);

    enum { DISCONNECT, SWITCH_APP, DISABLE_APP, BAD_PROOF, REVOKE, SCENARIO_COUNT };
    for (int scenario = 0; scenario < SCENARIO_COUNT; ++scenario) {
        steadkey_ccid_link_lost();
        authorize_usb_and_list(first, name, sizeof(name) - 1);
        if (scenario == DISCONNECT) steadkey_ccid_link_lost();
        if (scenario == SWITCH_APP) assert(apdu(0xa4, 4, management, sizeof(management), response, &response_size) == 0x9000);
        if (scenario == DISABLE_APP) usb_ccid_apps_changed(0);
        if (scenario == REVOKE) assert(oath_bootstrap() == STEADKEY_OK);
        assert(apdu(0xa4, 4, aid, sizeof(aid), response, &response_size) == 0x9000);
        if (scenario == BAD_PROOF) assert(apdu(0xa3, 0, bad_proof, sizeof(bad_proof), response, &response_size) == 0x6982);
        assert(card_command(0xa4, 0, 1, counter, sizeof(counter), response, &response_size) == 0x6982);
        assert(apdu(1, 0, account, sizeof(account), response, &response_size) == 0x6982);
        assert(apdu(5, 0, rename_yz, sizeof(rename_yz), response, &response_size) == 0x6982);
        assert(apdu(2, 0, account, 3, response, &response_size) == 0x6982);
    }

    interrupted_change(true, second, "b/totp/");
    authorize_usb_and_list(second, name, sizeof(name) - 1);
    authorize_web_and_list(second, &key);
    uint8_t read_access[16];
    assert(oath_access(&locked, &each, read_access) == STEADKEY_OK && locked);
    assert(!memcmp(id.bytes, each.bytes, sizeof(id.bytes)) && !memcmp(read_access, second, sizeof(second)));
    const uint8_t alias[] = "Test:Account";
    assert(oath_find(true, NULL, alias, sizeof(alias) - 1, NULL, &entry) == STEADKEY_ERR_RECORD_NOT_FOUND);
    assert(oath_find(true, NULL, name, sizeof(name) - 1, NULL, &entry) == STEADKEY_OK);
    assert(entry.seed_length == 2 && entry.seed[1] == 0xcd && entry.period_seconds == 45);

    interrupted_change(true, NULL, "a/totp/");
    assert(oath_access(&locked, &each, NULL) == STEADKEY_OK && !locked);
    assert(!memcmp(id.bytes, each.bytes, sizeof(id.bytes)));
    assert(oath_find(false, &key, NULL, 0, NULL, &entry) == STEADKEY_OK);
    assert(oath_remove(false, &key, NULL, 0) == STEADKEY_OK);
    vault_entry_id restored;
    assert(oath_create(false, &key, &entry, &restored) == STEADKEY_OK);
    assert(!memcmp(&key, &restored, sizeof(key)));
    const uint8_t applet[] = {0xa0, 0, 0, 5, 0x27, 0x21, 1};
    const uint8_t next[] = "new-name";
    uint8_t rename[2 + sizeof(name) - 1 + 2 + sizeof(next) - 1];
    rename[0] = 0x71; rename[1] = sizeof(name) - 1;
    memcpy(rename + 2, name, sizeof(name) - 1);
    const size_t second_tlv = sizeof(name) + 1;
    rename[second_tlv] = 0x71; rename[second_tlv + 1] = sizeof(next) - 1;
    memcpy(rename + second_tlv + 2, next, sizeof(next) - 1);
    uint8_t reply[128];
    size_t reply_size;
    assert(apdu(0xa4, 4, applet, sizeof(applet), reply, &reply_size) == 0x9000);
    assert(apdu(0x05, 0, rename, sizeof(rename), reply, &reply_size) == 0x9000);
    assert(oath_find(false, &key, NULL, 0, NULL, &entry) == STEADKEY_ERR_RECORD_NOT_FOUND);
    assert(oath_find(false, NULL, next, sizeof(next) - 1, &restored, &entry) == STEADKEY_OK);
    assert(entry.seed[1] == 0xcd);
    assert(apdu(0x02, 0, rename + second_tlv, sizeof(rename) - second_tlv, reply, &reply_size) == 0x9000);
    assert(oath_find(false, &restored, NULL, 0, NULL, &(totp_item_data){0}) == STEADKEY_ERR_RECORD_NOT_FOUND);
    assert(oath_save(false, NULL, &entry, false, &restored) == STEADKEY_OK);
    assert(oath_reset() == STEADKEY_OK);
    assert(oath_count(&count) == STEADKEY_OK && count == 0);
    assert(oath_access(&locked, &each, read_access) == STEADKEY_OK && !locked);
    assert(memcmp(id.bytes, each.bytes, sizeof(id.bytes)));
    fail_new = 2;
    assert(oath_set_access(true, first) == STEADKEY_ERR_IO_FAILURE);
    fail_new = 0;
    assert(oath_bootstrap() == STEADKEY_OK);
    bool protected_after = false;
    assert(oath_access(&protected_after, NULL, NULL) == STEADKEY_OK && protected_after);
    puts("PASS shared USB/Web OATH records, set/change/remove A/B restart resume, Web update, USB touch, original ID and isolated reset");
}

steadkey_result root_service_scope_enc_key(steadkey_scope scope, uint8_t out[32])
{
    return root_service_named_record_key(scope, "", out);
}

int mbedtls_ct_memcmp(const void *a, const void *b, size_t n) { return memcmp(a, b, n); }
void mbedtls_platform_zeroize(void *p, size_t n) { memset(p, 0, n); }
