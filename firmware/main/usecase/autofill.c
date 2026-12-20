#include "usecase/autofill.h"
#include "usecase/item_access.h"
#include "hal/crypto.h"
#include "mbedtls/constant_time.h"
#include "mbedtls/platform_util.h"

#include <stdlib.h>
#include <string.h>

typedef struct { vault_entry_id id; uint32_t revision; } autofill_target;
static struct {
    uint8_t nonce[BLUEKEY_AUTOFILL_QUERY_BYTES], source_hash[32];
    bluekey_login_target site;
    uint32_t owner, revision;
    login_item_query_cursor cursor;
    bluekey_login_match_rank phase;
    bool release_claimed;
    uint16_t release_ordinal;
    size_t count, capacity;
    autofill_target *targets;
} query;

bluekey_result bluekey_autofill_client_register(const uint8_t peer[7], const uint8_t public_key[65])
{
    autofill_client_id id;
    autofill_client_registration client;
    memcpy(id.bytes, peer, sizeof(id.bytes));
    memcpy(client.public_key, public_key, sizeof(client.public_key));
    return autofill_client_upsert(&id, &client);
}

void bluekey_autofill_clear(void)
{
    if (query.targets) {
        mbedtls_platform_zeroize(query.targets, query.capacity * sizeof(*query.targets));
        free(query.targets);
    }
    mbedtls_platform_zeroize(&query, sizeof(query));
}

bluekey_result bluekey_autofill_prepare(uint32_t owner, const uint8_t nonce[BLUEKEY_AUTOFILL_QUERY_BYTES],
    bool supplied_source, bluekey_autofill_source source, const char *service, size_t service_length,
    bluekey_autofill_request *out)
{
    if (query.owner && query.release_claimed) return BLUEKEY_ERR_CONFIRMATION_BUSY;
    if (!owner || !out || !nonce) return BLUEKEY_ERR_INVALID_ARGUMENT;
    const bool continuing = query.owner == owner && !mbedtls_ct_memcmp(query.nonce, nonce, sizeof(query.nonce));
    if ((continuing && supplied_source) || (!continuing && !service)) return BLUEKEY_ERR_INVALID_ARGUMENT;
    *out = (bluekey_autofill_request){.owner = owner, .starts_query = !continuing};
    memcpy(out->nonce, nonce, sizeof(out->nonce));
    if (continuing) return BLUEKEY_OK;
    bool parsed = false;
    switch (source) {
    case BLUEKEY_AUTOFILL_SOURCE_INVALID: break;
    case BLUEKEY_AUTOFILL_WEB:
    case BLUEKEY_AUTOFILL_DOMAIN:
        parsed = bluekey_login_parse_web_target(service, service_length, source == BLUEKEY_AUTOFILL_DOMAIN, &out->site);
        break;
    case BLUEKEY_AUTOFILL_ANDROID:
    case BLUEKEY_AUTOFILL_IOS:
        parsed = bluekey_login_parse_app_target(service, service_length,
            source == BLUEKEY_AUTOFILL_ANDROID ? BLUEKEY_LOGIN_ANDROID_APP : BLUEKEY_LOGIN_APPLE_APP, &out->site);
        break;
    }
    return parsed && bluekey_sha256((const uint8_t *)service, service_length, out->source_hash) == BLUEKEY_OK
        ? BLUEKEY_OK : BLUEKEY_ERR_INVALID_ARGUMENT;
}

static bluekey_result remember(const autofill_target *target)
{
    if (query.count == BLUEKEY_AUTOFILL_CANDIDATES) return BLUEKEY_ERR_NO_SPACE;
    if (query.count == query.capacity) {
        const size_t capacity = query.capacity ? query.capacity * 2 : 4;
        void *p = realloc(query.targets, capacity * sizeof(*query.targets));
        if (!p) return BLUEKEY_ERR_NO_MEMORY;
        query.capacity = capacity;
        query.targets = p;
    }
    query.targets[query.count++] = *target;
    return BLUEKEY_OK;
}

static bluekey_autofill_choice binding(size_t ordinal)
{
    const autofill_target *target = &query.targets[ordinal];
    bluekey_autofill_choice result = {.epoch = query.revision, .revision = target->revision, .ordinal = ordinal};
    memcpy(result.query, query.nonce, sizeof(result.query));
    result.id = target->id;
    memcpy(result.source_hash, query.source_hash, sizeof(result.source_hash));
    return result;
}

static uint16_t preview(uint8_t out[BLUEKEY_AUTOFILL_PREVIEW_BYTES], vault_text_view text)
{
    size_t n = text.length;
    if (n > BLUEKEY_AUTOFILL_PREVIEW_BYTES) {
        n = BLUEKEY_AUTOFILL_PREVIEW_BYTES;
        while (n && (text.bytes[n] & 0xc0) == 0x80) --n;
    }
    if (n) memcpy(out, text.bytes, n);
    return (uint16_t)n;
}

typedef struct {
    bluekey_autofill_page *page;
    size_t remaining;
    size_t deferred;
    bool first_pass;
} autofill_scan;

static bluekey_result bind_candidate(bluekey_autofill_candidate *candidate)
{
    const autofill_target target = {.id = candidate->selection.id, .revision = candidate->selection.revision};
    const size_t ordinal = query.count;
    const bluekey_result rc = remember(&target);
    if (rc == BLUEKEY_OK) candidate->selection = binding(ordinal);
    return rc;
}

static bluekey_result collect_candidate(const vault_entry_id *id, const login_item_data *row,
    void *context, bool *stop)
{
    autofill_scan *scan = context;
    --scan->remaining;
    const bluekey_login_match_rank rank = bluekey_login_match(row, &query.site);
    const bool defer = scan->first_pass && rank == BLUEKEY_LOGIN_WEB_BASE_DOMAIN;
    if (!defer && rank != query.phase) return BLUEKEY_OK;
    /* Keep lower-ranked previews in unused output slots only. If all
     * matches fit, no second bucket read or decryption is needed. */
    bluekey_autofill_page *page = scan->page;
    size_t at = page->count;
    if (defer) {
        at += scan->deferred++;
        if (at >= BLUEKEY_AUTOFILL_PAGE_ROWS) return BLUEKEY_OK;
    } else if (scan->deferred && at + scan->deferred < BLUEKEY_AUTOFILL_PAGE_ROWS) {
        memmove(page->rows + at + 1, page->rows + at, scan->deferred * sizeof(*page->rows));
    }
    bluekey_autofill_candidate *candidate = &page->rows[at];
    candidate->selection = (bluekey_autofill_choice){.id = *id, .revision = row->revision};
    candidate->title_length = preview(candidate->title, row->title);
    candidate->username_length = preview(candidate->username, row->username);
    if (defer) return BLUEKEY_OK;
    *stop = ++page->count == BLUEKEY_AUTOFILL_PAGE_ROWS;
    return bind_candidate(candidate);
}

bluekey_result bluekey_autofill_page_read(const bluekey_autofill_request *request, bluekey_autofill_page *out)
{
    if (!request || !request->owner || !out) return BLUEKEY_ERR_INVALID_ARGUMENT;
    if (query.release_claimed) return BLUEKEY_ERR_CONFIRMATION_BUSY;
    if (request->starts_query) {
        bluekey_autofill_clear();
        query.owner = request->owner;
        memcpy(query.nonce, request->nonce, sizeof(query.nonce));
        memcpy(query.source_hash, request->source_hash, sizeof(query.source_hash));
        query.site = request->site;
        query.revision = bluekey_item_catalog();
        query.phase = BLUEKEY_LOGIN_WEB_EXACT_HOST;
    }
    if (query.owner != request->owner || mbedtls_ct_memcmp(query.nonce, request->nonce, sizeof(query.nonce)) ||
        query.revision != bluekey_item_catalog()) {
        bluekey_autofill_clear();
        return BLUEKEY_ERR_STALE_CURSOR;
    }
    out->count = 0;
    autofill_scan scan = {.page = out, .remaining = 8, .first_pass = request->starts_query};
    bluekey_result rc = BLUEKEY_OK;
    while (query.phase && scan.remaining && out->count < BLUEKEY_AUTOFILL_PAGE_ROWS) {
        rc = bluekey_login_visit_site(&query.site, &query.cursor, scan.remaining, collect_candidate, &scan);
        if (rc != BLUEKEY_CURSOR_END) break;
        if (scan.first_pass && out->count + scan.deferred <= BLUEKEY_AUTOFILL_PAGE_ROWS) {
            rc = BLUEKEY_OK;
            for (size_t i = 0; i < scan.deferred && rc == BLUEKEY_OK; ++i)
                rc = bind_candidate(&out->rows[out->count++]);
            query.phase = BLUEKEY_LOGIN_WEB_NONE;
            break;
        }
        scan.first_pass = false;
        scan.deferred = 0;
        --scan.remaining;
        query.phase = query.phase == BLUEKEY_LOGIN_WEB_EXACT_HOST ? BLUEKEY_LOGIN_WEB_BASE_DOMAIN : BLUEKEY_LOGIN_WEB_NONE;
        query.cursor = (login_item_query_cursor){0};
        rc = BLUEKEY_OK;
    }
    if (rc != BLUEKEY_OK) bluekey_autofill_clear();
    out->more = query.phase != BLUEKEY_LOGIN_WEB_NONE;
    return rc;
}

bluekey_result bluekey_autofill_select(uint32_t owner, const uint8_t nonce[BLUEKEY_AUTOFILL_QUERY_BYTES],
    size_t ordinal, bluekey_autofill_choice *out)
{
    if (!owner || query.owner != owner || query.release_claimed || ordinal >= query.count ||
        query.site.scheme == BLUEKEY_LOGIN_WEB_DOMAIN_ONLY || !nonce || !out ||
        mbedtls_ct_memcmp(query.nonce, nonce, sizeof(query.nonce))) return BLUEKEY_ERR_ACCESS_DENIED;
    *out = binding(ordinal);
    return BLUEKEY_OK;
}

static bool selection_current(uint32_t owner, const bluekey_autofill_choice *selection)
{
    if (!selection || !owner || query.owner != owner || selection->ordinal >= query.count ||
        query.site.scheme == BLUEKEY_LOGIN_WEB_DOMAIN_ONLY) return false;
    const bluekey_autofill_choice current = binding(selection->ordinal);
    return current.epoch == selection->epoch && current.revision == selection->revision &&
        !mbedtls_ct_memcmp(current.query, selection->query, sizeof(current.query)) &&
        !mbedtls_ct_memcmp(current.source_hash, selection->source_hash, sizeof(current.source_hash)) &&
        !mbedtls_ct_memcmp(current.id.bytes, selection->id.bytes, sizeof(current.id.bytes));
}

bool bluekey_autofill_claim_release(uint32_t owner, const bluekey_autofill_choice *selection)
{
    if (query.release_claimed || !selection_current(owner, selection)) return false;
    query.release_ordinal = selection->ordinal;
    query.release_claimed = true;
    return true;
}

bool bluekey_autofill_release_pending(uint32_t owner, const bluekey_autofill_choice *selection)
{
    return selection_current(owner, selection) && query.release_claimed &&
        query.release_ordinal == selection->ordinal;
}

bluekey_result bluekey_autofill_release(uint32_t owner, const bluekey_autofill_choice *selection,
    vault_item_buffer workspace, bluekey_autofill_credential *out)
{
    if (!out || !bluekey_autofill_release_pending(owner, selection)) return BLUEKEY_ERR_STALE_CURSOR;
    bluekey_result rc = BLUEKEY_ERR_STALE_CURSOR;
    if (query.revision == bluekey_item_catalog()) {
        const autofill_target *target = &query.targets[query.release_ordinal];
        login_item_data row = {.workspace = workspace};
        rc = bluekey_login_read(&target->id, target->revision, &row);
        if (rc == BLUEKEY_OK) {
            if (bluekey_login_match(&row, &query.site) == BLUEKEY_LOGIN_WEB_NONE) rc = BLUEKEY_ERR_STATE_CONFLICT;
            else *out = (bluekey_autofill_credential){row.username, row.password};
        }
    }
    bluekey_autofill_clear();
    return rc;
}

bluekey_result bluekey_autofill_forget_clients(void) { return autofill_client_clear_all(); }
