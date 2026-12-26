#include "usecase/autofill.h"
#include "usecase/item_access.h"
#include "hal/crypto.h"
#include "mbedtls/constant_time.h"
#include "mbedtls/platform_util.h"

#include <stdlib.h>
#include <string.h>

typedef struct { vault_entry_id id; uint32_t revision; } autofill_target;
static struct {
    uint8_t nonce[STEADKEY_AUTOFILL_QUERY_BYTES], source_hash[32];
    steadkey_login_target site;
    uint32_t owner, revision;
    login_item_query_cursor cursor;
    steadkey_login_match_rank phase;
    bool release_claimed;
    uint16_t release_ordinal;
    size_t count, capacity;
    autofill_target *targets;
} query;

steadkey_result steadkey_autofill_client_register(const uint8_t peer[7], const uint8_t public_key[65])
{
    autofill_client_id id;
    autofill_client_registration client;
    memcpy(id.bytes, peer, sizeof(id.bytes));
    memcpy(client.public_key, public_key, sizeof(client.public_key));
    return autofill_client_upsert(&id, &client);
}

void steadkey_autofill_clear(void)
{
    if (query.targets) {
        mbedtls_platform_zeroize(query.targets, query.capacity * sizeof(*query.targets));
        free(query.targets);
    }
    mbedtls_platform_zeroize(&query, sizeof(query));
}

steadkey_result steadkey_autofill_prepare(uint32_t owner, const uint8_t nonce[STEADKEY_AUTOFILL_QUERY_BYTES],
    bool supplied_source, steadkey_autofill_source source, const char *service, size_t service_length,
    steadkey_autofill_request *out)
{
    if (query.owner && query.release_claimed) return STEADKEY_ERR_CONFIRMATION_BUSY;
    if (!owner || !out || !nonce) return STEADKEY_ERR_INVALID_ARGUMENT;
    const bool continuing = query.owner == owner && !mbedtls_ct_memcmp(query.nonce, nonce, sizeof(query.nonce));
    if ((continuing && supplied_source) || (!continuing && !service)) return STEADKEY_ERR_INVALID_ARGUMENT;
    *out = (steadkey_autofill_request){.owner = owner, .starts_query = !continuing};
    memcpy(out->nonce, nonce, sizeof(out->nonce));
    if (continuing) return STEADKEY_OK;
    bool parsed = false;
    switch (source) {
    case STEADKEY_AUTOFILL_SOURCE_INVALID: break;
    case STEADKEY_AUTOFILL_WEB:
    case STEADKEY_AUTOFILL_DOMAIN:
        parsed = steadkey_login_parse_web_target(service, service_length, source == STEADKEY_AUTOFILL_DOMAIN, &out->site);
        break;
    case STEADKEY_AUTOFILL_ANDROID:
    case STEADKEY_AUTOFILL_IOS:
        parsed = steadkey_login_parse_app_target(service, service_length,
            source == STEADKEY_AUTOFILL_ANDROID ? STEADKEY_LOGIN_ANDROID_APP : STEADKEY_LOGIN_APPLE_APP, &out->site);
        break;
    }
    return parsed && steadkey_sha256((const uint8_t *)service, service_length, out->source_hash) == STEADKEY_OK
        ? STEADKEY_OK : STEADKEY_ERR_INVALID_ARGUMENT;
}

static steadkey_result remember(const autofill_target *target)
{
    if (query.count == STEADKEY_AUTOFILL_CANDIDATES) return STEADKEY_ERR_NO_SPACE;
    if (query.count == query.capacity) {
        const size_t capacity = query.capacity ? query.capacity * 2 : 4;
        void *p = realloc(query.targets, capacity * sizeof(*query.targets));
        if (!p) return STEADKEY_ERR_NO_MEMORY;
        query.capacity = capacity;
        query.targets = p;
    }
    query.targets[query.count++] = *target;
    return STEADKEY_OK;
}

static steadkey_autofill_choice binding(size_t ordinal)
{
    const autofill_target *target = &query.targets[ordinal];
    steadkey_autofill_choice result = {.epoch = query.revision, .revision = target->revision, .ordinal = ordinal};
    memcpy(result.query, query.nonce, sizeof(result.query));
    result.id = target->id;
    memcpy(result.source_hash, query.source_hash, sizeof(result.source_hash));
    return result;
}

static uint16_t preview(uint8_t out[STEADKEY_AUTOFILL_PREVIEW_BYTES], vault_text_view text)
{
    size_t n = text.length;
    if (n > STEADKEY_AUTOFILL_PREVIEW_BYTES) {
        n = STEADKEY_AUTOFILL_PREVIEW_BYTES;
        while (n && (text.bytes[n] & 0xc0) == 0x80) --n;
    }
    if (n) memcpy(out, text.bytes, n);
    return (uint16_t)n;
}

typedef struct {
    steadkey_autofill_page *page;
    size_t remaining;
    size_t deferred;
    bool first_pass;
} autofill_scan;

static steadkey_result bind_candidate(steadkey_autofill_candidate *candidate)
{
    const autofill_target target = {.id = candidate->selection.id, .revision = candidate->selection.revision};
    const size_t ordinal = query.count;
    const steadkey_result rc = remember(&target);
    if (rc == STEADKEY_OK) candidate->selection = binding(ordinal);
    return rc;
}

static steadkey_result collect_candidate(const vault_entry_id *id, const login_item_data *row,
    void *context, bool *stop)
{
    autofill_scan *scan = context;
    --scan->remaining;
    const steadkey_login_match_rank rank = steadkey_login_match(row, &query.site);
    const bool defer = scan->first_pass && rank == STEADKEY_LOGIN_WEB_BASE_DOMAIN;
    if (!defer && rank != query.phase) return STEADKEY_OK;
    /* Keep lower-ranked previews in unused output slots only. If all
     * matches fit, no second bucket read or decryption is needed. */
    steadkey_autofill_page *page = scan->page;
    size_t at = page->count;
    if (defer) {
        at += scan->deferred++;
        if (at >= STEADKEY_AUTOFILL_PAGE_ROWS) return STEADKEY_OK;
    } else if (scan->deferred && at + scan->deferred < STEADKEY_AUTOFILL_PAGE_ROWS) {
        memmove(page->rows + at + 1, page->rows + at, scan->deferred * sizeof(*page->rows));
    }
    steadkey_autofill_candidate *candidate = &page->rows[at];
    candidate->selection = (steadkey_autofill_choice){.id = *id, .revision = row->revision};
    candidate->title_length = preview(candidate->title, row->title);
    candidate->username_length = preview(candidate->username, row->username);
    if (defer) return STEADKEY_OK;
    *stop = ++page->count == STEADKEY_AUTOFILL_PAGE_ROWS;
    return bind_candidate(candidate);
}

steadkey_result steadkey_autofill_page_read(const steadkey_autofill_request *request, steadkey_autofill_page *out)
{
    if (!request || !request->owner || !out) return STEADKEY_ERR_INVALID_ARGUMENT;
    if (query.release_claimed) return STEADKEY_ERR_CONFIRMATION_BUSY;
    if (request->starts_query) {
        steadkey_autofill_clear();
        query.owner = request->owner;
        memcpy(query.nonce, request->nonce, sizeof(query.nonce));
        memcpy(query.source_hash, request->source_hash, sizeof(query.source_hash));
        query.site = request->site;
        query.revision = steadkey_item_catalog();
        query.phase = STEADKEY_LOGIN_WEB_EXACT_HOST;
    }
    if (query.owner != request->owner || mbedtls_ct_memcmp(query.nonce, request->nonce, sizeof(query.nonce)) ||
        query.revision != steadkey_item_catalog()) {
        steadkey_autofill_clear();
        return STEADKEY_ERR_STALE_CURSOR;
    }
    out->count = 0;
    autofill_scan scan = {.page = out, .remaining = 8, .first_pass = request->starts_query};
    steadkey_result rc = STEADKEY_OK;
    while (query.phase && scan.remaining && out->count < STEADKEY_AUTOFILL_PAGE_ROWS) {
        rc = steadkey_login_visit_site(&query.site, &query.cursor, scan.remaining, collect_candidate, &scan);
        if (rc != STEADKEY_CURSOR_END) break;
        if (scan.first_pass && out->count + scan.deferred <= STEADKEY_AUTOFILL_PAGE_ROWS) {
            rc = STEADKEY_OK;
            for (size_t i = 0; i < scan.deferred && rc == STEADKEY_OK; ++i)
                rc = bind_candidate(&out->rows[out->count++]);
            query.phase = STEADKEY_LOGIN_WEB_NONE;
            break;
        }
        scan.first_pass = false;
        scan.deferred = 0;
        --scan.remaining;
        query.phase = query.phase == STEADKEY_LOGIN_WEB_EXACT_HOST ? STEADKEY_LOGIN_WEB_BASE_DOMAIN : STEADKEY_LOGIN_WEB_NONE;
        query.cursor = (login_item_query_cursor){0};
        rc = STEADKEY_OK;
    }
    if (rc != STEADKEY_OK) steadkey_autofill_clear();
    out->more = query.phase != STEADKEY_LOGIN_WEB_NONE;
    return rc;
}

steadkey_result steadkey_autofill_select(uint32_t owner, const uint8_t nonce[STEADKEY_AUTOFILL_QUERY_BYTES],
    size_t ordinal, steadkey_autofill_choice *out)
{
    if (!owner || query.owner != owner || query.release_claimed || ordinal >= query.count ||
        query.site.scheme == STEADKEY_LOGIN_WEB_DOMAIN_ONLY || !nonce || !out ||
        mbedtls_ct_memcmp(query.nonce, nonce, sizeof(query.nonce))) return STEADKEY_ERR_ACCESS_DENIED;
    *out = binding(ordinal);
    return STEADKEY_OK;
}

static bool selection_current(uint32_t owner, const steadkey_autofill_choice *selection)
{
    if (!selection || !owner || query.owner != owner || selection->ordinal >= query.count ||
        query.site.scheme == STEADKEY_LOGIN_WEB_DOMAIN_ONLY) return false;
    const steadkey_autofill_choice current = binding(selection->ordinal);
    return current.epoch == selection->epoch && current.revision == selection->revision &&
        !mbedtls_ct_memcmp(current.query, selection->query, sizeof(current.query)) &&
        !mbedtls_ct_memcmp(current.source_hash, selection->source_hash, sizeof(current.source_hash)) &&
        !mbedtls_ct_memcmp(current.id.bytes, selection->id.bytes, sizeof(current.id.bytes));
}

bool steadkey_autofill_claim_release(uint32_t owner, const steadkey_autofill_choice *selection)
{
    if (query.release_claimed || !selection_current(owner, selection)) return false;
    query.release_ordinal = selection->ordinal;
    query.release_claimed = true;
    return true;
}

bool steadkey_autofill_release_pending(uint32_t owner, const steadkey_autofill_choice *selection)
{
    return selection_current(owner, selection) && query.release_claimed &&
        query.release_ordinal == selection->ordinal;
}

steadkey_result steadkey_autofill_release(uint32_t owner, const steadkey_autofill_choice *selection,
    vault_item_buffer workspace, steadkey_autofill_credential *out)
{
    if (!out || !steadkey_autofill_release_pending(owner, selection)) return STEADKEY_ERR_STALE_CURSOR;
    steadkey_result rc = STEADKEY_ERR_STALE_CURSOR;
    if (query.revision == steadkey_item_catalog()) {
        const autofill_target *target = &query.targets[query.release_ordinal];
        login_item_data row = {.workspace = workspace};
        rc = steadkey_login_read(&target->id, target->revision, &row);
        if (rc == STEADKEY_OK) {
            if (steadkey_login_match(&row, &query.site) == STEADKEY_LOGIN_WEB_NONE) rc = STEADKEY_ERR_STATE_CONFLICT;
            else *out = (steadkey_autofill_credential){row.username, row.password};
        }
    }
    steadkey_autofill_clear();
    return rc;
}

steadkey_result steadkey_autofill_forget_clients(void) { return autofill_client_clear_all(); }
