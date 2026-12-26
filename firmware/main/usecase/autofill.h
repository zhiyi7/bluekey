#pragma once
#include "record/autofill_client_record.h"
#include "usecase/login.h"

enum { STEADKEY_AUTOFILL_QUERY_BYTES = 16, STEADKEY_AUTOFILL_CANDIDATES = 512,
       STEADKEY_AUTOFILL_PAGE_ROWS = 2, STEADKEY_AUTOFILL_PREVIEW_BYTES = 512 };

typedef enum {
    STEADKEY_AUTOFILL_SOURCE_INVALID, STEADKEY_AUTOFILL_WEB, STEADKEY_AUTOFILL_DOMAIN, STEADKEY_AUTOFILL_ANDROID, STEADKEY_AUTOFILL_IOS
} steadkey_autofill_source;
typedef struct {
    uint8_t nonce[STEADKEY_AUTOFILL_QUERY_BYTES], source_hash[32];
    steadkey_login_target site;
    uint32_t owner;
    bool starts_query;
} steadkey_autofill_request;
typedef struct steadkey_autofill_choice {
    uint8_t query[STEADKEY_AUTOFILL_QUERY_BYTES], source_hash[32];
    vault_entry_id id;
    uint32_t epoch, revision;
    uint16_t ordinal;
} steadkey_autofill_choice;

typedef struct {
    steadkey_autofill_choice selection;
    uint8_t title[STEADKEY_AUTOFILL_PREVIEW_BYTES], username[STEADKEY_AUTOFILL_PREVIEW_BYTES];
    uint16_t title_length, username_length;
} steadkey_autofill_candidate;
typedef struct {
    steadkey_autofill_candidate rows[STEADKEY_AUTOFILL_PAGE_ROWS];
    unsigned count;
    bool more;
} steadkey_autofill_page;
typedef struct { vault_text_view username, password; } steadkey_autofill_credential;

steadkey_result steadkey_autofill_client_register(const uint8_t peer[7], const uint8_t public_key[65]);
steadkey_result steadkey_autofill_forget_clients(void);

/* owner is the authenticated Autofill grant's connection generation. The
 * auth layer validates session, grant and selection handle at the boundary. */
void steadkey_autofill_clear(void);
steadkey_result steadkey_autofill_prepare(uint32_t owner, const uint8_t nonce[STEADKEY_AUTOFILL_QUERY_BYTES],
    bool supplied_source, steadkey_autofill_source source, const char *service, size_t service_length,
    steadkey_autofill_request *out);
steadkey_result steadkey_autofill_page_read(const steadkey_autofill_request *request, steadkey_autofill_page *out);
steadkey_result steadkey_autofill_select(uint32_t owner, const uint8_t nonce[STEADKEY_AUTOFILL_QUERY_BYTES],
    size_t ordinal, steadkey_autofill_choice *out);
bool steadkey_autofill_claim_release(uint32_t owner, const steadkey_autofill_choice *selection);
bool steadkey_autofill_release_pending(uint32_t owner, const steadkey_autofill_choice *selection);
steadkey_result steadkey_autofill_release(uint32_t owner, const steadkey_autofill_choice *selection,
    vault_item_buffer workspace, steadkey_autofill_credential *out);
