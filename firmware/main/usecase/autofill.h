#pragma once
#include "record/autofill_client_record.h"
#include "usecase/login.h"

enum { BLUEKEY_AUTOFILL_QUERY_BYTES = 16, BLUEKEY_AUTOFILL_CANDIDATES = 512,
       BLUEKEY_AUTOFILL_PAGE_ROWS = 2, BLUEKEY_AUTOFILL_PREVIEW_BYTES = 512 };

typedef enum {
    BLUEKEY_AUTOFILL_SOURCE_INVALID, BLUEKEY_AUTOFILL_WEB, BLUEKEY_AUTOFILL_DOMAIN, BLUEKEY_AUTOFILL_ANDROID, BLUEKEY_AUTOFILL_IOS
} bluekey_autofill_source;
typedef struct {
    uint8_t nonce[BLUEKEY_AUTOFILL_QUERY_BYTES], source_hash[32];
    bluekey_login_target site;
    uint32_t owner;
    bool starts_query;
} bluekey_autofill_request;
typedef struct bluekey_autofill_choice {
    uint8_t query[BLUEKEY_AUTOFILL_QUERY_BYTES], source_hash[32];
    vault_entry_id id;
    uint32_t epoch, revision;
    uint16_t ordinal;
} bluekey_autofill_choice;

typedef struct {
    bluekey_autofill_choice selection;
    uint8_t title[BLUEKEY_AUTOFILL_PREVIEW_BYTES], username[BLUEKEY_AUTOFILL_PREVIEW_BYTES];
    uint16_t title_length, username_length;
} bluekey_autofill_candidate;
typedef struct {
    bluekey_autofill_candidate rows[BLUEKEY_AUTOFILL_PAGE_ROWS];
    unsigned count;
    bool more;
} bluekey_autofill_page;
typedef struct { vault_text_view username, password; } bluekey_autofill_credential;

bluekey_result bluekey_autofill_client_register(const uint8_t peer[7], const uint8_t public_key[65]);
bluekey_result bluekey_autofill_forget_clients(void);

/* owner is the authenticated Autofill grant's connection generation. The
 * auth layer validates session, grant and selection handle at the boundary. */
void bluekey_autofill_clear(void);
bluekey_result bluekey_autofill_prepare(uint32_t owner, const uint8_t nonce[BLUEKEY_AUTOFILL_QUERY_BYTES],
    bool supplied_source, bluekey_autofill_source source, const char *service, size_t service_length,
    bluekey_autofill_request *out);
bluekey_result bluekey_autofill_page_read(const bluekey_autofill_request *request, bluekey_autofill_page *out);
bluekey_result bluekey_autofill_select(uint32_t owner, const uint8_t nonce[BLUEKEY_AUTOFILL_QUERY_BYTES],
    size_t ordinal, bluekey_autofill_choice *out);
bool bluekey_autofill_claim_release(uint32_t owner, const bluekey_autofill_choice *selection);
bool bluekey_autofill_release_pending(uint32_t owner, const bluekey_autofill_choice *selection);
bluekey_result bluekey_autofill_release(uint32_t owner, const bluekey_autofill_choice *selection,
    vault_item_buffer workspace, bluekey_autofill_credential *out);
