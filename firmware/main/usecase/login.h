#pragma once
#include "record/login_record.h"
#include "common/public_suffix.h"

#include <stdint.h>

typedef enum {
    BLUEKEY_LOGIN_WEB_DOMAIN_ONLY = 0,
    BLUEKEY_LOGIN_WEB_HTTP,
    BLUEKEY_LOGIN_WEB_HTTPS,
    BLUEKEY_LOGIN_ANDROID_APP,
    BLUEKEY_LOGIN_APPLE_APP,
} bluekey_login_target_scheme;

typedef struct {
    bluekey_login_target_scheme scheme;
    uint16_t port;
    uint16_t base_offset; /* UINT16_MAX if the pinned list has no registrable domain. */
    char host[BLUEKEY_DNS_MAX + 1];
    uint8_t ip[16];
    uint8_t ip_bytes;
    bool port_explicit;
} bluekey_login_target;

/* Accept unambiguous HTTP(S) authorities, scheme-less web host/authority
 * targets, or a bare DNS name when domain_only is true. */
bool bluekey_login_parse_web_target(const char *value, size_t length, bool domain_only,
                                   bluekey_login_target *out);
/* Accept an Android or Apple app identifier, stripping an optional
 * androidapp:// or iosapp:// prefix. */
bool bluekey_login_parse_app_target(const char *value, size_t length, bluekey_login_target_scheme app_kind,
                                   bluekey_login_target *out);

typedef enum {
    BLUEKEY_LOGIN_WEB_NONE = 0,
    BLUEKEY_LOGIN_WEB_BASE_DOMAIN,
    BLUEKEY_LOGIN_WEB_EXACT_HOST,
} bluekey_login_match_rank;

enum { LOGIN_WORKSPACE_BYTES = 8192 };
bluekey_result bluekey_login_read(const vault_entry_id *id, uint32_t revision, login_item_data *out);
bluekey_result bluekey_login_list(vault_item_cursor *cursor, vault_entry_id *id);
bluekey_result bluekey_login_count(uint32_t *out);
/* Editing requires a matching revision; create may use an original ID only for backup import. */
bluekey_result bluekey_login_save(const vault_entry_id *id, uint32_t revision, const login_item_data *data,
    vault_item_write_result *out);
bluekey_result bluekey_login_remove(const vault_entry_id *id, uint32_t revision, vault_item_write_result *out);

bluekey_result bluekey_login_visit_site(const bluekey_login_target *site, login_item_query_cursor *cursor,
    size_t limit, login_site_visitor visit, void *context);
/* Borrowed view into key; normalized site identifier only, never the raw URL. */
vault_text_view bluekey_login_site_preview(const login_item_data *data, char key[LOGIN_LOOKUP_KEY_BYTES]);
bluekey_login_match_rank bluekey_login_match(const login_item_data *data, const bluekey_login_target *site);
