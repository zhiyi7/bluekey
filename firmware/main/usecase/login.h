#pragma once
#include "record/login_record.h"
#include "common/public_suffix.h"

#include <stdint.h>

typedef enum {
    STEADKEY_LOGIN_WEB_DOMAIN_ONLY = 0,
    STEADKEY_LOGIN_WEB_HTTP,
    STEADKEY_LOGIN_WEB_HTTPS,
    STEADKEY_LOGIN_ANDROID_APP,
    STEADKEY_LOGIN_APPLE_APP,
} steadkey_login_target_scheme;

typedef struct {
    steadkey_login_target_scheme scheme;
    uint16_t port;
    uint16_t base_offset; /* UINT16_MAX if the pinned list has no registrable domain. */
    char host[STEADKEY_DNS_MAX + 1];
    uint8_t ip[16];
    uint8_t ip_bytes;
    bool port_explicit;
} steadkey_login_target;

/* Accept unambiguous HTTP(S) authorities, scheme-less web host/authority
 * targets, or a bare DNS name when domain_only is true. */
bool steadkey_login_parse_web_target(const char *value, size_t length, bool domain_only,
                                   steadkey_login_target *out);
/* Accept an Android or Apple app identifier, stripping an optional
 * androidapp:// or iosapp:// prefix. */
bool steadkey_login_parse_app_target(const char *value, size_t length, steadkey_login_target_scheme app_kind,
                                   steadkey_login_target *out);

typedef enum {
    STEADKEY_LOGIN_WEB_NONE = 0,
    STEADKEY_LOGIN_WEB_BASE_DOMAIN,
    STEADKEY_LOGIN_WEB_EXACT_HOST,
} steadkey_login_match_rank;

enum { LOGIN_WORKSPACE_BYTES = 8192 };
steadkey_result steadkey_login_read(const vault_entry_id *id, uint32_t revision, login_item_data *out);
steadkey_result steadkey_login_list(vault_item_cursor *cursor, vault_entry_id *id);
steadkey_result steadkey_login_count(uint32_t *out);
/* Editing requires a matching revision; create may use an original ID only for backup import. */
steadkey_result steadkey_login_save(const vault_entry_id *id, uint32_t revision, const login_item_data *data,
    vault_item_write_result *out);
steadkey_result steadkey_login_remove(const vault_entry_id *id, uint32_t revision, vault_item_write_result *out);

steadkey_result steadkey_login_visit_site(const steadkey_login_target *site, login_item_query_cursor *cursor,
    size_t limit, login_site_visitor visit, void *context);
/* Borrowed view into key; normalized site identifier only, never the raw URL. */
vault_text_view steadkey_login_site_preview(const login_item_data *data, char key[LOGIN_LOOKUP_KEY_BYTES]);
steadkey_login_match_rank steadkey_login_match(const login_item_data *data, const steadkey_login_target *site);
