#include "usecase/login.h"
#include "usecase/item_access.h"

#include <string.h>

enum { MAX_URL_BYTES = 2048 };

static bool ascii_hex(unsigned char c)
{
    return (c >= '0' && c <= '9') || ((c | 32) >= 'a' && (c | 32) <= 'f');
}

static bool prefix(const char *value, size_t size, const char *lower)
{
    size_t count = strlen(lower);
    if (count > size) return false;
    for (size_t i = 0; i < count; i++) {
        unsigned char c = value[i];
        if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
        if (c != (unsigned char)lower[i]) return false;
    }
    return true;
}

/* Adopt one strict canonicalization on the MCU and host. Abbreviated,
 * octal and hexadecimal IPv4 forms are deliberately not accepted. */
static bool parse_ipv4(const char *value, size_t length, uint8_t out[4])
{
    size_t offset = 0;
    for (unsigned part = 0; part < 4; part++) {
        size_t start = offset;
        unsigned number = 0;
        while (offset < length && value[offset] >= '0' && value[offset] <= '9') {
            if (offset - start == 3 || (offset > start && value[start] == '0')) return false;
            number = 10 * number + (unsigned)(value[offset++] - '0');
        }
        if (offset == start || number > 255) return false;
        out[part] = (uint8_t)number;
        if (part != 3 && (offset == length || value[offset++] != '.')) return false;
    }
    return offset == length;
}

static bool parse_ipv6(const char *value, size_t length, uint8_t out[16])
{
    size_t cursor = 0, used = 0, gap = SIZE_MAX;
    if (!length || length > 45) return false;
    if (value[0] == ':') {
        if (length < 2 || value[1] != ':') return false;
        gap = 0;
        cursor = 2;
    }
    while (cursor < length) {
        if (used >= 16) return false;
        size_t start = cursor;
        while (cursor < length && value[cursor] != ':') cursor++;
        size_t width = cursor - start;
        if (!width) return false;
        if (memchr(value + start, '.', width)) {
            if (cursor != length || used > 12 || !parse_ipv4(value + start, width, out + used))
                return false;
            used += 4;
            break;
        }
        if (width > 4) return false;
        unsigned word = 0;
        for (size_t i = start; i < cursor; i++) {
            unsigned char c = value[i];
            if (!ascii_hex(c)) return false;
            word = 16 * word + (c >= '0' && c <= '9' ? c - '0' : (c | 32) - 'a' + 10);
        }
        out[used++] = (uint8_t)(word >> 8);
        out[used++] = (uint8_t)word;
        if (cursor == length) break;
        cursor++;
        if (cursor < length && value[cursor] == ':') {
            if (gap != SIZE_MAX) return false;
            gap = used;
            cursor++;
        } else if (cursor == length) {
            return false;
        }
    }
    if (gap == SIZE_MAX) return used == 16;
    if (used == 16) return false;
    size_t zeros = 16 - used;
    memmove(out + gap + zeros, out + gap, used - gap);
    memset(out + gap, 0, zeros);
    return true;
}

static bool host_parse(const char *value, size_t length, bool ipv6, steadkey_login_target *out)
{
    if (!length || length > STEADKEY_DNS_MAX + 1) return false;
    if (ipv6) {
        if (!parse_ipv6(value, length, out->ip)) return false;
        out->ip_bytes = 16;
        return true;
    }
    if (length < 16 && parse_ipv4(value, length, out->ip)) {
        out->ip_bytes = 4;
        return true;
    }
    if (!steadkey_dns_normalize(value, length, out->host)) return false;
    /* Browsers can interpret a host with a numeric/hexadecimal final label
     * as a noncanonical IPv4 address. Never match it as a DNS hostname. */
    const char *last = strrchr(out->host, '.');
    last = last ? last + 1 : out->host;
    const size_t last_length = strlen(last);
    if (last[strspn(last, "0123456789")] == 0 ||
        (prefix(last, last_length, "0x") &&
         (last_length == 2 || last[2 + strspn(last + 2, "0123456789abcdef")] == 0))) return false;
    char base[STEADKEY_DNS_MAX + 1];
    if (steadkey_registrable_domain(out->host, strlen(out->host), base))
        out->base_offset = (uint16_t)(strlen(out->host) - strlen(base));
    return true;
}

static bool parse(const char *value, size_t length, bool domain_only,
                            steadkey_login_target *out)
{
    if (!value || !length || length > MAX_URL_BYTES) return false;
    for (size_t i = 0; i < length; i++) {
        unsigned char c = value[i];
        if (c <= 0x20 || c == 0x7f || c == '\\') return false;
        if (c == '%' && (length - i < 3 || !ascii_hex(value[i + 1]) || !ascii_hex(value[i + 2])))
            return false;
    }

    if (domain_only) return host_parse(value, length, false, out) && !out->ip_bytes;
    size_t start;
    if (prefix(value, length, "https://")) {
        out->scheme = STEADKEY_LOGIN_WEB_HTTPS;
        out->port = 443;
        start = 8;
    } else if (prefix(value, length, "http://")) {
        out->scheme = STEADKEY_LOGIN_WEB_HTTP;
        out->port = 80;
        start = 7;
    } else {
        for (size_t i = 0; i + 2 < length; i++) {
            if (value[i] == '/' || value[i] == '?' || value[i] == '#') break;
            if (value[i] == ':' && value[i + 1] == '/' && value[i + 2] == '/') return false;
        }
        out->scheme = STEADKEY_LOGIN_WEB_DOMAIN_ONLY;
        out->port = 0;
        start = 0;
    }

    size_t end = start;
    while (end < length && value[end] != '/' && value[end] != '?' && value[end] != '#') ++end;
    if (end == start) return false;
    bool ipv6 = value[start] == '[';
    size_t host_start = start + ipv6, host_end = host_start;
    while (host_end < end && value[host_end] != (ipv6 ? ']' : ':')) ++host_end;
    if (ipv6 && host_end == end) return false;
    if (!host_parse(value + host_start, host_end - host_start, ipv6, out)) return false;
    size_t tail = host_end + ipv6;
    if (tail == end) return true;
    if (value[tail++] != ':' || tail == end || end - tail > 5) return false;
    uint32_t port = 0;
    for (; tail < end; tail++) {
        const unsigned char digit = value[tail];
        if (digit < '0' || digit > '9') return false;
        port = 10 * port + (digit - '0');
    }
    if (!port || port > UINT16_MAX) return false;
    out->port = (uint16_t)port;
    out->port_explicit = true;
    return true;
}

bool steadkey_login_parse_web_target(const char *value, size_t length, bool domain_only,
                            steadkey_login_target *out)
{
    if (!out) return false;
    *out = (steadkey_login_target){.base_offset = UINT16_MAX};
    if (parse(value, length, domain_only, out)) return true;
    *out = (steadkey_login_target){.base_offset = UINT16_MAX};
    return false;
}

static bool app_char(unsigned char c)
{
    return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') ||
           (c >= 'a' && c <= 'z') || c == '-' || c == '_';
}

bool steadkey_login_parse_app_target(const char *value, size_t length, steadkey_login_target_scheme app_kind,
                            steadkey_login_target *out)
{
    if (!out) return false;
    *out = (steadkey_login_target){.base_offset = UINT16_MAX};
    if (!value || !length || length > MAX_URL_BYTES ||
        (app_kind != STEADKEY_LOGIN_ANDROID_APP && app_kind != STEADKEY_LOGIN_APPLE_APP)) return false;
    if (app_kind == STEADKEY_LOGIN_ANDROID_APP && prefix(value, length, "androidapp://")) {
        value += 13;
        length -= 13;
    } else if (app_kind == STEADKEY_LOGIN_APPLE_APP && prefix(value, length, "iosapp://")) {
        value += 9;
        length -= 9;
    }
    if (!length || length > STEADKEY_DNS_MAX) return false;
    size_t parts = 1, part_length = 0;
    for (size_t i = 0; i < length; i++) {
        unsigned char c = (unsigned char)value[i];
        if (c == '.') {
            if (!part_length) return false;
            part_length = 0;
            parts++;
            continue;
        }
        if (!app_char(c)) return false;
        part_length++;
    }
    if (!part_length || parts < 2) return false;
    memcpy(out->host, value, length);
    out->host[length] = '\0';
    out->scheme = app_kind;
    return true;
}

static bool is_app_scheme(steadkey_login_target_scheme scheme)
{
    return scheme == STEADKEY_LOGIN_ANDROID_APP || scheme == STEADKEY_LOGIN_APPLE_APP;
}

static uint16_t effective_custom_port(const steadkey_login_target *target)
{
    if (target->port == 80 || target->port == 443) return 0;
    return target->port;
}

static steadkey_login_match_rank target_match(const steadkey_login_target *saved,
                                             const steadkey_login_target *current)
{
    if (!saved || !current) return STEADKEY_LOGIN_WEB_NONE;
    if (is_app_scheme(saved->scheme) || is_app_scheme(current->scheme)) {
        return saved->scheme == current->scheme && saved->host[0] && strcmp(saved->host, current->host) == 0
            ? STEADKEY_LOGIN_WEB_EXACT_HOST : STEADKEY_LOGIN_WEB_NONE;
    }
    if (effective_custom_port(saved) != effective_custom_port(current)) return STEADKEY_LOGIN_WEB_NONE;
    if (saved->ip_bytes || current->ip_bytes) {
        return saved->ip_bytes == current->ip_bytes &&
               memcmp(saved->ip, current->ip, saved->ip_bytes) == 0
            ? STEADKEY_LOGIN_WEB_EXACT_HOST : STEADKEY_LOGIN_WEB_NONE;
    }
    if (!saved->host[0] || !current->host[0]) return STEADKEY_LOGIN_WEB_NONE;
    if (strcmp(saved->host, current->host) == 0) return STEADKEY_LOGIN_WEB_EXACT_HOST;
    if (saved->base_offset >= sizeof(saved->host) || current->base_offset >= sizeof(current->host) ||
        strcmp(saved->host + saved->base_offset, current->host + current->base_offset))
        return STEADKEY_LOGIN_WEB_NONE;
    return STEADKEY_LOGIN_WEB_BASE_DOMAIN;
}

static bool target_denies(const steadkey_login_target *rule, const steadkey_login_target *current)
{
    if (!rule || !current) return false;
    if (is_app_scheme(rule->scheme) || is_app_scheme(current->scheme)) {
        return rule->scheme == current->scheme && rule->host[0] && !strcmp(rule->host, current->host);
    }
    if (rule->ip_bytes != current->ip_bytes) return false;
    if (rule->port_explicit && effective_custom_port(rule) != effective_custom_port(current)) return false;
    if (rule->ip_bytes) return !memcmp(rule->ip, current->ip, rule->ip_bytes);
    return rule->host[0] && !strcmp(rule->host, current->host);
}

static const char *lookup_site(const steadkey_login_target *site, login_target_kind *kind, char ip[34])
{
    if (site->scheme == STEADKEY_LOGIN_ANDROID_APP) *kind = LOGIN_TARGET_ANDROID;
    else if (site->scheme == STEADKEY_LOGIN_APPLE_APP) *kind = LOGIN_TARGET_IOS;
    else *kind = LOGIN_TARGET_WEB;
    if (*kind == LOGIN_TARGET_WEB && site->ip_bytes) {
        static const char hex[] = "0123456789abcdef";
        ip[0] = '_';
        for (size_t i = 0; i < site->ip_bytes; ++i) {
            ip[1 + i * 2] = hex[site->ip[i] >> 4];
            ip[2 + i * 2] = hex[site->ip[i] & 15];
        }
        ip[1 + site->ip_bytes * 2] = 0;
        return ip;
    }
    return *kind == LOGIN_TARGET_WEB && site->base_offset < sizeof(site->host) ?
        site->host + site->base_offset : site->host;
}

static bool prefix_ascii(vault_text_view view, const char *prefix)
{
    if (view.length < strlen(prefix)) return false;
    for (size_t n = 0; prefix[n]; ++n) {
        unsigned ch = view.bytes[n];
        if (ch >= 'A' && ch <= 'Z') ch += 'a' - 'A';
        if (ch != (unsigned char)prefix[n]) return false;
    }
    return true;
}

static bool parse_target(const login_item_target *target, steadkey_login_target *site)
{
    const char *p = (const char *)target->reference.bytes;
    const size_t n = target->reference.length;
    if (target->kind == LOGIN_TARGET_ANDROID ||
        (target->kind == LOGIN_TARGET_WEB && prefix_ascii(target->reference, "androidapp://")))
        return steadkey_login_parse_app_target(p, n, STEADKEY_LOGIN_ANDROID_APP, site);
    if (target->kind == LOGIN_TARGET_IOS ||
        (target->kind == LOGIN_TARGET_WEB && prefix_ascii(target->reference, "iosapp://")))
        return steadkey_login_parse_app_target(p, n, STEADKEY_LOGIN_APPLE_APP, site);
    return target->kind == LOGIN_TARGET_WEB && steadkey_login_parse_web_target(p, n, false, site);
}

steadkey_login_match_rank steadkey_login_match(const login_item_data *data, const steadkey_login_target *site)
{
    steadkey_login_match_rank best = STEADKEY_LOGIN_WEB_NONE;
    for (size_t i = 0; i < data->target_count; ++i) {
        const login_item_target *target = &data->targets[i];
        steadkey_login_target parsed;
        if (target->kind == LOGIN_TARGET_LINK_ONLY) continue;
        if (!parse_target(target, &parsed)) {
            if (target->mode == LOGIN_MATCH_NEVER_FILL &&
                ((target->kind == LOGIN_TARGET_WEB && site->scheme <= STEADKEY_LOGIN_WEB_HTTPS) ||
                (target->kind == LOGIN_TARGET_ANDROID && site->scheme == STEADKEY_LOGIN_ANDROID_APP) ||
                (target->kind == LOGIN_TARGET_IOS && site->scheme == STEADKEY_LOGIN_APPLE_APP))) return STEADKEY_LOGIN_WEB_NONE;
            continue;
        }
        if (target->mode == LOGIN_MATCH_NEVER_FILL) {
            if (target_denies(&parsed, site)) return STEADKEY_LOGIN_WEB_NONE;
            continue;
        }
        const bool app = parsed.scheme == STEADKEY_LOGIN_ANDROID_APP || parsed.scheme == STEADKEY_LOGIN_APPLE_APP;
        if (target->mode != LOGIN_MATCH_BASE_DOMAIN && target->mode != LOGIN_MATCH_HOST &&
            !(app && target->mode == LOGIN_MATCH_EXACT_APP)) continue;
        const steadkey_login_match_rank rank = target_match(&parsed, site);
        if (target->mode == LOGIN_MATCH_HOST && rank != STEADKEY_LOGIN_WEB_EXACT_HOST) continue;
        if (rank > best) best = rank;
    }
    return best;
}

static size_t derive_target_key(const login_item_target *target, login_target_kind *kind,
    char key[LOGIN_LOOKUP_KEY_BYTES])
{
    steadkey_login_target parsed;
    if (target->mode == LOGIN_MATCH_NEVER_FILL || !parse_target(target, &parsed)) return 0;
    char ip[34];
    const char *text = lookup_site(&parsed, kind, ip);
    const size_t n = strlen(text);
    memcpy(key, text, n);
    return n;
}

vault_text_view steadkey_login_site_preview(const login_item_data *data, char key[LOGIN_LOOKUP_KEY_BYTES])
{
    for (size_t i = 0; i < data->target_count; ++i) {
        login_target_kind kind;
        const size_t n = derive_target_key(&data->targets[i], &kind, key);
        if (n) return (vault_text_view){(const uint8_t *)key, n};
    }
    return (vault_text_view){0};
}

steadkey_result steadkey_login_visit_site(const steadkey_login_target *site, login_item_query_cursor *cursor,
    size_t limit, login_site_visitor visit, void *context)
{
    login_item_target target = {0};
    char ip[34];
    const char *text = lookup_site(site, &target.kind, ip);
    target.lookup_key = (vault_text_view){(const uint8_t *)text, strlen(text)};
    record_banked_access access = {0};
    steadkey_result rc = steadkey_item_access_open(RECORD_BANK_LOGIN, &access);
    if (rc == STEADKEY_OK) rc = login_visit_site(&access.records, &target, derive_target_key, cursor, limit, visit, context);
    record_banked_access_close(&access);
    return rc;
}

steadkey_result steadkey_login_read(const vault_entry_id *id, uint32_t revision, login_item_data *out)
{
    record_banked_access access = {0};
    steadkey_result rc = steadkey_item_access_open(RECORD_BANK_LOGIN, &access);
    if (rc == STEADKEY_OK) {
        rc = login_find_unique(&access.records, id, revision, out);
    }
    record_banked_access_close(&access);
    return rc;
}

steadkey_result steadkey_login_list(vault_item_cursor *cursor, vault_entry_id *id)
{
    record_banked_access access = {0};
    steadkey_result rc = steadkey_item_access_open(RECORD_BANK_LOGIN, &access);
    if (rc == STEADKEY_OK) {
        rc = login_find_many(&access.records, cursor, id);
    }
    record_banked_access_close(&access);
    return rc;
}

steadkey_result steadkey_login_count(uint32_t *out)
{
    record_banked_access access = {0};
    steadkey_result rc = steadkey_item_access_open(RECORD_BANK_LOGIN, &access);
    if (rc == STEADKEY_OK) {
        rc = record_banked_count(RECORD_BANK_LOGIN, access.records.area, out);
    }
    record_banked_access_close(&access);
    return rc;
}

steadkey_result steadkey_login_save(const vault_entry_id *id, uint32_t revision, const login_item_data *data,
    vault_item_write_result *out)
{
    if (!data || !data->password.bytes || data->target_count > 8 || data->extra_count > 16 || data->tag_count > 16)
        return STEADKEY_ERR_INVALID_ARGUMENT;
    const vault_item_write_request request = {.expected_revision = revision};
    record_banked_access access = {0};
    steadkey_result rc = steadkey_item_access_open(RECORD_BANK_LOGIN, &access);
    if (rc == STEADKEY_OK) {
        rc = revision ? login_update(&access.records, id, data, &request, derive_target_key, out) :
        login_create(&access.records, id, data, derive_target_key, out);
        if (rc == STEADKEY_OK) steadkey_item_catalog_changed();
    }
    record_banked_access_close(&access);
    return rc;
}

steadkey_result steadkey_login_remove(const vault_entry_id *id, uint32_t revision, vault_item_write_result *out)
{
    const vault_item_write_request request = {.expected_revision = revision};
    record_banked_access access = {0};
    steadkey_result rc = steadkey_item_access_open(RECORD_BANK_LOGIN, &access);
    if (rc == STEADKEY_OK) {
        rc = login_delete(&access.records, id, &request, derive_target_key, out);
        if (rc == STEADKEY_OK) steadkey_item_catalog_changed();
    }
    record_banked_access_close(&access);
    return rc;
}
