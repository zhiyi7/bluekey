#include "common/public_suffix.h"
#include "usecase/login.h"
#include <assert.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void test(const char *host, const char *expected)
{
    char output[BLUEKEY_DNS_MAX + 1];
    bool success = bluekey_registrable_domain(host, strlen(host), output);
    if (success != (expected != NULL) || (success && strcmp(output, expected))) {
        fprintf(stderr, "FAIL domain lookup for %s\n", host);
        exit(1);
    }
}

static login_item_target saved_target(login_target_kind kind, login_match_mode mode, const char *text)
{
    return (login_item_target){.kind = kind, .mode = mode,
                               .reference = {(const uint8_t *)text, strlen(text)}};
}

static bluekey_login_match_rank match_saved(login_target_kind kind, const char *saved, const bluekey_login_target *current)
{
    login_item_data login = {.target_count = 1, .targets = {saved_target(kind, LOGIN_MATCH_BASE_DOMAIN, saved)}};
    return bluekey_login_match(&login, current);
}

static void match(const char *saved, const char *current, bool domain_only, bluekey_login_match_rank rank)
{
    bluekey_login_target a, b;
    if (!bluekey_login_parse_web_target(saved, strlen(saved), false, &a)) { fprintf(stderr, "invalid saved URL: %s\n", saved); exit(1); }
    assert(bluekey_login_parse_web_target(current, strlen(current), domain_only, &b));
    assert(match_saved(LOGIN_TARGET_WEB, saved, &b) == rank);

}

static void invalid(const char *url)
{
    bluekey_login_target result;
    assert(!bluekey_login_parse_web_target(url, strlen(url), false, &result));
}

static void deny(const char *rule, const char *current, bool domain_only, bool expected)
{
    bluekey_login_target a, b;
    assert(bluekey_login_parse_web_target(rule, strlen(rule), false, &a));
    assert(bluekey_login_parse_web_target(current, strlen(current), domain_only, &b));
    login_item_data login = {.target_count = 2, .targets = {
        saved_target(LOGIN_TARGET_WEB, LOGIN_MATCH_NEVER_FILL, rule),
        saved_target(LOGIN_TARGET_WEB, LOGIN_MATCH_BASE_DOMAIN, current),
    }};
    assert(bluekey_login_match(&login, &b) == (expected ? BLUEKEY_LOGIN_WEB_NONE : BLUEKEY_LOGIN_WEB_EXACT_HOST));
}

int main(void)
{
    test("login.Example.COM.", "example.com");
    test("www.example.co.uk", "example.co.uk");
    test("co.uk", NULL);
    test("alice.github.io", "alice.github.io");
    test("bob.github.io", "bob.github.io");
    test("myapp.appspot.com", "myapp.appspot.com");
    test("github.io", NULL);
    /* A rule can be a prefix of another, but a partial edge is never a rule. */
    test("shop.example.com.au", "example.com.au");
    test("shop.azurewebsites.net", "shop.azurewebsites.net");
    test("shop.azurewebsite.net", "azurewebsite.net");
    test("shop.azurewebsites", NULL);
    test("shop.city.kawasaki.jp", "city.kawasaki.jp");
    test("shop.town.kawasaki.jp", "shop.town.kawasaki.jp");
    test("foo.ck", NULL);
    test("a.foo.ck", "a.foo.ck");
    test("a.www.ck", "www.ck");
    test("www.ck", "www.ck");
    test("www.xn--p1ai", "www.xn--p1ai");
    test("intranet.test", NULL);
    test("127.0.0.1", NULL);
    test("a..example.com", NULL);
    test("-bad.example.com", NULL);
    test("example.com..", NULL);
    test("user@example.com", NULL);
    test("https://example.com", NULL);
    test("example.com:443", NULL);
    match("HTTPS://Login.Example.COM.:443/login", "https://login.example.com/", false, BLUEKEY_LOGIN_WEB_EXACT_HOST);
    match("login.example.com", "https://login.example.com/", false, BLUEKEY_LOGIN_WEB_EXACT_HOST);
    match("login.example.com", "http://login.example.com/", false, BLUEKEY_LOGIN_WEB_EXACT_HOST);
    match("login.example.com", "https://shop.example.com/", false, BLUEKEY_LOGIN_WEB_BASE_DOMAIN);
    match("login.example.com:8443", "https://login.example.com:8443/", false, BLUEKEY_LOGIN_WEB_EXACT_HOST);
    match("https://login.example.co.uk", "https://shop.example.co.uk/new?q=hello%20there", false, BLUEKEY_LOGIN_WEB_BASE_DOMAIN);
    match("https://example.com", "https://example.com.example.net/path", false, BLUEKEY_LOGIN_WEB_NONE);
    match("https://alice.github.io", "https://bob.github.io", false, BLUEKEY_LOGIN_WEB_NONE);
    match("https://login.example.com", "shop.example.com", true, BLUEKEY_LOGIN_WEB_BASE_DOMAIN);
    match("http://login.example.com", "shop.example.com", true, BLUEKEY_LOGIN_WEB_BASE_DOMAIN);
    match("https://login.example.com:8443", "login.example.com", true, BLUEKEY_LOGIN_WEB_NONE);
    match("https://login.example.com:8443", "https://shop.example.com:8443", false, BLUEKEY_LOGIN_WEB_BASE_DOMAIN);
    match("https://login.example.com:8443", "https://login.example.com:8444", false, BLUEKEY_LOGIN_WEB_NONE);
    match("https://login.example.com", "http://login.example.com", false, BLUEKEY_LOGIN_WEB_EXACT_HOST);
    match("http://login.example.com", "https://login.example.com", false, BLUEKEY_LOGIN_WEB_EXACT_HOST);
    match("https://localhost", "https://localhost", false, BLUEKEY_LOGIN_WEB_EXACT_HOST);
    match("https://localhost", "http://localhost", false, BLUEKEY_LOGIN_WEB_EXACT_HOST);
    match("localhost", "http://localhost", false, BLUEKEY_LOGIN_WEB_EXACT_HOST);
    match("https://localhost", "https://localhost:8443", false, BLUEKEY_LOGIN_WEB_NONE);
    match("https://a.internal", "https://b.internal", false, BLUEKEY_LOGIN_WEB_NONE);
    match("https://127.0.0.1", "https://127.0.0.1", false, BLUEKEY_LOGIN_WEB_EXACT_HOST);
    match("127.0.0.1", "http://127.0.0.1", false, BLUEKEY_LOGIN_WEB_EXACT_HOST);
    match("https://[::1]:8443", "https://[0:0:0:0:0:0:0:1]:8443", false, BLUEKEY_LOGIN_WEB_EXACT_HOST);
    match("[::1]:8443", "http://[0:0:0:0:0:0:0:1]:8443", false, BLUEKEY_LOGIN_WEB_EXACT_HOST);
    match("https://[::1]:8443", "https://[::1]:443", false, BLUEKEY_LOGIN_WEB_NONE);
    invalid("ftp://example.com/");
    invalid("androidapp://com.example.app");
    invalid("iosapp://com.example.app");
    {
        bluekey_login_target android_a, android_b, ios_a, ios_b, web_a;
        assert(bluekey_login_parse_app_target("androidapp://com.example.my_app", 31, BLUEKEY_LOGIN_ANDROID_APP, &android_a));
        assert(bluekey_login_parse_app_target("com.example.my_app", 18, BLUEKEY_LOGIN_ANDROID_APP, &android_b));
        assert(bluekey_login_parse_app_target("iosapp://TEAM123.com.example.App", 32, BLUEKEY_LOGIN_APPLE_APP, &ios_a));
        assert(bluekey_login_parse_app_target("TEAM123.com.example.App", 23, BLUEKEY_LOGIN_APPLE_APP, &ios_b));
        assert(bluekey_login_parse_web_target("com.example.my_app", 18, false, &web_a) == false ||
               match_saved(LOGIN_TARGET_ANDROID, "androidapp://com.example.my_app", &web_a) == BLUEKEY_LOGIN_WEB_NONE);
        assert(match_saved(LOGIN_TARGET_ANDROID, "androidapp://com.example.my_app", &android_b) == BLUEKEY_LOGIN_WEB_EXACT_HOST);
        assert(match_saved(LOGIN_TARGET_IOS, "iosapp://TEAM123.com.example.App", &ios_b) == BLUEKEY_LOGIN_WEB_EXACT_HOST);
        assert(match_saved(LOGIN_TARGET_ANDROID, "androidapp://com.example.my_app", &ios_a) == BLUEKEY_LOGIN_WEB_NONE);
    }
    invalid("https://example.com@local.test/");
    invalid("https://example.com:443@local.test/");
    invalid("https://example.com:/");
    invalid("https://example.com:65536/");
    invalid("https://example.com/path%0");
    invalid("https://example.com/path with spaces");
    invalid("https:///example.com/");
    invalid("https://127.1/");
    invalid("https://0177.0.0.1/");
    invalid("https://[1:2:3:4:5:6:7:8::]/");
    invalid("https://[1::2::3]/");
    invalid("https://[1:2:3:4:5:6:7:8:9]/");
    match("https://[::ffff:192.0.2.1]", "https://[0:0:0:0:0:ffff:c000:201]", false, BLUEKEY_LOGIN_WEB_EXACT_HOST);
    invalid("https://0x7f000001/");
    invalid("https://[fe80::1%25en0]/");
    deny("http://login.example.com", "https://login.example.com:8443", false, true);
    deny("https://login.example.com:443", "https://login.example.com:8443", false, false);
    deny("https://login.example.com:443", "login.example.com.", true, true);
    deny("https://login.example.com", "https://shop.example.com", false, false);
    deny("https://[::1]", "https://[0:0:0:0:0:0:0:1]:8443", false, true);
    puts("PASS board Web target comparison: authority, ports, domain-only, IPv4/IPv6, and tenant isolation");
    puts("PASS pinned ICANN and PRIVATE suffixes, wildcards, exceptions, and strict DNS names");
}
