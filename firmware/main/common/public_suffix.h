#pragma once

#include <stdbool.h>
#include <stddef.h>

enum { STEADKEY_DNS_MAX = 253 };

/* The URL parser supplies a DNS hostname in ASCII/IDNA A-label form.
 * Numeric IP literals and unsupported input are handled by the caller;
 * this lookup never widens an unknown suffix to a guessed domain. */
bool steadkey_dns_normalize(const char *input, size_t length,
                                char output[STEADKEY_DNS_MAX + 1]);
bool steadkey_registrable_domain(const char *input, size_t length,
                                     char output[STEADKEY_DNS_MAX + 1]);
