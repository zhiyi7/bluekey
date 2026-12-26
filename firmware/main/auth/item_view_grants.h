#pragma once

#include <stdbool.h>
#include <stdint.h>

enum { STEADKEY_ITEM_VIEW_KIND_MIN = 1, STEADKEY_ITEM_VIEW_KIND_MAX = 3,
       STEADKEY_ITEM_VIEW_TOKEN_BYTES = 16 };

typedef struct {
    uint8_t tokens[STEADKEY_ITEM_VIEW_KIND_MAX][STEADKEY_ITEM_VIEW_TOKEN_BYTES];
    uint8_t valid_mask;
} steadkey_item_view_grant_set;

void steadkey_item_view_clear_all(steadkey_item_view_grant_set *grants);
void steadkey_item_view_clear_kind(steadkey_item_view_grant_set *grants, uint8_t kind);
bool steadkey_item_view_set(steadkey_item_view_grant_set *grants, uint8_t kind,
                           const uint8_t token[STEADKEY_ITEM_VIEW_TOKEN_BYTES]);
bool steadkey_item_view_issue(steadkey_item_view_grant_set *grants, uint8_t kind,
                            uint8_t token[STEADKEY_ITEM_VIEW_TOKEN_BYTES]);
bool steadkey_item_view_authorized(const steadkey_item_view_grant_set *grants, uint8_t kind,
                                  const uint8_t token[STEADKEY_ITEM_VIEW_TOKEN_BYTES]);
