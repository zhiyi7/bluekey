#pragma once

#include <stdbool.h>
#include <stdint.h>

enum { BLUEKEY_ITEM_VIEW_KIND_MIN = 1, BLUEKEY_ITEM_VIEW_KIND_MAX = 3,
       BLUEKEY_ITEM_VIEW_TOKEN_BYTES = 16 };

typedef struct {
    uint8_t tokens[BLUEKEY_ITEM_VIEW_KIND_MAX][BLUEKEY_ITEM_VIEW_TOKEN_BYTES];
    uint8_t valid_mask;
} bluekey_item_view_grant_set;

void bluekey_item_view_clear_all(bluekey_item_view_grant_set *grants);
void bluekey_item_view_clear_kind(bluekey_item_view_grant_set *grants, uint8_t kind);
bool bluekey_item_view_set(bluekey_item_view_grant_set *grants, uint8_t kind,
                           const uint8_t token[BLUEKEY_ITEM_VIEW_TOKEN_BYTES]);
bool bluekey_item_view_issue(bluekey_item_view_grant_set *grants, uint8_t kind,
                            uint8_t token[BLUEKEY_ITEM_VIEW_TOKEN_BYTES]);
bool bluekey_item_view_authorized(const bluekey_item_view_grant_set *grants, uint8_t kind,
                                  const uint8_t token[BLUEKEY_ITEM_VIEW_TOKEN_BYTES]);
