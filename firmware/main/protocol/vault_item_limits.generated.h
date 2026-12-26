/* Generated from protocol/steadkey-vault-items.json; do not edit. */
#pragma once
#include <stdint.h>
typedef struct { uint8_t kind, mask; const char *name; uint32_t limits[7]; } steadkey_item_field_limit;
static const steadkey_item_field_limit steadkey_item_field_limits[] = {
    {0, 16, "id", {0, 0, 0, 0, 16, 0, 0}},
    {0, 64, "schemaVersion", {0, 0, 0, 0, 0, 0, 1}},
    {0, 12, "revision", {0, 0, 1, 4294967295, 0, 0, 0}},
    {0, 1, "title", {128, 0, 0, 0, 0, 0, 0}},
    {1, 1, "username", {1024, 0, 0, 0, 0, 0, 0}},
    {1, 1, "password", {1024, 0, 0, 0, 0, 0, 0}},
    {1, 2, "targets", {0, 8, 0, 0, 0, 0, 0}},
    {1, 8, "targets.item.kind", {0, 0, 0, 3, 0, 0, 0}},
    {1, 1, "targets.item.reference", {2048, 0, 0, 0, 0, 0, 0}},
    {1, 1, "targets.item.label", {64, 0, 0, 0, 0, 0, 0}},
    {1, 8, "targets.item.mode", {0, 0, 0, 5, 0, 0, 0}},
    {1, 1, "notes", {1024, 0, 0, 0, 0, 0, 0}},
    {1, 2, "tags", {0, 16, 0, 0, 0, 0, 0}},
    {1, 1, "tags.item", {64, 0, 0, 0, 0, 0, 0}},
    {1, 2, "extra", {0, 16, 0, 0, 0, 0, 0}},
    {1, 8, "extra.item.kind", {0, 0, 0, 5, 0, 0, 0}},
    {1, 1, "extra.item.label", {64, 0, 0, 0, 0, 0, 0}},
    {1, 1, "extra.item.value", {1024, 0, 0, 0, 0, 0, 0}},
    {2, 1, "cardholder", {128, 0, 0, 0, 0, 0, 0}},
    {2, 1, "network", {32, 0, 0, 0, 0, 0, 0}},
    {2, 33, "number", {24, 0, 0, 0, 0, 1, 0}},
    {2, 12, "expiry.year", {0, 0, 1000, 9999, 0, 0, 0}},
    {2, 12, "expiry.month", {0, 0, 1, 12, 0, 0, 0}},
    {2, 33, "cvv", {6, 0, 0, 0, 0, 3, 0}},
    {2, 1, "issuer", {128, 0, 0, 0, 0, 0, 0}},
    {2, 1, "notes", {1024, 0, 0, 0, 0, 0, 0}},
    {3, 8, "format", {0, 0, 0, 0, 0, 0, 0}},
    {3, 1, "body", {16384, 0, 0, 0, 0, 0, 0}},
};
