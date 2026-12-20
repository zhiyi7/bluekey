#pragma once
#include <stdbool.h>
#include <stdint.h>

enum { BLUEKEY_AUTOFILL_SELECTION_BYTES = 16, BLUEKEY_AUTOFILL_SELECTION_KEY_BYTES = 32 };
typedef struct {
    uint8_t session[16], grant[16], query[16], id[16], source_hash[32];
    uint64_t epoch;
    uint32_t revision;
    uint16_t ordinal;
} bluekey_autofill_selection;

/* The key is never sent to the client. The caller also verifies the current
 * grant, snapshot, source evidence, and physical confirmation before release. */
bool bluekey_autofill_selection_seal(const uint8_t key[BLUEKEY_AUTOFILL_SELECTION_KEY_BYTES], const bluekey_autofill_selection *binding,
                                 uint8_t out[BLUEKEY_AUTOFILL_SELECTION_BYTES]);
bool bluekey_autofill_selection_verify(const uint8_t key[BLUEKEY_AUTOFILL_SELECTION_KEY_BYTES], const bluekey_autofill_selection *binding,
                                   const uint8_t token[BLUEKEY_AUTOFILL_SELECTION_BYTES]);
