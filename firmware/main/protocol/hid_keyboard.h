#pragma once

#include <stdbool.h>
#include <stdint.h>
#include <string.h>

static inline bool steadkey_ascii_scancode(uint8_t character, uint8_t *scancode)
{
    static const char unshifted[] = "1234567890 -=[]\\;'`,./";
    static const char shifted[] = "!@#$%^&*() _+{}|:\"~<>?";
    static const uint8_t codes[] = {30,31,32,33,34,35,36,37,38,39,44,45,46,47,48,49,51,52,53,54,55,56};
    if (!scancode) return false;
    if (character == '\t') { *scancode = 0x2b; return true; }
    if (character == '\r' || character == '\n') { *scancode = 0x28; return true; }
    if (character >= 'a' && character <= 'z') {
        *scancode = (uint8_t)(4 + character - 'a');
        return true;
    }
    if (character >= 'A' && character <= 'Z') {
        *scancode = (uint8_t)(0x80u | (4 + character - 'A'));
        return true;
    }
    const char *found = strchr(unshifted, character);
    if (found && *found) {
        *scancode = codes[found - unshifted];
        return true;
    }
    found = strchr(shifted, character);
    if (found && *found) {
        *scancode = (uint8_t)(0x80u | codes[found - shifted]);
        return true;
    }
    return false;
}
