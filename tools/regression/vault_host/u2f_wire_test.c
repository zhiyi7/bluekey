#include "auth/u2f_presence.h"
#include "protocol/u2f_wire.h"
#include "hal/crypto.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

/* This fixture validates binding and expiry, not SHA-256 itself. */
steadkey_result steadkey_sha256(const uint8_t *input, size_t length, uint8_t output[32])
{
    memset(output, 0, 32);
    for (size_t i = 0; i < length; ++i) output[i % 32] ^= input[i];
    return STEADKEY_OK;
}

void mbedtls_platform_zeroize(void *input, size_t length)
{
    volatile uint8_t *data = input;
    while (length--) *data++ = 0;
}

int main(void)
{
    smartcard_apdu parsed;
    steadkey_u2f_credential_request credential;
    uint8_t reply[8];
    const uint8_t extended_version[] = {0, 3, 0, 0, 0, 0, 0, 0, 0};
    assert(steadkey_u2f_parse(extended_version, sizeof(extended_version), &parsed) == 0x9000);
    assert(parsed.command == STEADKEY_U2F_VERSION && parsed.le == 65536 && !parsed.length);
    assert(steadkey_u2f_write_version(&parsed, reply, sizeof(reply)) == 8);
    assert(!memcmp(reply, "U2F_V2\x90\x00", 8));
    const uint8_t bad_class[] = {1, 3, 0, 0};
    assert(steadkey_u2f_parse(bad_class, sizeof(bad_class), &parsed) == 0x6e00);
    assert(steadkey_u2f_parse(bad_class, 3, &parsed) == 0x6700);

    uint8_t request[7 + 65 + STEADKEY_U2F_HANDLE_BYTES] = {0, 2, 3, 0, 0, 0, 125};
    request[7] = 11; request[7 + 32] = 12; request[7 + 64] = STEADKEY_U2F_HANDLE_BYTES;
    assert(steadkey_u2f_parse(request, sizeof(request), &parsed) == 0x9000);
    assert(steadkey_u2f_decode_credential(&parsed, &credential) == 0x9000);
    assert(credential.mode == STEADKEY_U2F_WITH_TOUCH && credential.challenge[0] == 11 &&
           credential.application[0] == 12 && credential.handle == request + 7 + 65);
    assert(steadkey_u2f_parse(request, sizeof(request) - 1, &parsed) == 0x6700);
    assert(steadkey_u2f_parse(request, sizeof(request), &parsed) == 0x9000);
    uint8_t original[32], changed[32];
    assert(steadkey_u2f_request_binding(&parsed, original));
    parsed.p1 = 7;
    assert(steadkey_u2f_decode_credential(&parsed, &credential) == 0x9000 && credential.mode == STEADKEY_U2F_CHECK);
    assert(steadkey_u2f_request_binding(&parsed, changed) && memcmp(changed, original, 32));

    steadkey_u2f_presence_reset();
    assert(!steadkey_u2f_presence_take_or_wait(1, original, 100));
    assert(!steadkey_u2f_presence_take_or_wait(1, original, 120));
    assert(steadkey_u2f_presence_waiting_for(1, original, 120));
    assert(!steadkey_u2f_presence_take_or_wait(2, original, 121));
    assert(!steadkey_u2f_presence_waiting_for(2, original, 121));
    assert(steadkey_u2f_presence_note_touch(130, 110)); /* retry didn't move the original start */
    assert(!steadkey_u2f_presence_take_or_wait(2, original, 140));
    assert(steadkey_u2f_presence_take_or_wait(1, original, 150));
    assert(!steadkey_u2f_presence_take_or_wait(1, original, 160));

    assert(steadkey_u2f_presence_note_touch(170, 161));
    assert(!steadkey_u2f_presence_take_or_wait(1, changed, 180)); /* original grant cannot change request */
    assert(!steadkey_u2f_presence_take_or_wait(1, original, 190));
    steadkey_u2f_presence_cancel_channel(1);
    assert(!steadkey_u2f_presence_note_touch(210, 200));

    assert(!steadkey_u2f_presence_take_or_wait(1, original, 1000));
    assert(!steadkey_u2f_presence_note_touch(1001000, 1001));
    assert(!steadkey_u2f_presence_take_or_wait(1, original, 2000000));
    assert(steadkey_u2f_presence_note_touch(2000010, 2000001));
    assert(!steadkey_u2f_presence_take_or_wait(1, original, 4000010));

    puts("PASS U2F APDU shape, request binding, channel ownership and one-shot physical presence");
    return 0;
}

int64_t platform_time_us(void) { return 0; }
