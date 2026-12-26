#include "u2f_presence.h"
#include "input/local_buttons.h"
#include "hal/platform_runtime.h"
#include "mbedtls/platform_util.h"
#include <string.h>

/* One serialized USB worker owns the active request and approved retry. */
typedef struct {
    bool active;
    uint32_t cid;
    int64_t at, started;
    uint8_t digest[32];
} u2f_touch_slot;

static u2f_touch_slot touch_pending;
static u2f_touch_slot touch_granted;

static void clear_pending(int64_t at)
{
    if (touch_pending.active)
        local_buttons_post_end(LOCAL_BUTTONS_USB_PRESENCE, touch_pending.started, at);
    mbedtls_platform_zeroize(&touch_pending, sizeof(touch_pending));
}

bool steadkey_u2f_presence_waiting(int64_t now)
{
    if (!touch_pending.active) return false;
    if ((now - touch_pending.at) >= INT64_C(1000000)) {
        clear_pending(touch_pending.at + INT64_C(1000000));
        return false;
    }
    return true;
}

int64_t steadkey_u2f_presence_started(int64_t now)
{
    return steadkey_u2f_presence_waiting(now) ? touch_pending.started : 0;
}

bool steadkey_u2f_presence_note_touch(int64_t now, int64_t press_started)
{
    if (!steadkey_u2f_presence_waiting(now) || press_started <= touch_pending.started)
        return false;
    touch_granted = touch_pending;
    touch_granted.active = true;
    touch_granted.at = now;
    clear_pending(now);
    return true;
}

void steadkey_u2f_presence_cancel_channel(uint32_t cid)
{
    if (touch_pending.active && touch_pending.cid == cid) {
        clear_pending(platform_time_us());
    }
    if (touch_granted.active && touch_granted.cid == cid) {
        mbedtls_platform_zeroize(&touch_granted, sizeof(touch_granted));
    }
}

void steadkey_u2f_presence_reset(void)
{
    clear_pending(platform_time_us());
    mbedtls_platform_zeroize(&touch_granted, sizeof(touch_granted));
}

bool steadkey_u2f_presence_waiting_for(uint32_t cid, const uint8_t digest[32], int64_t now)
{
    return steadkey_u2f_presence_waiting(now) && touch_pending.cid == cid &&
           !memcmp(touch_pending.digest, digest, sizeof(touch_pending.digest));
}

bool steadkey_u2f_presence_take_or_wait(uint32_t cid, const uint8_t digest[32], int64_t now)
{
    if (touch_granted.active && (now - touch_granted.at) >= INT64_C(2000000)) {
        mbedtls_platform_zeroize(&touch_granted, sizeof(touch_granted));
    }
    if (touch_granted.active && touch_granted.cid == cid &&
        !memcmp(touch_granted.digest, digest, sizeof(touch_granted.digest))) {
        mbedtls_platform_zeroize(&touch_granted, sizeof(touch_granted));
        clear_pending(platform_time_us());
        return true;
    }
    if (touch_granted.active && touch_granted.cid == cid) {
        mbedtls_platform_zeroize(&touch_granted, sizeof(touch_granted));
    }
    /* CTAP1 clients poll by repeating the same request. Refresh its timeout,
     * but keep the original start for that same request and channel only. */
    const bool waiting = steadkey_u2f_presence_waiting(now);
    if (waiting && (touch_pending.cid != cid ||
        memcmp(touch_pending.digest, digest, sizeof(touch_pending.digest)))) return false;
    const int64_t started = waiting ? touch_pending.started : now;
    if (!request_confirmation(LOCAL_BUTTONS_USB_PRESENCE, started, now + INT64_C(1000000))) return false;
    touch_pending.started = started;
    touch_pending.active = true;
    touch_pending.cid = cid;
    touch_pending.at = now;
    memcpy(touch_pending.digest, digest, sizeof(touch_pending.digest));
    return false;
}

