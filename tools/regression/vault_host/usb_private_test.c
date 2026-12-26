#include "protocol/usb_private.h"
#include "protocol/private_dispatch.h"
#include "protocol/private_record.h"
#include "protocol/private_confirmation.h"
#include "auth/usb_fido_access.h"
#include "hal/platform_runtime.h"
#include <assert.h>
#include <string.h>

static ctap_pin_cache grant;
static int64_t deadline;
static unsigned generation, disconnected, processed;
static bool login;
static uint8_t response[64];

bool platform_link_active(void) { return true; }
bool steadkey_device_reset_pending(void) { return false; }
ctap_ui usb_web_context(const uint8_t peer[CTAP_PEER_ID_SIZE], uint16_t max_frame,
                        bool (*cancelled)(void *))
{
    return (ctap_ui){.pin_cache = &grant, .management_until = deadline, .max_frame = max_frame,
                     .cancelled = cancelled, .mac_peer_id = peer};
}
void steadkey_private_tick(void) {}
void steadkey_credential_sessions_sync_private(void) {}
bool usb_web_requested(void) { return deadline != 0; }
int64_t usb_web_window_until(void) { return deadline; }
void usb_web_open_window(void) { deadline = platform_time_us() + 60000000; }
void usb_web_close_window(void) { deadline = 0; }
ctap_pin_cache *usb_web_grant(void) { return &grant; }
void usb_web_new_grant(void) { grant.generation = ++generation; }
steadkey_confirmation_kind steadkey_management_confirmation_kind(void) { return STEADKEY_CONFIRMATION_NONE; }
bool steadkey_private_confirmation_take_login(void) { return login; }
uint32_t steadkey_management_owner(void) { return generation; }
bool steadkey_management_session_live(void) { return grant.generation != 0; }

bool web_test_report(const uint8_t *report)
{
    memcpy(response, report, sizeof(response));
    return true;
}

void steadkey_private_disconnect(uint8_t carrier, uint16_t connection, uint32_t owner)
{
    assert(carrier == STEADKEY_PRIVATE_CARRIER_USB && !connection && owner == grant.generation);
    ++disconnected;
}

size_t steadkey_private_dispatch_message(const steadkey_private_link *link, bool encrypted, const char *op,
    const uint8_t *message, size_t length, uint8_t *out, size_t capacity, const ctap_ui *ui)
{
    assert(link->carrier == STEADKEY_PRIVATE_CARRIER_USB && link->generation == grant.generation);
    assert(ui->pin_cache == &grant && ui->max_frame == 63 && ui->management_until == deadline);
    assert(encrypted && !strcmp(op, "echo") && length <= capacity);
    memcpy(out, message, length);
    return length;
}

void steadkey_private_receive(const steadkey_private_link *link, const uint8_t *record, size_t length,
    steadkey_private_dispatch dispatch, steadkey_private_send_record send, void *context)
{
    uint8_t out[64];
    ++processed;
    size_t n = dispatch(context, link, true, "echo", record, length, out, sizeof(out));
    assert(send(context, out, n));
}

void usb_private_test(void)
{
    const int64_t now = platform_time_us();
    const uint8_t open[64] = {1}, close[64] = {2}, frame[64] = {10,1,0,0,0,7,0,1,0,0,42};
    usb_private_report(open);
    usb_private_poll();
    assert(response[0] == 4 && !grant.generation);
    usb_private_report(frame);
    assert(!usb_private_pending());
    usb_web_open_window();
    usb_private_reset(); // The enumeration reset must preserve the physical window.
    assert(usb_private_wanted(now) && !usb_private_wanted(now + 60000000));
    usb_web_open_window();
    usb_private_report(open);
    usb_private_poll();
    assert(response[0] == 3 && grant.generation == 1);
    login = true;
    usb_private_report(frame);
    usb_private_poll();
    assert(processed == 1 && response[0] == 10 && response[1] == 3 && response[10] == 42);
    assert(!deadline && usb_private_wanted(now) && !usb_private_wanted(now + 60000000));
    usb_private_report(close);
    usb_private_poll();
    assert(!usb_private_wanted(now) && !grant.generation && disconnected == 1);
    usb_web_open_window();
    usb_private_report(open);
    usb_private_poll();
    assert(grant.generation == 2);
    usb_private_reset();
    assert(!usb_private_wanted(now) && disconnected == 2);
}
