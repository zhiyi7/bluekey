#include "protocol/usb_otp.h"
#include "protocol/steadkey_status.h"
#include "protocol/usb_otp_wire.h"
#include "protocol/usb_device.h"
#include "record/record_utils.h"
#include "record/usb_otp_record.h"
#include "usecase/otp_slot.h"
#include "usecase/settings.h"
#include "usecase/shortcut.h"
#include "usecase/item_access.h"
#include "usecase/pin_vault.h"
#include "bootstrap.h"
#include "hal/crypto.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static uint8_t record[160];
static size_t record_length;
static uint8_t reports[16];
static size_t report_count;
static unsigned release_attempts;
static bool release_backpressure, pin_unlocked;
static shortcut_item_data shortcut_record;
static bool shortcut_stored;
static bool fail_write, erase_pending;
static unsigned writes, reads, hmac_calls;
static bool deferred, link_attached = true, apps_loaded;
static uint16_t enabled_apps = 1;
steadkey_settings steadkey_config;
bool usb_platform_defer_feature_reports(void) { return deferred; }
bool usb_platform_attached(void) { return link_attached; }
unsigned usb_platform_reset_epoch(void) { return 1; }
unsigned usb_platform_handled_epoch(void) { return 1; }
bool steadkey_settings_usb_apps_loaded(void) { return apps_loaded; }
uint16_t steadkey_settings_usb_enabled_apps(void) { apps_loaded = true; return enabled_apps; }
uint16_t steadkey_settings_usb_enabled_apps_cached(void) { return enabled_apps; }
static int64_t now;

int mbedtls_ct_memcmp(const void *a, const void *b, size_t n) { return memcmp(a, b, n); }

void mbedtls_platform_zeroize(void *p, size_t n)
{
    for (volatile uint8_t *bytes = p; n; --n) *bytes++ = 0;
}

steadkey_result record_prepare_root_key(steadkey_scope type, const char *label, vault_item_key *out)
{
    assert(type == STEADKEY_SCOPE_USB_OTP && !label);
    memset(out->bytes, 0x15, sizeof(out->bytes));
    return STEADKEY_OK;
}

steadkey_result vault_read_item(const char *path, const vault_item_key *key, uint8_t *out,
    size_t capacity, size_t *length)
{
    assert(!strcmp(path, "state/otp_slots") && key->bytes[0] == 0x15);
    ++reads;
    if (!record_length) return STEADKEY_ERR_VAULT_ITEM_NOT_FOUND;
    if (record_length > capacity) return STEADKEY_ERR_BUFFER_TOO_SMALL;
    *length = record_length;
    memcpy(out, record, *length);
    return STEADKEY_OK;
}

steadkey_result vault_write_item(const char *path, const vault_item_key *key,
    const uint8_t *data, size_t length)
{
    assert(!strcmp(path, "state/otp_slots") && key->bytes[0] == 0x15 && length <= sizeof(record));
    if (fail_write) return STEADKEY_ERR_IO_FAILURE;
    ++writes;
    record_length = length;
    memcpy(record, data, length);
    return STEADKEY_OK;
}

steadkey_result vault_delete_item(const char *path)
{
    assert(!strcmp(path, "state/otp_slots"));
    if (!record_length) return STEADKEY_ERR_VAULT_ITEM_NOT_FOUND;
    memset(record, 0, sizeof(record));
    record_length = 0;
    return STEADKEY_OK;
}

bool steadkey_device_data_erase_pending(void) { return erase_pending; }
int64_t platform_time_us(void) { return now; }
bool usb_bus_mounted(void) { return true; }
bool steadkey_usb_keyboard_send(uint8_t key, bool shift)
{
    assert(!shift && report_count < sizeof(reports));
    if (!key) {
        ++release_attempts;
        if (release_backpressure) return false;
    }
    reports[report_count++] = key;
    return true;
}

/* Keep the actual bootstrap lock/revoke, shortcut, OTP and report handling.
 * Only the PIN and credential Record boundaries and HID sink are fixtures. */
bool pin_vault_is_unlocked(void) { return pin_unlocked; }
void pin_vault_lock(void) { pin_unlocked = false; }
steadkey_result steadkey_item_access_open(record_banked_group group, record_banked_access *out)
{
    assert(group == RECORD_BANK_SHORTCUT);
    if (!pin_unlocked) return STEADKEY_ERR_ACCESS_DENIED;
    *out = (record_banked_access){.records = {.area = 'a'}};
    return STEADKEY_OK;
}
void record_banked_access_close(record_banked_access *access) { memset(access, 0, sizeof(*access)); }
steadkey_result shortcut_find_unique_by_binding(const vault_record_context *storage, uint16_t binding, vault_entry_id *out)
{
    assert(storage->area == 'a');
    if (!shortcut_stored || binding != shortcut_record.binding) return STEADKEY_ERR_RECORD_NOT_FOUND;
    *out = (vault_entry_id){.bytes = {1}};
    return STEADKEY_OK;
}
steadkey_result shortcut_find_unique(const vault_record_context *storage, const vault_entry_id *id, shortcut_item_data *out)
{
    assert(storage->area == 'a' && id->bytes[0] == 1 && shortcut_stored);
    *out = shortcut_record;
    return STEADKEY_OK;
}
steadkey_result shortcut_create(const vault_record_context *storage, const vault_entry_id *id,
    const shortcut_item_data *data, vault_entry_id *saved_id)
{
    assert(storage->area == 'a' && !id && !shortcut_stored);
    shortcut_record = *data;
    shortcut_stored = true;
    *saved_id = (vault_entry_id){.bytes = {1}};
    return STEADKEY_OK;
}
steadkey_result shortcut_update(const vault_record_context *storage, const vault_entry_id *id,
    const shortcut_item_data *data, vault_entry_id *saved_id)
{
    assert(storage->area == 'a' && id->bytes[0] == 1 && shortcut_stored);
    shortcut_record = *data;
    *saved_id = *id;
    return STEADKEY_OK;
}

steadkey_result shortcut_delete(const vault_record_context *storage, const vault_entry_id *id)
{
    assert(storage->area == 'a' && id->bytes[0] == 1 && shortcut_stored);
    shortcut_stored = false;
    shortcut_record = (shortcut_item_data){0};
    return STEADKEY_OK;
}

uint32_t usb_device_serial(void) { return 0x12345678; }
size_t usb_device_get_info(uint8_t output[USB_DEVICE_INFO_BYTES]) { output[0] = 1; return 1; }
uint16_t usb_device_write_config(const uint8_t *data, size_t length)
{ assert(data && length); return STEADKEY_APDU_SW_OK; }

steadkey_result steadkey_hmac(steadkey_hash hash, const uint8_t *key, size_t key_length,
    const uint8_t *input, size_t length, uint8_t *output)
{
    assert(hash == STEADKEY_HASH_SHA1 && key[0] == 0x42 && key[16] == 0x91 && key_length == 20);
    assert(length == 2 && input[0] == 0x37 && input[1] == 0x85);
    ++hmac_calls;
    memset(output, 0x53, 20);
    return STEADKEY_OK;
}

static void dispatch(uint8_t command, uint8_t frame[70])
{
    frame[64] = command;
    uint16_t frame_crc = 0xffff;
    for (unsigned i = 0; i < 64; ++i) {
        frame_crc ^= frame[i];
        for (unsigned bit = 0; bit < 8; ++bit)
            frame_crc = (frame_crc >> 1) ^ ((frame_crc & 1) ? 0x8408 : 0);
    }
    frame[65] = (uint8_t)frame_crc;
    frame[66] = (uint8_t)(frame_crc >> 8);
    for (unsigned i = 0; i < 10; ++i) {
        uint8_t report[8];
        memcpy(report, frame + 7 * i, 7);
        report[7] = 0x80 | i;
        steadkey_usb_otp_feature_set(report, sizeof(report), link_attached, deferred, 1);
    }
}

static void config_crc(uint8_t frame[70])
{
    const uint16_t crc = steadkey_usb_otp_response_checksum(frame, 50);
    frame[50] = crc;
    frame[51] = crc >> 8;
}

static void status(uint8_t sequence, uint8_t flags)
{
    uint8_t report[8];
    assert(steadkey_usb_otp_feature_get(report, sizeof(report), link_attached, false, deferred) == sizeof(report));
    assert(report[4] == sequence && report[5] == flags && report[7] == 0);
}

static void test_shortcut_lock(void)
{
    assert(!pin_vault_is_unlocked());
    pin_unlocked = true; /* Fixture supplies a newly verified PIN. */
    assert(steadkey_shortcut_save(1, (const uint8_t *)"ab", 2) == STEADKEY_OK);
    const uint32_t old = steadkey_shortcut_grant();
    assert(old && steadkey_otp_slot_queue_shortcut_output(1, old, 12));
    usb_otp_poll(100000);
    assert(report_count == 3 && reports[2] == 4 && steadkey_otp_slot_output_busy());

    steadkey_runtime_lock();
    assert(!pin_vault_is_unlocked() && !steadkey_shortcut_valid(old));
    const unsigned attempts = release_attempts;
    release_backpressure = true;
    usb_otp_poll(200000);
    assert(report_count == 3 && release_attempts == attempts + 1 && steadkey_otp_slot_output_busy());
    pin_unlocked = true; /* Reauthentication must not revive the old grant or its text. */
    assert(!steadkey_shortcut_valid(old) && !steadkey_otp_slot_queue_shortcut_output(1, old, 12));
    release_backpressure = false;
    usb_otp_poll(300000);
    assert(!steadkey_otp_slot_output_busy() && !steadkey_otp_slot_queue_shortcut_output(1, old, 12));
    usb_otp_poll(400000);
    assert(report_count == 4 && reports[3] == 0 && release_attempts == attempts + 2);

    const uint32_t renewed = steadkey_shortcut_grant();
    assert(renewed && renewed != old && steadkey_otp_slot_queue_shortcut_output(1, renewed, 12));
    steadkey_runtime_lock(); /* Cancel before the first key: there is nothing to release. */
    usb_otp_poll(500000);
    assert(report_count == 4 && release_attempts == attempts + 2 && !steadkey_otp_slot_output_busy());

    assert(!pin_vault_is_unlocked() && !steadkey_shortcut_grant() && steadkey_otp_slot_queue_output(0));
    usb_otp_poll(600000);
    usb_otp_poll(700000);
    assert(report_count == 6 && reports[4] == 6 && reports[5] == 0 && !steadkey_otp_slot_output_busy());
}

static void reload_slots(void)
{
    erase_pending = true;
    usb_otp_poll(now);
    erase_pending = false;
    assert(!usb_otp_is_loaded());
}

static void test_access_codes(void)
{
    const uint8_t code[6] = {0, 2, 3, 4, 5, 6};
    const uint8_t rotated[6] = {0, 2, 3, 4, 5, 7};
    uint8_t config[70] = {[0] = 6, [47] = 2};
    uint8_t update[70] = {[46] = 0x20};
    uint8_t erase[70] = {0};
    usb_otp_slots_state saved;

    /* Simulate an existing V1 HMAC slot, then protect it through UPDATE. */
    record[0] = 1;
    record_length = 128;
    reload_slots();
    status(9, 1);
    memcpy(update + 38, code, 6);
    config_crc(update);
    dispatch(STEADKEY_USB_OTP_CMD_UPDATE1, update);
    assert(record_length == 140 && record[0] == 2);
    record_length = 128;
    assert(usb_otp_slots_load(&saved) == STEADKEY_ERR_RECORD_FORMAT_INVALID);
    record_length = 140;
    /* Reject a V2 record carrying an access code for an empty slot. */
    record[134] = 1;
    assert(usb_otp_slots_load(&saved) == STEADKEY_ERR_RECORD_FORMAT_INVALID);
    record[134] = 0;
    reload_slots();
    status(10, 1);
    const unsigned before = writes;
    memcpy(config + 38, code, 6);
    config_crc(config);
    memcpy(update + 38, rotated, 6);
    config_crc(update);
    for (unsigned wrong = 0; wrong < 2; ++wrong) {
        if (wrong) {
            memcpy(config + 52, rotated, 6);
            memcpy(update + 52, rotated, 6);
            memcpy(erase + 52, rotated, 6);
        }
        dispatch(STEADKEY_USB_OTP_CMD_CONFIG1, config);
        dispatch(STEADKEY_USB_OTP_CMD_UPDATE1, update);
        dispatch(STEADKEY_USB_OTP_CMD_CONFIG1, erase);
        dispatch(STEADKEY_USB_OTP_CMD_SWAP, erase);
        status(10, 1);
        assert(writes == before);
    }
    uint8_t digest[20];
    const uint8_t challenge[] = {0x37, 0x85};
    assert(steadkey_otp_slot_compute_hmac(0, challenge, sizeof(challenge), digest));
    memcpy(update + 52, code, 6);
    fail_write = true;
    dispatch(STEADKEY_USB_OTP_CMD_UPDATE1, update);
    fail_write = false;
    status(10, 1);
    dispatch(STEADKEY_USB_OTP_CMD_UPDATE1, update);
    dispatch(STEADKEY_USB_OTP_CMD_UPDATE1, update); /* Old code no longer works. */
    status(11, 1);
    dispatch(STEADKEY_USB_OTP_CMD_CONFIG1, config); /* Replace with protected static. */
    status(12, 5);
    assert(steadkey_otp_slot_queue_output(0));
    steadkey_otp_slot_reset_output();
    memset(config + 52, 0, 6);
    dispatch(STEADKEY_USB_OTP_CMD_CONFIG2, config);
    memcpy(erase + 52, code, 6);
    dispatch(STEADKEY_USB_OTP_CMD_CONFIG1, erase);
    reload_slots();
    dispatch(STEADKEY_USB_OTP_CMD_SWAP, erase);
    status(14, 10);
    memset(update + 38, 0, 6);
    config_crc(update);
    dispatch(STEADKEY_USB_OTP_CMD_UPDATE2, update);
    dispatch(STEADKEY_USB_OTP_CMD_SWAP, erase);
    status(16, 5);
}

int main(void)
{
    uint8_t static_slot[70] = {[0] = 6, [47] = 0x02};
    uint8_t hmac_slot[70] = {[16] = 0x91, [22] = 0x42, [46] = 0x40, [47] = 0x2e};
    /* YubiKit UpdateConfiguration(): CR and visibility/trigger flags, no mode/key payload. */
    uint8_t update[70] = {[45] = 0x34, [46] = 0x20};
    /* Add the keyboard pacing flags to another ordinary update. */
    uint8_t pacing[70] = {[45] = 0x34, [46] = 0x21, [47] = 0x0c};
    uint8_t challenge[70] = {0x37, 0x85};
    uint8_t empty[70] = {0};
    uint8_t reply[8];
    deferred = true;
    steadkey_usb_otp_service_status(link_attached, false, deferred);
    assert(!reads && !steadkey_usb_otp_status_pending());
    link_attached = false;
    assert(!steadkey_usb_otp_feature_get(reply, sizeof(reply), link_attached, false, deferred) && !steadkey_usb_otp_status_pending());
    link_attached = true;
    enabled_apps = 0;
    assert(steadkey_usb_otp_feature_get(reply, sizeof(reply), link_attached, false, deferred) == sizeof(reply) && steadkey_usb_otp_status_pending() && !reads);
    steadkey_usb_otp_service_status(link_attached, false, deferred);
    assert(!reads && !steadkey_usb_otp_feature_get(reply, sizeof(reply), link_attached, false, deferred));
    enabled_apps = 1;
    assert(steadkey_usb_otp_feature_get(reply, sizeof(reply), link_attached, false, deferred) == sizeof(reply) && steadkey_usb_otp_status_pending() && !reads);
    steadkey_usb_otp_service_status(link_attached, false, deferred);
    assert(!steadkey_usb_otp_status_pending() && reads == 1);
    assert(steadkey_usb_otp_feature_get(reply, sizeof(reply), link_attached, false, deferred) == sizeof(reply) && reply[4] == 1 && reply[7] == 0 && reads == 1);
    deferred = false;
    status(1, 0);
    assert(steadkey_usb_otp_request_checksum(empty, 64) == 0x5b6b);
    uint8_t ticket[70] = {[0] = 6, [47] = 0x20};
    config_crc(ticket);
    dispatch(STEADKEY_USB_OTP_CMD_CONFIG1, ticket);
    ticket[46] = 0x40;
    config_crc(ticket);
    dispatch(STEADKEY_USB_OTP_CMD_CONFIG1, ticket);
    ticket[47] = 0x02;
    config_crc(ticket);
    dispatch(STEADKEY_USB_OTP_CMD_CONFIG1, ticket);
    status(1, 0);
    dispatch(STEADKEY_USB_OTP_CMD_CONFIG1, static_slot); /* wrong CRC */
    assert(writes == 0);
    config_crc(static_slot);
    /* YubiKit ends a data reply with 0xff, then samples progSeq before waiting
     * for WRITE to clear. Force both GETs ahead of the S3 worker. */
    deferred = true;
    const uint8_t end_reply[8] = {[7] = 0xff};
    steadkey_usb_otp_feature_set(end_reply, sizeof(end_reply), link_attached, deferred, 1);
    assert(steadkey_usb_otp_feature_get(reply, sizeof(reply), link_attached, false, deferred) == sizeof(reply));
    assert(reply[4] == 1 && reply[7] == 0x80);
    steadkey_usb_otp_feature_drain(link_attached, false);
    status(1, 0);
    dispatch(STEADKEY_USB_OTP_CMD_CONFIG1, static_slot);
    assert(steadkey_usb_otp_feature_get(reply, sizeof(reply), link_attached, false, deferred) == sizeof(reply));
    assert(reply[4] == 1 && reply[7] == 0x80 && writes == 0);
    steadkey_usb_otp_feature_drain(link_attached, false);
    status(2, 0x05);
    deferred = false;
    assert(writes == 1 && steadkey_otp_slot_queue_output(0));
    usb_otp_poll(0);
    assert(report_count == 1 && reports[0] == 6);
    usb_otp_poll(6000);
    assert(report_count == 2 && reports[1] == 0);
    test_shortcut_lock();
    config_crc(hmac_slot);
    dispatch(STEADKEY_USB_OTP_CMD_CONFIG2, hmac_slot);
    status(3, 0x0f);
    dispatch(STEADKEY_USB_OTP_CMD_CHAL_HMAC2, challenge);
    assert(steadkey_usb_otp_feature_get(reply, sizeof(reply), link_attached, false, deferred) == sizeof(reply) && reply[7] == 0x20);
    assert(!usb_otp_notify_touch(1, 0) && hmac_calls == 0);
    assert(usb_otp_notify_touch(2, 1) && hmac_calls == 1);
    assert(steadkey_usb_otp_feature_get(reply, sizeof(reply), link_attached, false, deferred) == sizeof(reply) && reply[0] == 0x53 && reply[7] == 0x40);
    assert(!usb_otp_notify_touch(3, 2));
    fail_write = true;
    dispatch(STEADKEY_USB_OTP_CMD_SWAP, empty);
    status(3, 0x0f);
    assert(writes == 2);
    fail_write = false;
    dispatch(STEADKEY_USB_OTP_CMD_SWAP, empty);
    status(4, 0x0f);
    config_crc(update);
    deferred = true;
    dispatch(STEADKEY_USB_OTP_CMD_UPDATE1, update);
    assert(steadkey_usb_otp_feature_get(reply, sizeof(reply), link_attached, false, deferred) == sizeof(reply));
    assert(reply[4] == 4 && reply[5] == 0x0f && reply[7] == 0x80);
    steadkey_usb_otp_feature_allow_control(true);
    status(5, 0x0f);
    steadkey_usb_otp_feature_allow_control(false);
    deferred = false;
    dispatch(STEADKEY_USB_OTP_CMD_CHAL_HMAC1, challenge);
    assert(hmac_calls == 1);
    assert(steadkey_usb_otp_feature_get(reply, sizeof(reply), link_attached, false, deferred) == sizeof(reply) && reply[7] == 0x20);
    assert(usb_otp_notify_touch(5, 4) && hmac_calls == 2);
    assert(steadkey_usb_otp_feature_get(reply, sizeof(reply), link_attached, false, deferred) == sizeof(reply) && reply[0] == 0x53 && reply[7] == 0x40);

    config_crc(pacing);
    dispatch(STEADKEY_USB_OTP_CMD_UPDATE2, pacing);
    status(6, 0x0f);
    assert(steadkey_otp_slot_queue_output(1));
    for (int64_t at = 800000; at <= 1040000; at += 40000) usb_otp_poll(at);
    const uint8_t expected_keys[] = {0x2b, 0, 6, 0, 0x28, 0};
    assert(report_count == 12 && !memcmp(reports + 6, expected_keys, sizeof(expected_keys)));

    assert(steadkey_otp_slot_queue_output(1));
    uint8_t code;
    assert(steadkey_otp_slot_next_output(1100000, true, &code) == STEADKEY_OTP_OUTPUT_KEY && code);
    steadkey_otp_slot_output_sent(1100000);
    assert(steadkey_otp_slot_next_output(4000000, true, &code) == STEADKEY_OTP_OUTPUT_KEY && !code);
    steadkey_otp_slot_output_sent(4000000);
    assert(!steadkey_otp_slot_output_busy());

    /* In HMAC mode, the same two bits are message length and physical presence,
     * not keyboard pacing. An update must neither impose nor remove a touch. */
    hmac_slot[47] = 0x26;
    config_crc(hmac_slot);
    dispatch(STEADKEY_USB_OTP_CMD_CONFIG1, hmac_slot);
    status(7, 0x0b);
    dispatch(STEADKEY_USB_OTP_CMD_UPDATE1, pacing);
    status(8, 0x0b);
    dispatch(STEADKEY_USB_OTP_CMD_CHAL_HMAC1, challenge);
    assert(hmac_calls == 3);
    assert(steadkey_usb_otp_feature_get(reply, sizeof(reply), link_attached, false, deferred) == sizeof(reply) && reply[0] == 0x53 && reply[7] == 0x40);
    dispatch(STEADKEY_USB_OTP_CMD_CONFIG2, empty);
    status(9, 0x01);
    usb_otp_slots_state persisted;
    assert(usb_otp_slots_load(&persisted) == STEADKEY_OK && persisted.programming_sequence == 9);
    assert(persisted.slots[0].mode == 2 && !persisted.slots[1].mode);
    test_access_codes();
    assert(usb_otp_slots_reset() == STEADKEY_OK && usb_otp_slots_reset() == STEADKEY_OK);
    erase_pending = true;
    usb_otp_poll(now);
    assert(!usb_otp_is_loaded() && !steadkey_usb_otp_feature_get(reply, sizeof(reply), link_attached, false, deferred));
    erase_pending = false;
    status(1, 0);
    puts("PASS USB OTP Access Code migration, persistence, rejection, rotation, removal and swap");
    puts("PASS USB OTP Feature programming, locked-use keyboard, atomic swap and reset; YubiKit updates preserve HMAC short-input and touch policy");
    puts("PASS USB shortcut lock, single release under backpressure, stale-grant rejection and standalone OTP");
}
