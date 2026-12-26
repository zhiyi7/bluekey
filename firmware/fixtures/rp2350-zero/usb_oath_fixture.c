#include "protocol/oath_apdu.h"
#include "hal/random.h"
#include "mbedtls/platform_util.h"

#include <string.h>

static smartcard_oath_session session;
static uint8_t device_id[8] = "BKOTEST1";
/* Synthetic fixture password: steadkey-oath-fixture. This image has no Vault. */
static uint8_t access_key[OATH_AUTH_KEY_BYTES] = {
    0x82, 0xd3, 0xbf, 0xb1, 0xf8, 0xbe, 0x99, 0x2e, 0xe2, 0x8c, 0xf6, 0x05, 0xb2, 0x39, 0x68, 0x34
};
static bool access_set = true, initialized;
static smartcard_oath_entry records[12];

static smartcard_oath_access_result fixture_access(void *context, uint8_t id[8], uint8_t key[OATH_AUTH_KEY_BYTES])
{
    (void)context;
    memcpy(id, device_id, sizeof(device_id));
    if (access_set) memcpy(key, access_key, sizeof(access_key));
    return access_set ? OATH_ACCESS_SET : OATH_ACCESS_UNSET;
}

static bool fixture_set_access(void *context, const uint8_t key[OATH_AUTH_KEY_BYTES])
{
    (void)context;
    if (key) memcpy(access_key, key, sizeof(access_key));
    else mbedtls_platform_zeroize(access_key, sizeof(access_key));
    access_set = key != NULL;
    return true;
}

static bool fixture_challenge(void *context, uint8_t challenge[OATH_CHALLENGE_BYTES])
{
    (void)context;
    return random_bytes(challenge, OATH_CHALLENGE_BYTES) == STEADKEY_OK;
}

static void initialize_records(void)
{
    if (initialized) return;
    initialized = true;
    static const uint8_t seed[] = "12345678901234567890";
    static const char label[] = "SteadKey OATH fixture: RFC 6238 SHA-1 test account 0";
    for (size_t i = 0; i < 8; i++) {
        smartcard_oath_entry *entry = &records[i];
        *entry = (smartcard_oath_entry){.name_length = sizeof(label) - 1, .seed_length = sizeof(seed) - 1,
                                       .algorithm = 1, .digits = 8, .touch = i == 7};
        memcpy(entry->name, label, sizeof(label) - 1);
        entry->name[sizeof(label) - 2] += i;
        memcpy(entry->seed, seed, sizeof(seed) - 1);
    }
}

static smartcard_oath_read_result fixture_read(void *context, vault_item_cursor *cursor, smartcard_oath_entry *entry)
{
    (void)context;
    initialize_records();
    while (cursor->storage_epoch < sizeof(records) / sizeof(*records)) {
        const smartcard_oath_entry *item = &records[cursor->storage_epoch++];
        if (item->name_length) { *entry = *item; return OATH_ENTRY_OK; }
    }
    return OATH_ENTRY_END;
}

static smartcard_oath_entry *find_record(const uint8_t *name, size_t length, smartcard_oath_entry **empty)
{
    initialize_records();
    for (size_t i = 0; i < sizeof(records) / sizeof(*records); i++) {
        smartcard_oath_entry *entry = &records[i];
        if (entry->name_length == length && !memcmp(entry->name, name, length)) return entry;
        if (!entry->name_length && !*empty) *empty = entry;
    }
    return NULL;
}

static smartcard_oath_read_result fixture_lookup(void *context, const uint8_t *name, size_t length,
                                                 smartcard_oath_entry *out)
{
    (void)context;
    smartcard_oath_entry *empty = NULL;
    smartcard_oath_entry *entry = find_record(name, length, &empty);
    if (!entry && length > 3 && !memcmp(name, "30/", 3))
        entry = find_record(name + 3, length - 3, &empty);
    if (!entry) return OATH_ENTRY_END;
    *out = *entry;
    return OATH_ENTRY_OK;
}

static smartcard_oath_write_result fixture_put(void *context, const smartcard_oath_entry *source)
{
    (void)context;
    smartcard_oath_entry *empty = NULL;
    smartcard_oath_entry *entry = find_record(source->name, source->name_length, &empty);
    if (!entry) entry = empty;
    if (!entry) return OATH_WRITE_FULL;
    *entry = *source;
    return OATH_WRITE_OK;
}

static smartcard_oath_write_result fixture_remove(void *context, const uint8_t *name, size_t length)
{
    (void)context;
    smartcard_oath_entry *empty = NULL;
    smartcard_oath_entry *entry = find_record(name, length, &empty);
    if (!entry) return OATH_WRITE_NOT_FOUND;
    mbedtls_platform_zeroize(entry, sizeof(*entry));
    return OATH_WRITE_OK;
}

static bool fixture_erase(void *context)
{
    uint8_t id[sizeof(device_id)];
    if (random_bytes(id, sizeof(id)) != STEADKEY_OK) return false;
    initialized = true;
    mbedtls_platform_zeroize(records, sizeof(records));
    memcpy(device_id, id, sizeof(id));
    return fixture_set_access(context, NULL);
}

void usb_ccid_oath_reset(void) { smartcard_oath_reset(&session); }

size_t usb_ccid_oath_run(const smartcard_apdu *request, uint8_t *output, size_t capacity)
{
    static const smartcard_oath_storage fixture = {
        .access = fixture_access, .set_access = fixture_set_access, .challenge = fixture_challenge,
        .read = fixture_read, .lookup = fixture_lookup, .put = fixture_put, .remove = fixture_remove, .erase = fixture_erase
    };
    return smartcard_oath_run(&session, &fixture, request, output, capacity);
}
