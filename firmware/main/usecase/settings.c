#include "usecase/settings.h"
#include "hal/board_capabilities.h"
#include "record/settings_record.h"
#include "state_machine/light_state.h"
#include <stddef.h>

#include <string.h>

static const bluekey_settings defaults = {
    .name = "BlueKey", .click_ms = 300, .key_ms = 12,
    .confirm_pin = UINT8_MAX, .pin_cache_seconds = BLUEKEY_PIN_CACHE_DEFAULT,
};
bluekey_settings bluekey_config = {
    .name = "BlueKey", .click_ms = 300, .key_ms = 12,
    .confirm_pin = UINT8_MAX, .pin_cache_seconds = BLUEKEY_PIN_CACHE_DEFAULT,
};
bool bluekey_board_supports_confirm(uint8_t pin)
{
    uint8_t pins[BLUEKEY_CONFIRM_PIN_CAPACITY];
    const size_t count = board_hardware_confirm_pins(pins);
    return pin != UINT8_MAX && memchr(pins, pin, count) != NULL;
}

static bool optional_pin(uint8_t pin)
{
    return pin == 0xFF || bluekey_board_supports_confirm(pin);
}

bool bluekey_light_is_one_shot(uint8_t event)
{
    return event == LIGHT_PAIRING_SUCCESS || event == LIGHT_PAIRING_TIMEOUT ||
           event == LIGHT_AUTH_FAILURE || event == LIGHT_CREDENTIAL_WRITTEN ||
           event == LIGHT_SUCCESS || event == LIGHT_PIN_LOCKED;
}

static bool settings_valid(const bluekey_settings *settings)
{
    const uint8_t allowed = board_hardware_light_colors();
    for (size_t event = 0; event < BLUEKEY_LIGHT_EVENTS; event++) {
        const bluekey_light_sequence *sequence = &settings->lights[event];
        if (sequence->count > BLUEKEY_LIGHT_STEPS || sequence->repeats > 99) return false;
        if (bluekey_light_is_one_shot(event) && sequence->count && !sequence->repeats) return false;
        for (uint8_t step = 0; step < sequence->count; step++) {
            const bluekey_light_step *effect = &sequence->steps[step];
            if (effect->color >= BLUEKEY_LIGHT_COLORS || !(allowed & (1u << effect->color)) ||
                effect->on_ms < 10 || effect->on_ms > 5000 || effect->off_ms > 5000) return false;
        }
    }
    return settings->name[0] && memchr(settings->name, 0, sizeof(settings->name)) &&
           settings->keyboard_bound <= 1 && settings->pin_cache_seconds >= -1 &&
           settings->click_ms >= 200 && settings->click_ms <= 500 &&
           settings->key_ms >= 8 && settings->key_ms <= 60 &&
           optional_pin(settings->confirm_pin) &&
           (settings->confirm_pin == UINT8_MAX || settings->confirm_pin != board_hardware_boot_pin());
}

typedef struct {
    const char *name;
    size_t offset, size;
} field;

static const field fields[] = {
    {"device_name", offsetof(bluekey_settings, name), sizeof(bluekey_config.name)},
    {"click_ms", offsetof(bluekey_settings, click_ms), sizeof(bluekey_config.click_ms)},
    {"key_ms", offsetof(bluekey_settings, key_ms), sizeof(bluekey_config.key_ms)},
    {"confirm_gpio", offsetof(bluekey_settings, confirm_pin), sizeof(bluekey_config.confirm_pin)},
    {"pin_cache_sec", offsetof(bluekey_settings, pin_cache_seconds), sizeof(bluekey_config.pin_cache_seconds)},
    {"keyboard_peer", offsetof(bluekey_settings, keyboard_bound),
        sizeof(bluekey_config.keyboard_bound) + sizeof(bluekey_config.keyboard_peer)},
};

_Static_assert(offsetof(bluekey_settings, keyboard_peer) == offsetof(bluekey_settings, keyboard_bound) + 1,
    "Keyboard binding must be stored together with the peer");

static const char *const light_keys[BLUEKEY_LIGHT_EVENTS] = {
    [LIGHT_PAIRING] = "light_pairing",
    [LIGHT_PAIRING_SUCCESS] = "light_pair_ok",
    [LIGHT_PAIRING_TIMEOUT] = "light_pair_to",
    [LIGHT_WAITING] = "light_waiting",
    [LIGHT_AUTH_FAILURE] = "light_auth_fail",
    [LIGHT_CREDENTIAL_WRITTEN] = "light_cred_save",
    [LIGHT_MANAGEMENT] = "light_manage",
    [LIGHT_SUCCESS] = "light_success",
    [LIGHT_PIN_LOCKED] = "light_pin_lock",
    [LIGHT_PIN_ENTRY] = "light_pin_entry",
};

void bluekey_load_default_lights(void)
{
    memcpy(bluekey_config.lights, board_hardware_default_lights(), sizeof(bluekey_config.lights));
}

void bluekey_load_settings(void)
{
    bluekey_settings fallback = defaults;
    fallback.confirm_pin = board_hardware_default_confirm_pin();
    bluekey_config = fallback;
    bluekey_load_default_lights();
    uint8_t *bytes = (uint8_t *)&bluekey_config;
    for (size_t i = 0; i < sizeof(fields) / sizeof(*fields); ++i) {
        const field *f = fields + i;
        size_t length = 0;
        if (settings_find_unique(f->name, bytes + f->offset, f->size, &length) != BLUEKEY_OK ||
            length != f->size || !settings_valid(&bluekey_config))
            memcpy(bytes + f->offset, (const uint8_t *)&fallback + f->offset, f->size);
    }
    for (size_t i = 0; i < BLUEKEY_LIGHT_EVENTS; ++i) {
        size_t length = 0;
        if (settings_find_unique(light_keys[i], (uint8_t *)(bluekey_config.lights + i),
                sizeof(bluekey_config.lights[i]), &length) != BLUEKEY_OK ||
            length != sizeof(bluekey_config.lights[i]) || !settings_valid(&bluekey_config))
            bluekey_config.lights[i] = board_hardware_default_lights()[i];
    }
}

bool bluekey_save_settings(const bluekey_settings *settings)
{
    if (!settings || !settings_valid(settings)) return false;
    const uint8_t *before = (const uint8_t *)&bluekey_config;
    const uint8_t *after = (const uint8_t *)settings;
    for (size_t i = 0; i < sizeof(fields) / sizeof(*fields); ++i) {
        const field *f = fields + i;
        if (memcmp(before + f->offset, after + f->offset, f->size) &&
            settings_upsert(f->name, after + f->offset, f->size) != BLUEKEY_OK) goto failed;
    }
    for (size_t i = 0; i < BLUEKEY_LIGHT_EVENTS; ++i) {
        const size_t size = sizeof(bluekey_config.lights[i]);
        const uint8_t *light = (const uint8_t *)(settings->lights + i);
        if (memcmp(bluekey_config.lights + i, light, size) &&
            settings_upsert(light_keys[i], light, size) != BLUEKEY_OK) goto failed;
    }
    bluekey_config = *settings;
    return true;
failed:
    /* Independently written settings remain committed; resync the live view. */
    bluekey_load_settings();
    return false;
}

bluekey_result bluekey_settings_apply(const bluekey_settings *next)
{
    if (!next || !settings_valid(next)) return BLUEKEY_ERR_INVALID_ARGUMENT;
    return bluekey_save_settings(next) ? BLUEKEY_OK : BLUEKEY_ERR_IO_FAILURE;
}

bool bluekey_reset_lights_default(void)
{
    bluekey_settings next = bluekey_config;
    memcpy(next.lights, board_hardware_default_lights(), sizeof(next.lights));
    return bluekey_save_settings(&next);
}

void bluekey_settings_preview_light(uint8_t event) { board_test_light(event); }
void bluekey_settings_stop_preview(void) { board_test_stop(); }

bluekey_result bluekey_settings_clear(void) { return settings_delete_all(); }

bool bluekey_settings_wireless_enabled(void)
{
    uint8_t value = 0;
    size_t length = 0;
    const bluekey_result rc = settings_find_unique("wireless_on", &value, 1, &length);
    return rc == BLUEKEY_ERR_SETTINGS_KEY_NOT_FOUND || (rc == BLUEKEY_OK && length == 1 && value == 1);
}

bool bluekey_settings_set_wireless(bool enabled)
{
    const uint8_t value = enabled;
    return settings_upsert("wireless_on", &value, 1) == BLUEKEY_OK;
}

bluekey_result bluekey_settings_usb_apps_read(uint16_t *apps)
{
    if (!apps) return BLUEKEY_ERR_INVALID_ARGUMENT;
    uint8_t bytes[2];
    size_t length;
    const bluekey_result rc = settings_find_unique("usb_apps", bytes, sizeof(bytes), &length);
    if (rc != BLUEKEY_OK) return rc;
    if (length != sizeof(bytes)) return BLUEKEY_ERR_SETTINGS_VALUE_FORMAT_INVALID;
    *apps = (uint16_t)((uint16_t)bytes[0] << 8 | bytes[1]);
    return BLUEKEY_OK;
}

bluekey_result bluekey_settings_usb_apps_write(uint16_t apps)
{
    const uint8_t bytes[2] = {(uint8_t)(apps >> 8), (uint8_t)apps};
    return settings_upsert("usb_apps", bytes, sizeof(bytes));
}

bluekey_settings_capabilities bluekey_settings_get_capabilities(void)
{
    bluekey_settings_capabilities out = {
        .colors = board_hardware_light_colors(),
        .default_lights = board_hardware_default_lights(),
    };
    out.confirm_count = board_hardware_confirm_pins(out.confirm_pins);
    return out;
}

static bool usb_apps_loaded;
static uint16_t enabled_usb_apps;

uint16_t bluekey_settings_usb_enabled_apps(void)
{
    const uint16_t supported = platform_usb_supported_apps();
    if (!usb_apps_loaded) {
#if defined(BLUEKEY_CCID_FIXTURE)
        enabled_usb_apps = supported;
        usb_apps_loaded = true;
#else
        uint16_t saved;
        const bluekey_result rc = bluekey_settings_usb_apps_read(&saved);
        if (rc == BLUEKEY_OK) enabled_usb_apps = (saved & supported) ? (saved & supported) : supported;
        else if (rc == BLUEKEY_ERR_SETTINGS_KEY_NOT_FOUND) enabled_usb_apps = supported;
        else return 0;
        usb_apps_loaded = true;
#endif
    }
    return enabled_usb_apps;
}

bool bluekey_settings_usb_apps_loaded(void) { return usb_apps_loaded; }
uint16_t bluekey_settings_usb_enabled_apps_cached(void) { return enabled_usb_apps; }

bluekey_result bluekey_settings_usb_apply_apps(uint16_t selected, uint16_t *applied)
{
    const uint16_t next = selected & platform_usb_supported_apps();
    if (!next) return BLUEKEY_ERR_INVALID_ARGUMENT;
#ifdef BLUEKEY_CCID_FIXTURE
    (void)applied;
    return BLUEKEY_ERR_ACCESS_DENIED;
#else
    const bluekey_result result = bluekey_settings_usb_apps_write(next);
    if (result != BLUEKEY_OK) return result;
    enabled_usb_apps = next;
    usb_apps_loaded = true;
    *applied = next;
    return BLUEKEY_OK;
#endif
}
