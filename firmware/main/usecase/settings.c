#include "usecase/settings.h"
#include "hal/board_capabilities.h"
#include "record/settings_record.h"
#include "state_machine/light_state.h"
#include <stddef.h>

#include <string.h>

static const steadkey_settings defaults = {
    .name = "SteadKey", .click_ms = 300, .key_ms = 12,
    .confirm_pin = UINT8_MAX, .pin_cache_seconds = STEADKEY_PIN_CACHE_DEFAULT,
};
steadkey_settings steadkey_config = {
    .name = "SteadKey", .click_ms = 300, .key_ms = 12,
    .confirm_pin = UINT8_MAX, .pin_cache_seconds = STEADKEY_PIN_CACHE_DEFAULT,
};
bool steadkey_board_supports_confirm(uint8_t pin)
{
    uint8_t pins[STEADKEY_CONFIRM_PIN_CAPACITY];
    const size_t count = board_hardware_confirm_pins(pins);
    return pin != UINT8_MAX && memchr(pins, pin, count) != NULL;
}

static bool optional_pin(uint8_t pin)
{
    return pin == 0xFF || steadkey_board_supports_confirm(pin);
}

bool steadkey_light_is_one_shot(uint8_t event)
{
    return event == LIGHT_PAIRING_SUCCESS || event == LIGHT_PAIRING_TIMEOUT ||
           event == LIGHT_AUTH_FAILURE || event == LIGHT_CREDENTIAL_WRITTEN ||
           event == LIGHT_SUCCESS || event == LIGHT_PIN_LOCKED;
}

static bool settings_valid(const steadkey_settings *settings)
{
    const uint8_t allowed = board_hardware_light_colors();
    for (size_t event = 0; event < STEADKEY_LIGHT_EVENTS; event++) {
        const steadkey_light_sequence *sequence = &settings->lights[event];
        if (sequence->count > STEADKEY_LIGHT_STEPS || sequence->repeats > 99) return false;
        if (steadkey_light_is_one_shot(event) && sequence->count && !sequence->repeats) return false;
        for (uint8_t step = 0; step < sequence->count; step++) {
            const steadkey_light_step *effect = &sequence->steps[step];
            if (effect->color >= STEADKEY_LIGHT_COLORS || !(allowed & (1u << effect->color)) ||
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
    {"device_name", offsetof(steadkey_settings, name), sizeof(steadkey_config.name)},
    {"click_ms", offsetof(steadkey_settings, click_ms), sizeof(steadkey_config.click_ms)},
    {"key_ms", offsetof(steadkey_settings, key_ms), sizeof(steadkey_config.key_ms)},
    {"confirm_gpio", offsetof(steadkey_settings, confirm_pin), sizeof(steadkey_config.confirm_pin)},
    {"pin_cache_sec", offsetof(steadkey_settings, pin_cache_seconds), sizeof(steadkey_config.pin_cache_seconds)},
    {"keyboard_peer", offsetof(steadkey_settings, keyboard_bound),
        sizeof(steadkey_config.keyboard_bound) + sizeof(steadkey_config.keyboard_peer)},
};

_Static_assert(offsetof(steadkey_settings, keyboard_peer) == offsetof(steadkey_settings, keyboard_bound) + 1,
    "Keyboard binding must be stored together with the peer");

static const char *const light_keys[STEADKEY_LIGHT_EVENTS] = {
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

void steadkey_load_default_lights(void)
{
    memcpy(steadkey_config.lights, board_hardware_default_lights(), sizeof(steadkey_config.lights));
}

void steadkey_load_settings(void)
{
    steadkey_settings fallback = defaults;
    fallback.confirm_pin = board_hardware_default_confirm_pin();
    steadkey_config = fallback;
    steadkey_load_default_lights();
    uint8_t *bytes = (uint8_t *)&steadkey_config;
    for (size_t i = 0; i < sizeof(fields) / sizeof(*fields); ++i) {
        const field *f = fields + i;
        size_t length = 0;
        if (settings_find_unique(f->name, bytes + f->offset, f->size, &length) != STEADKEY_OK ||
            length != f->size || !settings_valid(&steadkey_config))
            memcpy(bytes + f->offset, (const uint8_t *)&fallback + f->offset, f->size);
    }
    for (size_t i = 0; i < STEADKEY_LIGHT_EVENTS; ++i) {
        size_t length = 0;
        if (settings_find_unique(light_keys[i], (uint8_t *)(steadkey_config.lights + i),
                sizeof(steadkey_config.lights[i]), &length) != STEADKEY_OK ||
            length != sizeof(steadkey_config.lights[i]) || !settings_valid(&steadkey_config))
            steadkey_config.lights[i] = board_hardware_default_lights()[i];
    }
}

bool steadkey_save_settings(const steadkey_settings *settings)
{
    if (!settings || !settings_valid(settings)) return false;
    const uint8_t *before = (const uint8_t *)&steadkey_config;
    const uint8_t *after = (const uint8_t *)settings;
    for (size_t i = 0; i < sizeof(fields) / sizeof(*fields); ++i) {
        const field *f = fields + i;
        if (memcmp(before + f->offset, after + f->offset, f->size) &&
            settings_upsert(f->name, after + f->offset, f->size) != STEADKEY_OK) goto failed;
    }
    for (size_t i = 0; i < STEADKEY_LIGHT_EVENTS; ++i) {
        const size_t size = sizeof(steadkey_config.lights[i]);
        const uint8_t *light = (const uint8_t *)(settings->lights + i);
        if (memcmp(steadkey_config.lights + i, light, size) &&
            settings_upsert(light_keys[i], light, size) != STEADKEY_OK) goto failed;
    }
    steadkey_config = *settings;
    return true;
failed:
    /* Independently written settings remain committed; resync the live view. */
    steadkey_load_settings();
    return false;
}

steadkey_result steadkey_settings_apply(const steadkey_settings *next)
{
    if (!next || !settings_valid(next)) return STEADKEY_ERR_INVALID_ARGUMENT;
    return steadkey_save_settings(next) ? STEADKEY_OK : STEADKEY_ERR_IO_FAILURE;
}

bool steadkey_reset_lights_default(void)
{
    steadkey_settings next = steadkey_config;
    memcpy(next.lights, board_hardware_default_lights(), sizeof(next.lights));
    return steadkey_save_settings(&next);
}

void steadkey_settings_preview_light(uint8_t event) { board_test_light(event); }
void steadkey_settings_stop_preview(void) { board_test_stop(); }

steadkey_result steadkey_settings_clear(void) { return settings_delete_all(); }

bool steadkey_settings_wireless_enabled(void)
{
    uint8_t value = 0;
    size_t length = 0;
    const steadkey_result rc = settings_find_unique("wireless_on", &value, 1, &length);
    return rc == STEADKEY_ERR_SETTINGS_KEY_NOT_FOUND || (rc == STEADKEY_OK && length == 1 && value == 1);
}

bool steadkey_settings_set_wireless(bool enabled)
{
    const uint8_t value = enabled;
    return settings_upsert("wireless_on", &value, 1) == STEADKEY_OK;
}

steadkey_result steadkey_settings_usb_apps_read(uint16_t *apps)
{
    if (!apps) return STEADKEY_ERR_INVALID_ARGUMENT;
    uint8_t bytes[2];
    size_t length;
    const steadkey_result rc = settings_find_unique("usb_apps", bytes, sizeof(bytes), &length);
    if (rc != STEADKEY_OK) return rc;
    if (length != sizeof(bytes)) return STEADKEY_ERR_SETTINGS_VALUE_FORMAT_INVALID;
    *apps = (uint16_t)((uint16_t)bytes[0] << 8 | bytes[1]);
    return STEADKEY_OK;
}

steadkey_result steadkey_settings_usb_apps_write(uint16_t apps)
{
    const uint8_t bytes[2] = {(uint8_t)(apps >> 8), (uint8_t)apps};
    return settings_upsert("usb_apps", bytes, sizeof(bytes));
}

steadkey_settings_capabilities steadkey_settings_get_capabilities(void)
{
    steadkey_settings_capabilities out = {
        .colors = board_hardware_light_colors(),
        .default_lights = board_hardware_default_lights(),
    };
    out.confirm_count = board_hardware_confirm_pins(out.confirm_pins);
    return out;
}

static bool usb_apps_loaded;
static uint16_t enabled_usb_apps;

uint16_t steadkey_settings_usb_enabled_apps(void)
{
    const uint16_t supported = platform_usb_supported_apps();
    if (!usb_apps_loaded) {
#if defined(STEADKEY_CCID_FIXTURE)
        enabled_usb_apps = supported;
        usb_apps_loaded = true;
#else
        uint16_t saved;
        const steadkey_result rc = steadkey_settings_usb_apps_read(&saved);
        if (rc == STEADKEY_OK) enabled_usb_apps = (saved & supported) ? (saved & supported) : supported;
        else if (rc == STEADKEY_ERR_SETTINGS_KEY_NOT_FOUND) enabled_usb_apps = supported;
        else return 0;
        usb_apps_loaded = true;
#endif
    }
    return enabled_usb_apps;
}

bool steadkey_settings_usb_apps_loaded(void) { return usb_apps_loaded; }
uint16_t steadkey_settings_usb_enabled_apps_cached(void) { return enabled_usb_apps; }

steadkey_result steadkey_settings_usb_apply_apps(uint16_t selected, uint16_t *applied)
{
    const uint16_t next = selected & platform_usb_supported_apps();
    if (!next) return STEADKEY_ERR_INVALID_ARGUMENT;
#ifdef STEADKEY_CCID_FIXTURE
    (void)applied;
    return STEADKEY_ERR_ACCESS_DENIED;
#else
    const steadkey_result result = steadkey_settings_usb_apps_write(next);
    if (result != STEADKEY_OK) return result;
    enabled_usb_apps = next;
    usb_apps_loaded = true;
    *applied = next;
    return STEADKEY_OK;
#endif
}
