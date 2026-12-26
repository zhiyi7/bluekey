#pragma once

#include <stddef.h>
#include <stdint.h>
#include "esp_app_desc.h"
#include "esp_app_format.h"

enum {
    STEADKEY_LAYOUT_FACTORY = 6,
    STEADKEY_IMAGE_APPLICATION = 1,
};

typedef struct {
    char magic[4];
    uint8_t version;
    uint8_t role;
    uint8_t layout;
    uint8_t reserved;
    uint32_t min_flash;
    char compat_id[32];
} steadkey_image_description;

typedef struct {
    esp_image_header_t image;
    esp_image_segment_header_t segment;
    esp_app_desc_t app;
    steadkey_image_description board;
} steadkey_image_header;

extern const steadkey_image_description steadkey_image;

_Static_assert(offsetof(steadkey_image_header, board) == 288, "SteadKey image description offset changed");
_Static_assert(sizeof(steadkey_image_header) == 332, "SteadKey image header size changed");

#define STEADKEY_DEFINE_ESP_IMAGE(compatibility_id) \
    const __attribute__((section(".rodata_custom_desc"))) steadkey_image_description steadkey_image = { \
        .magic = {'S', 'K', 'I', 'M'}, \
        .version = 1, \
        .role = STEADKEY_IMAGE_APPLICATION, \
        .layout = STEADKEY_LAYOUT_FACTORY, \
        .min_flash = STEADKEY_FLASH_MIB * 1024 * 1024, \
        .compat_id = compatibility_id, \
    }
