#pragma once

#include <stddef.h>
#include <stdint.h>
#include "esp_app_desc.h"
#include "esp_app_format.h"

enum {
    BLUEKEY_LAYOUT_SINGLE_APP = 5,
    BLUEKEY_LAYOUT_FACTORY_4M = 6,
    BLUEKEY_IMAGE_APPLICATION = 1,
};

typedef struct {
    char magic[4];
    uint8_t version;
    uint8_t role;
    uint8_t layout;
    uint8_t reserved;
    uint32_t min_flash;
    char compat_id[32];
} bluekey_image_description;

typedef struct {
    esp_image_header_t image;
    esp_image_segment_header_t segment;
    esp_app_desc_t app;
    bluekey_image_description board;
} bluekey_image_header;

extern const bluekey_image_description bluekey_image;

_Static_assert(offsetof(bluekey_image_header, board) == 288, "BlueKey image description offset changed");
_Static_assert(sizeof(bluekey_image_header) == 332, "BlueKey image header size changed");

#define BLUEKEY_DEFINE_ESP_IMAGE(compatibility_id) \
    const __attribute__((section(".rodata_custom_desc"))) bluekey_image_description bluekey_image = { \
        .magic = {'B', 'K', 'I', 'M'}, \
        .version = 1, \
        .role = BLUEKEY_IMAGE_APPLICATION, \
        .layout = BLUEKEY_FLASH_MIB == 4 ? BLUEKEY_LAYOUT_FACTORY_4M : BLUEKEY_LAYOUT_SINGLE_APP, \
        .min_flash = BLUEKEY_FLASH_MIB * 1024 * 1024, \
        .compat_id = compatibility_id, \
    }
