#pragma once
#include "nvs.h"
typedef struct { uint8_t eky[32], tky[32]; } nvs_sec_cfg_t;
esp_err_t nvs_flash_init_partition(const char *partition);
esp_err_t nvs_flash_secure_init(nvs_sec_cfg_t *config);
esp_err_t nvs_flash_erase(void);
