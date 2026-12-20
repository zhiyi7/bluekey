#pragma once

/* Compatibility for the existing common firmware API. */
typedef int esp_err_t;
enum {
    ESP_OK, ESP_FAIL = -1, ESP_ERR_INVALID_ARG = 1, ESP_ERR_INVALID_SIZE,
    ESP_ERR_INVALID_STATE, ESP_ERR_NOT_SUPPORTED, ESP_ERR_NO_MEM,
    ESP_ERR_INVALID_CRC, ESP_ERR_NOT_FOUND
};
