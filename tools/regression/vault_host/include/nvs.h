#pragma once
#include "esp_err.h"
#include <stddef.h>
#include <stdint.h>

typedef unsigned nvs_handle_t;
typedef struct host_iterator *nvs_iterator_t;
typedef enum { NVS_TYPE_ANY, NVS_TYPE_BLOB, NVS_TYPE_U8 } nvs_type_t;
typedef struct { char namespace_name[16], key[16]; nvs_type_t type; } nvs_entry_info_t;
typedef struct { size_t total_entries, used_entries, available_entries; } nvs_stats_t;
typedef enum { NVS_READWRITE, NVS_READONLY } nvs_open_mode_t;
esp_err_t nvs_open(const char *name, int mode, nvs_handle_t *handle);
void nvs_close(nvs_handle_t handle);
esp_err_t nvs_open_from_partition(const char *partition, const char *name, int mode, nvs_handle_t *handle);
esp_err_t nvs_get_blob(nvs_handle_t handle, const char *name, void *output, size_t *length);
esp_err_t nvs_set_blob(nvs_handle_t handle, const char *name, const void *data, size_t length);
esp_err_t nvs_get_u8(nvs_handle_t handle, const char *name, uint8_t *value);
esp_err_t nvs_set_u8(nvs_handle_t handle, const char *name, uint8_t value);
esp_err_t nvs_erase_key(nvs_handle_t handle, const char *name);
esp_err_t nvs_commit(nvs_handle_t handle);
esp_err_t nvs_get_stats(const char *partition, nvs_stats_t *stats);
esp_err_t nvs_entry_find_in_handle(nvs_handle_t handle, nvs_type_t type, nvs_iterator_t *out);
esp_err_t nvs_entry_next(nvs_iterator_t *it);
esp_err_t nvs_entry_info(nvs_iterator_t it, nvs_entry_info_t *info);
void nvs_release_iterator(nvs_iterator_t it);
