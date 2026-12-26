#pragma once
#include "record/types_record.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum {
    DEVICE_BACKUP_VERSION = 10, DEVICE_BACKUP_SALT = 16, DEVICE_BACKUP_NONCE = 12,
    DEVICE_BACKUP_HEADER = 37, DEVICE_BACKUP_TAG = 16,
    DEVICE_BACKUP_KEY = 32, DEVICE_BACKUP_CHUNK = 540,
    DEVICE_BACKUP_FRAME_MAX = 3 + DEVICE_BACKUP_CHUNK + DEVICE_BACKUP_TAG
};

/* Portable entry classes are shared by encrypted transfer and local backup tooling. */
typedef enum {
    DEVICE_BACKUP_PASSKEY = 1, DEVICE_BACKUP_OATH, DEVICE_BACKUP_SHORTCUT,
    DEVICE_BACKUP_LOGIN, DEVICE_BACKUP_CARD, DEVICE_BACKUP_NOTE, DEVICE_BACKUP_LARGE_BLOB
} device_backup_kind;

steadkey_result steadkey_device_backup_read_entry(device_backup_kind kind, bool oath_granted,
    vault_item_cursor *cursor, uint8_t *out, size_t capacity, size_t *length);
steadkey_result steadkey_device_backup_create_entry(device_backup_kind kind, bool oath_granted,
    const uint8_t *data, size_t length);

typedef struct {
    uint8_t bytes[DEVICE_BACKUP_FRAME_MAX];
    size_t length;
    uint32_t omissions;
    uint32_t record_number;
    uint8_t record_kind;
    bool omitted;
} device_backup_export_frame;

bool steadkey_device_backup_active(int64_t now);
void steadkey_device_backup_abort(void);
steadkey_result steadkey_device_backup_check_empty(int64_t now);
steadkey_result steadkey_device_backup_begin_export(const uint8_t key[DEVICE_BACKUP_KEY],
    const uint8_t salt[DEVICE_BACKUP_SALT], bool oath_granted, bool skip_unreadable, int64_t now,
    uint8_t header[DEVICE_BACKUP_HEADER], uint8_t tag[DEVICE_BACKUP_TAG]);
steadkey_result steadkey_device_backup_export_next(uint32_t sequence, bool oath_granted, int64_t now,
    device_backup_export_frame *out);
steadkey_result steadkey_device_backup_begin_restore(const uint8_t key[DEVICE_BACKUP_KEY],
    const uint8_t header[DEVICE_BACKUP_HEADER], const uint8_t tag[DEVICE_BACKUP_TAG],
    int64_t now);
steadkey_result steadkey_device_backup_restore_next(uint32_t sequence, const uint8_t *frame, size_t length,
    bool finish, bool oath_granted, int64_t now);
