#include "ble_hid.h"
#include "hal/ble_platform.h"
#include "transport/ble.h"
#include "host/ble_hs.h"

uint16_t keyboard_report_handle;

static const uint8_t report_map[] = {
    0x05, 0x01, 0x09, 0x06, 0xa1, 0x01, 0x85, 0x01,
    0x05, 0x07, 0x19, 0xe0, 0x29, 0xe7, 0x15, 0, 0x25, 1, 0x75, 1, 0x95, 8, 0x81, 2,
    0x75, 8, 0x95, 1, 0x81, 1,
    0x19, 0, 0x29, 0x65, 0x15, 0, 0x25, 0x65, 0x75, 8, 0x95, 6, 0x81, 0,
    0xc0,
};

static int access_hid(uint16_t connection, uint16_t attribute, struct ble_gatt_access_ctxt *access, void *arg)
{
    (void)connection;
    (void)attribute;
    (void)arg;
    static const uint8_t info[] = {0x11, 0x01, 0x00, 0x02};
    static const uint8_t empty_report[8] = {0};
    static const uint8_t reference[] = {1, 1};
    if (access->op == BLE_GATT_ACCESS_OP_WRITE_CHR) {
        uint8_t value;
        uint16_t length;
        return ble_hs_mbuf_to_flat(access->om, &value, sizeof(value), &length) || length != 1 || value > 1 ?
               BLE_ATT_ERR_INVALID_ATTR_VALUE_LEN : 0;
    }
    const uint8_t *bytes = empty_report;
    size_t length = sizeof(empty_report);
    if (access->op == BLE_GATT_ACCESS_OP_READ_DSC) {
        bytes = reference; length = sizeof(reference);
    } else if (ble_uuid_u16(access->chr->uuid) == 0x2a4a) {
        bytes = info; length = sizeof(info);
    } else if (ble_uuid_u16(access->chr->uuid) == 0x2a4b) {
        bytes = report_map; length = sizeof(report_map);
    }
    return os_mbuf_append(access->om, bytes, length) ? BLE_ATT_ERR_INSUFFICIENT_RES : 0;
}

const struct ble_gatt_svc_def steadkey_keyboard_services[] = {
    {
        .type = BLE_GATT_SVC_TYPE_PRIMARY, .uuid = BLE_UUID16_DECLARE(0x1812),
        .characteristics = (const struct ble_gatt_chr_def[]) {
            {.uuid = BLE_UUID16_DECLARE(0x2a4a), .access_cb = access_hid,
             .flags = BLE_GATT_CHR_F_READ | BLE_GATT_CHR_F_READ_ENC},
            {.uuid = BLE_UUID16_DECLARE(0x2a4b), .access_cb = access_hid,
             .flags = BLE_GATT_CHR_F_READ | BLE_GATT_CHR_F_READ_ENC},
            {.uuid = BLE_UUID16_DECLARE(0x2a4c), .access_cb = access_hid,
             .flags = BLE_GATT_CHR_F_WRITE_NO_RSP | BLE_GATT_CHR_F_WRITE_ENC},
            {.uuid = BLE_UUID16_DECLARE(0x2a4d), .access_cb = access_hid,
             .flags = BLE_GATT_CHR_F_READ | BLE_GATT_CHR_F_READ_ENC | BLE_GATT_CHR_F_NOTIFY,
             .val_handle = &keyboard_report_handle,
             .descriptors = (struct ble_gatt_dsc_def[]) {
                 {.uuid = BLE_UUID16_DECLARE(0x2908), .att_flags = BLE_ATT_F_READ | BLE_ATT_F_READ_ENC,
                  .access_cb = access_hid},
                 {0}
             }},
            {0}
        },
    },
    {0}
};

bool ble_platform_keyboard_notify(uint16_t connection, const uint8_t report[8])
{
    return steadkey_ble_notify(connection, keyboard_report_handle, report, 8) == 0;
}
