#include "bootstrap.h"
#include "hal/vault_storage.h"
#include "usecase/device_reset.h"
#include "auth/credential_sessions.h"
#include "auth/private_management.h"
#include "record/banked_record.h"
#include "record/device_reset_record.h"
#include "record/pgp_record.h"
#include "record/piv_record.h"
#include "record/usb_otp_record.h"
#include "root_key/root_service.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static device_reset_record disk;
static bool stored, approved, bond_ok = true, erase_ok = true;
static int64_t now = 100;
static unsigned operation, group_calls, fido_calls, oath_calls, piv_calls, pgp_calls,
    otp_calls, settings_calls, fill_calls, bond_calls, domain_calls, erase_calls, root_close_calls, fido_root_calls;

int64_t platform_time_us(void) { return now; }
bool steadkey_runtime_read_only(void) { return false; }
bool pin_vault_is_unlocked(void) { return true; }
bool relay_is_ready(void) { return true; }
bool steadkey_device_backup_active(int64_t t) { assert(t == now); return false; }
void steadkey_device_backup_abort(void) {}
void steadkey_revoke_fido_grants(void) {}
void steadkey_clear_autofill_session(void) {}
void steadkey_item_view_clear_all(steadkey_item_view_grant_set *rows) { (void)rows; }
steadkey_item_view_grant_set *steadkey_item_view_grants(void) { return NULL; }
void steadkey_oath_web_clear(void) {}
void steadkey_close_credential_sessions(void) {}
void steadkey_item_catalog_changed(void) {}
steadkey_result random_bytes(void *output, size_t len) { memset(output, 7, len); return STEADKEY_OK; }
int mbedtls_ct_memcmp(const void *a, const void *b, size_t n) { return memcmp(a, b, n); }
void mbedtls_platform_zeroize(void *p, size_t n) { memset(p, 0, n); }

steadkey_result device_reset_record_find_unique(device_reset_record *row)
{
    if (!stored) return STEADKEY_ERR_VAULT_ITEM_NOT_FOUND;
    *row = disk;
    return STEADKEY_OK;
}
steadkey_result device_reset_record_upsert(const device_reset_record *row)
{
    disk = *row;
    stored = true;
    return STEADKEY_OK;
}
steadkey_result vault_erase_all(void)
{
    assert(operation == STEADKEY_ERASE_ALL && stored && !bond_calls);
    assert(!group_calls && !fido_calls && !oath_calls && !piv_calls && !settings_calls && !fill_calls);
    ++erase_calls;
    if (!erase_ok) return STEADKEY_ERR_IO_FAILURE;
    stored = false;
    return STEADKEY_OK;
}
void root_service_close(void) { assert(!stored && erase_calls); ++root_close_calls; }
steadkey_reset_take_result steadkey_reset_confirmation_take(steadkey_reset_approval *out)
{
    if (!approved) return STEADKEY_ERR_RESET_APPROVAL_MISSING;
    approved = false;
    memset(out, 0, sizeof(*out));
    out->operation = (uint8_t)operation;
    out->token[0] = 7;
    return STEADKEY_RESET_APPROVED;
}
steadkey_result record_banked_delete_first(record_banked_group group, char area)
{
    assert(group >= RECORD_BANK_LOGIN && group < RECORD_BANK_GROUP_COUNT && (area == 'a' || area == 'b'));
    group_calls++;
    return STEADKEY_CURSOR_END;
}
steadkey_result fido_can_reset(void) { return operation ? STEADKEY_OK : STEADKEY_ERR_NAMESPACE_NOT_EMPTY; }
steadkey_result fido_reset_records(void) { ++fido_calls; return STEADKEY_OK; }
steadkey_result oath_reset(void) { ++oath_calls; return STEADKEY_OK; }
steadkey_result piv_records_clear(void) { ++piv_calls; return STEADKEY_OK; }
steadkey_result pgp_state_delete(void) { ++pgp_calls; return STEADKEY_ERR_OPENPGP_STATE_NOT_FOUND; }
steadkey_result usb_otp_slots_reset(void) { ++otp_calls; return STEADKEY_OK; }
steadkey_result steadkey_settings_clear(void) { ++settings_calls; return STEADKEY_OK; }
bool steadkey_settings_set_wireless(bool enabled) { (void)enabled; return true; }
steadkey_result steadkey_autofill_forget_clients(void) { ++fill_calls; return STEADKEY_OK; }
steadkey_result protection_bonds_reset(bool reset_root, bool preserve)
{
    assert(!preserve && reset_root == (operation == STEADKEY_ERASE_ALL));
    if (reset_root) assert(!stored && erase_calls && !root_close_calls);
    ++bond_calls;
    return bond_ok ? STEADKEY_OK : STEADKEY_ERR_IO_FAILURE;
}
steadkey_result root_service_reset_fido(const uint8_t generation[16])
{
    assert(generation[0] == 7 && fido_calls == 1 && !group_calls && !oath_calls);
    ++fido_root_calls;
    return STEADKEY_OK;
}
steadkey_result root_service_reset_user_domains(const uint8_t generation[16], bool replace_software)
{
    assert(generation[0] == 7 && fido_calls == 1 && oath_calls == 1 &&
           piv_calls == 1 && pgp_calls == 1 && otp_calls == 1);
    assert(!replace_software);
    ++domain_calls;
    return STEADKEY_OK;
}

int main(int argc, char *argv[])
{
    assert(argc == 2);
    assert(steadkey_device_reset_initialize() == STEADKEY_OK);
    steadkey_device_reset_recover_at_startup();
    assert(!steadkey_device_reset_running());
    assert(steadkey_device_fido_reset_admission() == STEADKEY_ERR_FIDO_RESET_BLOCKED);
    if (!strcmp(argv[1], "fido")) {
        operation = STEADKEY_RESET_FIDO;
        assert(steadkey_device_fido_reset() == STEADKEY_OK && fido_root_calls == 1);
        assert(steadkey_device_reset_restarting() && !steadkey_device_data_erase_pending());
        return 0;
    }
    const bool bond_fail = !strcmp(argv[1], "bond-failure");
    const bool erase_fail = !strcmp(argv[1], "erase-failure");
    if (!strcmp(argv[1], "data")) operation = STEADKEY_CLEAR_USER_DATA;
    else if (!strcmp(argv[1], "settings")) operation = STEADKEY_RESET_SETTINGS;
    else operation = STEADKEY_ERASE_ALL;
    bond_ok = !bond_fail;
    erase_ok = !erase_fail;
    approved = true;
    assert(!steadkey_device_reset_step(now));
    assert(steadkey_device_reset_pending());
    assert(steadkey_device_reset_check_request(operation, NULL) == STEADKEY_RESET_REQUEST_BUSY);
    assert(steadkey_device_reset_check_request(operation, disk.id) == STEADKEY_RESET_REQUEST_READY);
    assert(steadkey_device_data_erase_pending() == (operation != STEADKEY_RESET_SETTINGS));
    steadkey_device_reset_status status;
    if (operation == STEADKEY_ERASE_ALL) {
        assert(!erase_calls && !bond_calls);
        assert(steadkey_device_reset_read_status(&status) && status.stage == 5);
        now += 1500000;
        assert(!steadkey_device_reset_step(now));
        if (erase_fail) {
            assert(steadkey_device_reset_read_status(&status));
            assert(status.stage == 5 && status.worker_state == 3 && !status.restarting);
            assert(!bond_calls && !root_close_calls && stored);
            erase_ok = true;
            assert(steadkey_device_reset_initialize() == STEADKEY_OK);
            steadkey_device_reset_recover_at_startup();
            assert(!steadkey_device_reset_step(now));
        }
        assert(steadkey_device_reset_read_status(&status));
        assert(status.stage == 6 && status.progress == 95 && status.worker_state == 1);
        assert(!stored && !bond_calls && !root_close_calls);
        now += 1499999;
        assert(!steadkey_device_reset_step(now) && !bond_calls);
        ++now;
        assert(!steadkey_device_reset_step(now));
        if (bond_fail) {
            assert(steadkey_device_reset_read_status(&status));
            assert(status.stage == 6 && status.worker_state == 3 && !status.restarting);
            assert(erase_calls == 1 && !root_close_calls);
            bond_ok = true;
            approved = true; /* Reapprove the RAM job without touching Vault again. */
            assert(!steadkey_device_reset_step(now));
        }
    } else {
        for (unsigned i = 0; i < 8 && steadkey_device_reset_running(); ++i)
            assert(!steadkey_device_reset_step(now));
    }
    assert(steadkey_device_reset_read_status(&status));
    assert(status.worker_state == 2 && status.restarting && status.progress == 100);
    if (operation == STEADKEY_RESET_SETTINGS) {
        assert(!group_calls && !fido_calls && !oath_calls && !piv_calls && !fill_calls && !domain_calls);
        assert(settings_calls == 1 && bond_calls == 1 && stored);
    } else if (operation == STEADKEY_CLEAR_USER_DATA) {
        assert(group_calls == 2 * (RECORD_BANK_GROUP_COUNT - RECORD_BANK_LOGIN) && domain_calls == 1);
        assert(!settings_calls && !bond_calls && !fill_calls && !erase_calls && !root_close_calls && stored);
    } else {
        assert(!group_calls && !domain_calls && !settings_calls && !fill_calls);
        assert(bond_calls == 1u + bond_fail && erase_calls == 1u + erase_fail &&
               root_close_calls == 1 && !stored);
    }
    now += 3000000;
    assert(steadkey_device_reset_step(now));
    puts("device reset workflow OK");
    return 0;
}

void platform_report_reset_failure(uint8_t stage, steadkey_result result) { (void)stage; (void)result; }
