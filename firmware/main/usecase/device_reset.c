#include "device_reset.h"
#include "auth/credential_sessions.h"
#include "auth/oath_session.h"
#include "auth/private_management.h"
#include "hal/platform_runtime.h"
#include "hal/random.h"
#include "hal/vault_storage.h"
#include "record/banked_record.h"
#include "record/device_reset_record.h"
#include "record/pgp_record.h"
#include "record/piv_record.h"
#include "record/usb_otp_record.h"
#include "root_key/root_service.h"
#include "hal/protection_bonds.h"
#include "usecase/autofill.h"
#include "usecase/device_backup.h"
#include "usecase/fido.h"
#include "usecase/item_access.h"
#include "usecase/oath.h"
#include "usecase/pin_vault.h"
#include "usecase/settings.h"
#include "bootstrap.h"

#include "mbedtls/constant_time.h"
#include "mbedtls/platform_util.h"
#include <string.h>

enum {
    RESET_IDLE, RESET_PENDING, RESET_COMPLETE,
};
enum {
    RESET_RECORDS, RESET_AUXILIARY, RESET_PUBLISH, RESET_SETTINGS_STAGE, RESET_BONDS, RESET_VAULT, RESET_VAULT_VERIFIED,
};

static device_reset_record job;
/* RAM-only: keep the authenticated link available for a few status polls
 * after the blank check, without making completion depend on a web client. */
static const int64_t factory_report_us = INT64_C(1500000);
static int64_t reset_restart_at, factory_continue_at;
static bool reset_worker_running, reset_worker_failed, reset_loaded;
#ifdef STEADKEY_RESET_KEEP_BONDS_FIXTURE
static int64_t reset_fixture_checkpoint_until;
#endif

static steadkey_result load_job(void)
{
    device_reset_record disk = {0};
    steadkey_result rc = device_reset_record_find_unique(&disk);
    if (rc == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND) rc = STEADKEY_OK;
    if (rc != STEADKEY_OK) return rc;
    if (disk.phase != RESET_IDLE &&
        ((disk.phase != RESET_PENDING && disk.phase != RESET_COMPLETE) ||
         disk.operation < STEADKEY_CLEAR_USER_DATA || disk.operation > STEADKEY_RESET_FIDO ||
         disk.stage > RESET_VAULT || disk.preserve_bonds > 1 ||
         (disk.stage == RESET_VAULT && (disk.operation != STEADKEY_ERASE_ALL || disk.preserve_bonds))))
        return STEADKEY_ERR_RECORD_FORMAT_INVALID;
    job = disk;
    return STEADKEY_OK;
}

static steadkey_result save_job(const device_reset_record *next)
{
    steadkey_result rc = device_reset_record_upsert(next);
    if (rc == STEADKEY_OK) job = *next;
    return rc;
}

steadkey_result steadkey_device_reset_initialize(void)
{
    reset_restart_at = factory_continue_at = 0;
    reset_worker_failed = reset_worker_running = false;
    const steadkey_result rc = load_job();
    reset_loaded = rc == STEADKEY_OK;
    return rc;
}

void steadkey_device_reset_recover_at_startup(void)
{
    if (reset_loaded && job.phase == RESET_PENDING) reset_worker_running = true;
}

bool steadkey_device_reset_running(void) { return reset_worker_running; }
bool steadkey_device_reset_pending(void) { return reset_loaded && job.phase == RESET_PENDING; }
bool steadkey_device_data_erase_pending(void)
{
    return (steadkey_device_reset_pending() || steadkey_device_reset_restarting()) &&
           (job.operation == STEADKEY_CLEAR_USER_DATA || job.operation == STEADKEY_ERASE_ALL);
}
bool steadkey_device_reset_restarting(void) { return reset_restart_at != 0; }
static bool restart_due(int64_t now) { return reset_restart_at && now >= reset_restart_at; }
static void schedule_restart(int64_t delay_us) { reset_restart_at = platform_time_us() + delay_us; }

bool steadkey_device_reset_read_status(steadkey_device_reset_status *out)
{
    if (!reset_loaded || !out) return false;
    *out = (steadkey_device_reset_status){.phase = job.phase};
    if (job.phase) {
        static const uint8_t data_progress[] = {0, 40, 65, 80, 95, 5, 95};
        static const uint8_t settings_progress[] = {0, 0, 0, 0, 80};
        const uint8_t *progress = job.operation == STEADKEY_RESET_SETTINGS ? settings_progress : data_progress;
        memcpy(out->id, job.id, sizeof(out->id));
        out->operation = job.operation;
        out->progress = job.phase == RESET_COMPLETE ? 100 : progress[job.stage];
        out->restarting = steadkey_device_reset_restarting();
        out->stage = job.stage;
        out->worker_state = job.phase == RESET_COMPLETE ? 2 : reset_worker_failed ? 3 :
                            reset_worker_running ? 1 : 0;
    }
#ifdef STEADKEY_RESET_KEEP_BONDS_FIXTURE
    out->preserve_bonds_fixture = true;
#endif
    return true;
}

steadkey_reset_request_result steadkey_device_reset_check_request(uint64_t operation, const uint8_t *resume_id)
{
    if (operation < STEADKEY_CLEAR_USER_DATA || operation > STEADKEY_ERASE_ALL) return STEADKEY_RESET_REQUEST_UNSUPPORTED;
    if (steadkey_runtime_read_only()) return STEADKEY_RESET_REQUEST_READ_ONLY;
    if (!reset_loaded) return STEADKEY_RESET_REQUEST_UNAVAILABLE;
    if (steadkey_device_reset_pending() &&
        (operation != job.operation || !resume_id || mbedtls_ct_memcmp(resume_id, job.id, sizeof(job.id))))
        return STEADKEY_RESET_REQUEST_BUSY;
    return STEADKEY_RESET_REQUEST_READY;
}

static bool start_approved(uint8_t operation, const uint8_t id[16])
{
    if (!reset_loaded || steadkey_runtime_read_only() || !pin_vault_is_unlocked()) return false;
    steadkey_result rc = STEADKEY_OK;
    if (steadkey_device_reset_pending()) {
        if (job.operation != operation) return false;
        /* The auth layer owns the distinct confirmation grant for a retry.
         * Continue the original durable operation rather than replacing it. */
    } else {
        device_reset_record next = {.operation = operation, .phase = RESET_PENDING,
            .stage = operation == STEADKEY_RESET_SETTINGS ? RESET_SETTINGS_STAGE : RESET_RECORDS};
#ifdef STEADKEY_RESET_KEEP_BONDS_FIXTURE
        next.preserve_bonds = 1;
#endif
        if (operation == STEADKEY_ERASE_ALL && !next.preserve_bonds) next.stage = RESET_VAULT;
        memcpy(next.id, id, sizeof(next.id));
        rc = save_job(&next);
        if (rc == STEADKEY_OK && next.stage == RESET_VAULT)
            factory_continue_at = platform_time_us() + factory_report_us;
    }
    reset_worker_failed = rc != STEADKEY_OK;
    reset_worker_running = rc == STEADKEY_OK;
    return reset_worker_running;
}

static steadkey_result clear_main_pin_groups(void)
{
    for (char area = 'a'; area <= 'b'; ++area) {
        for (record_banked_group group = RECORD_BANK_LOGIN; group < RECORD_BANK_GROUP_COUNT; ++group) {
            steadkey_result rc;
            do { rc = record_banked_delete_first(group, area); } while (rc == STEADKEY_OK);
            if (rc != STEADKEY_CURSOR_END) return rc;
        }
    }
    return STEADKEY_OK;
}

static steadkey_result clear_card_records(void)
{
    steadkey_result rc = piv_records_clear();
    if (rc != STEADKEY_OK) return rc;
    rc = pgp_state_delete();
    if (rc != STEADKEY_OK && rc != STEADKEY_ERR_OPENPGP_STATE_NOT_FOUND) return rc;
    return usb_otp_slots_reset();
}

static steadkey_result finish_job(void)
{
    device_reset_record done = job;
    done.phase = RESET_COMPLETE;
    return save_job(&done);
}

static steadkey_result advance(void)
{
    steadkey_result rc;
    if (job.operation == STEADKEY_ERASE_ALL && !job.preserve_bonds) {
        if (platform_time_us() < factory_continue_at) return STEADKEY_OK;
        if (job.stage != RESET_VAULT_VERIFIED) {
            /* Older jobs can resume here too. Erase the entire partition,
             * not just those records known to a particular firmware. */
            job.stage = RESET_VAULT;
            rc = vault_erase_all();
            if (rc != STEADKEY_OK) return rc;
            /* The old journal was in Vault: don't write it back. Keep
             * the live session and old root only until bond cleanup. */
            job.stage = RESET_VAULT_VERIFIED;
            factory_continue_at = platform_time_us() + factory_report_us;
            return STEADKEY_OK;
        }
        if (!relay_is_ready()) return STEADKEY_OK;
        rc = protection_bonds_reset(true, false);
        if (rc != STEADKEY_OK) return rc;
        root_service_close();
        job.phase = RESET_COMPLETE;
        return STEADKEY_OK;
    }
    switch (job.stage) {
    case RESET_RECORDS:
        rc = clear_main_pin_groups();
        if (rc == STEADKEY_OK) rc = oath_reset();
        break;
    case RESET_AUXILIARY:
        rc = clear_card_records();
        break;
    case RESET_PUBLISH:
        rc = fido_reset_records();
        if (rc == STEADKEY_OK) rc = root_service_reset_user_domains(job.id, false);
        if (rc == STEADKEY_OK) steadkey_item_catalog_changed();
        break;
    case RESET_SETTINGS_STAGE:
        if (job.operation == STEADKEY_CLEAR_USER_DATA) return finish_job();
        rc = steadkey_settings_clear();
        break;
    case RESET_BONDS:
        if (job.operation != STEADKEY_CLEAR_USER_DATA && !steadkey_settings_set_wireless(true))
            return STEADKEY_ERR_IO_FAILURE;
        if (protection_bonds_reset(job.operation == STEADKEY_ERASE_ALL, job.preserve_bonds) != STEADKEY_OK)
            return STEADKEY_ERR_IO_FAILURE;
        if (job.operation == STEADKEY_ERASE_ALL) {
            rc = steadkey_settings_clear();
            if (rc == STEADKEY_OK) rc = steadkey_autofill_forget_clients();
            if (rc != STEADKEY_OK) return rc;
        }
        return finish_job();
    default:
        return STEADKEY_ERR_RECORD_FORMAT_INVALID;
    }
    if (rc == STEADKEY_OK) {
        device_reset_record next = job;
        ++next.stage;
        rc = save_job(&next);
    }
    return rc;
}

steadkey_result steadkey_device_fido_reset_admission(void)
{
    if (steadkey_runtime_read_only() || !reset_loaded || steadkey_device_reset_pending() ||
        steadkey_device_reset_restarting() || steadkey_device_backup_active(platform_time_us()))
        return STEADKEY_ERR_FIDO_RESET_UNAVAILABLE;
    steadkey_result rc = fido_can_reset();
    return rc == STEADKEY_OK ? STEADKEY_OK :
           rc == STEADKEY_ERR_NAMESPACE_NOT_EMPTY || rc == STEADKEY_ERR_PIN_CHANGE_IN_PROGRESS ?
           STEADKEY_ERR_FIDO_RESET_BLOCKED : STEADKEY_ERR_FIDO_RESET_UNAVAILABLE;
}

static steadkey_result finish_fido(void)
{
    steadkey_result rc = fido_reset_records();
    if (rc == STEADKEY_OK) rc = root_service_reset_fido(job.id);
    return rc == STEADKEY_OK ? finish_job() : rc;
}

steadkey_result steadkey_device_fido_reset(void)
{
    steadkey_result rc = steadkey_device_fido_reset_admission();
    if (rc != STEADKEY_OK) return rc;
    device_reset_record next = {.operation = STEADKEY_RESET_FIDO, .phase = RESET_PENDING, .stage = RESET_BONDS};
    if (RANDOM_ARRAY(next.id) != STEADKEY_OK || save_job(&next) != STEADKEY_OK)
        return STEADKEY_ERR_FIDO_RESET_UNAVAILABLE;
    rc = finish_fido();
    steadkey_close_credential_sessions();
    schedule_restart(INT64_C(1000000));
    return rc == STEADKEY_OK ? STEADKEY_OK : STEADKEY_ERR_FIDO_RESET_UNAVAILABLE;
}

bool steadkey_device_reset_step(int64_t now)
{
    if (steadkey_device_reset_restarting()) return restart_due(now);
    steadkey_reset_approval approval;
    const steadkey_reset_take_result approval_status = steadkey_reset_confirmation_take(&approval);
    if (approval_status == STEADKEY_ERR_RESET_APPROVAL_SESSION_GONE) return false;
    if (approval_status == STEADKEY_RESET_APPROVED) {
        const bool started = start_approved(approval.operation, approval.token);
        mbedtls_platform_zeroize(&approval, sizeof(approval));
        if (!started) return false;
        steadkey_revoke_fido_grants();
        steadkey_clear_autofill_session();
        steadkey_item_view_clear_all(steadkey_item_view_grants());
        steadkey_oath_web_clear();
        steadkey_device_backup_abort();
    }
    if (!reset_worker_running ||
        (job.operation != STEADKEY_RESET_FIDO && job.operation != STEADKEY_CLEAR_USER_DATA &&
         job.stage == RESET_BONDS && !relay_is_ready())) return false;
#ifdef STEADKEY_RESET_KEEP_BONDS_FIXTURE
    if (now < reset_fixture_checkpoint_until) return false;
    const uint8_t previous_stage = job.stage;
#endif
    const steadkey_result rc = job.operation == STEADKEY_RESET_FIDO ? finish_fido() : advance();
#ifdef STEADKEY_RESET_KEEP_BONDS_FIXTURE
    if (rc == STEADKEY_OK && job.stage != previous_stage && previous_stage == RESET_RECORDS)
        reset_fixture_checkpoint_until = now + INT64_C(2000000);
#endif
    if (rc != STEADKEY_OK || job.phase == RESET_COMPLETE) {
        reset_worker_running = false;
        reset_worker_failed = rc != STEADKEY_OK;
        if (rc == STEADKEY_OK) schedule_restart(INT64_C(3000000));
        else platform_report_reset_failure(job.stage, rc);
    }
    return false;
}
