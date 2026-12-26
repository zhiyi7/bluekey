#include "bootstrap.h"
#include "hal/protection_bonds.h"
#include "root_key/root_service.h"
#include "usecase/device_reset.h"
#include "usecase/oath.h"
#include "usecase/pin_vault.h"
#include "usecase/shortcut.h"
#include "hal/board_hardware.h"
#include "input/local_buttons.h"
#include "hal/crypto.h"
#include "hal/platform_runtime.h"
#include "hal/random.h"
#include "usecase/settings.h"
#include "usecase/local_input_policy.h"
#include "usecase/otp_slot.h"

static bool available;
static bool crypto_ready;

steadkey_result steadkey_runtime_initialize(void)
{
    available = false;
    pin_vault_lock();
    root_service_close();
    steadkey_result rc = root_service_start();
    if (rc != STEADKEY_OK) {
        platform_report_startup(STEADKEY_STARTUP_ROOT_FAILED, rc);
        return rc;
    }
    rc = steadkey_device_reset_initialize();
    if (rc != STEADKEY_OK) {
        root_service_close();
        platform_report_startup(STEADKEY_STARTUP_RESET_STATE_FAILED, rc);
        return rc;
    }
    available = true;
    if (!steadkey_device_reset_pending()) {
        rc = pin_vault_resume_change();
        if (rc != STEADKEY_OK)
            platform_report_startup(STEADKEY_STARTUP_PIN_MIGRATION_PENDING, rc);
        rc = oath_bootstrap();
        if (rc != STEADKEY_OK)
            platform_report_startup(STEADKEY_STARTUP_OATH_MIGRATION_PENDING, rc);
    }
    return STEADKEY_OK;
}

bool steadkey_bootstrap_hardware(bool allow_crypto_failure)
{
    board_hardware_init();
    const steadkey_result crypto = steadkey_crypto_init();
    crypto_ready = (crypto == STEADKEY_OK);
    if (!crypto_ready && !allow_crypto_failure) {
        platform_report_startup(STEADKEY_STARTUP_CRYPTO_FAILED, crypto);
        return false;
    }
    return true;
}

steadkey_bootstrap_outcome steadkey_bootstrap_start(bool allow_crypto_failure, bool require_entropy, bool skip_vault)
{
    if (!steadkey_bootstrap_hardware(allow_crypto_failure)) return STEADKEY_BOOTSTRAP_FAILED;
    const steadkey_result entropy = crypto_ready ? random_init() : STEADKEY_ERR_STATE_CONFLICT;
    if (entropy != STEADKEY_OK && require_entropy) {
        platform_report_startup(STEADKEY_STARTUP_ENTROPY_REQUIRED, entropy);
        return STEADKEY_BOOTSTRAP_FAILED;
    }
    if (entropy != STEADKEY_OK && !allow_crypto_failure)
        platform_report_startup(STEADKEY_STARTUP_ENTROPY_DEGRADED, entropy);
    if (!skip_vault) {
        if (entropy == STEADKEY_OK || !allow_crypto_failure) (void)steadkey_runtime_initialize();
        steadkey_load_settings();
    }
#ifdef STEADKEY_APP_BLE
    if (!local_buttons_start(false, STEADKEY_BLE_RADIO_HOLD_MS, STEADKEY_OTP_SLOT_2_HOLD_MS)) return STEADKEY_BOOTSTRAP_FAILED;
#elif defined(STEADKEY_USB_OTP)
#ifdef STEADKEY_USB_WEB
    if (!local_buttons_start(false, 0, STEADKEY_OTP_SLOT_2_HOLD_MS)) return STEADKEY_BOOTSTRAP_FAILED;
#else
    if (!local_buttons_start(true, 0, STEADKEY_OTP_SLOT_2_HOLD_MS)) return STEADKEY_BOOTSTRAP_FAILED;
#endif
#else
    if (!local_buttons_start(true, 0, 0)) return STEADKEY_BOOTSTRAP_FAILED;
#endif
    return STEADKEY_BOOTSTRAP_READY;
}

bool steadkey_runtime_initialize_bonds(void)
{
    const steadkey_result result = available ? protection_bonds_initialize() : STEADKEY_ERR_STATE_CONFLICT;
    if (result != STEADKEY_OK) platform_report_startup(STEADKEY_STARTUP_BONDS_FAILED, result);
    return result == STEADKEY_OK;
}

bool steadkey_runtime_available(void) { return available; }
bool steadkey_runtime_read_only(void) { return !available; }

void steadkey_runtime_lock(void)
{
    steadkey_shortcut_revoke();
    pin_vault_lock();
}
