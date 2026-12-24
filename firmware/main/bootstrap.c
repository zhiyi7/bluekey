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

bluekey_result bluekey_runtime_initialize(void)
{
    available = false;
    pin_vault_lock();
    root_service_close();
    bluekey_result rc = root_service_start();
    if (rc != BLUEKEY_OK) {
        platform_report_startup(BLUEKEY_STARTUP_ROOT_FAILED, rc);
        return rc;
    }
    rc = bluekey_device_reset_initialize();
    if (rc != BLUEKEY_OK) {
        root_service_close();
        platform_report_startup(BLUEKEY_STARTUP_RESET_STATE_FAILED, rc);
        return rc;
    }
    available = true;
    if (!bluekey_device_reset_pending()) {
        rc = pin_vault_resume_change();
        if (rc != BLUEKEY_OK)
            platform_report_startup(BLUEKEY_STARTUP_PIN_MIGRATION_PENDING, rc);
        rc = oath_bootstrap();
        if (rc != BLUEKEY_OK)
            platform_report_startup(BLUEKEY_STARTUP_OATH_MIGRATION_PENDING, rc);
    }
    return BLUEKEY_OK;
}

bool bluekey_bootstrap_hardware(bool allow_crypto_failure)
{
    board_hardware_init();
    const bluekey_result crypto = bluekey_crypto_init();
    crypto_ready = (crypto == BLUEKEY_OK);
    if (!crypto_ready && !allow_crypto_failure) {
        platform_report_startup(BLUEKEY_STARTUP_CRYPTO_FAILED, crypto);
        return false;
    }
    return true;
}

bluekey_bootstrap_outcome bluekey_bootstrap_start(bool allow_crypto_failure, bool require_entropy, bool skip_vault)
{
    if (!bluekey_bootstrap_hardware(allow_crypto_failure)) return BLUEKEY_BOOTSTRAP_FAILED;
    const bluekey_result entropy = crypto_ready ? random_init() : BLUEKEY_ERR_STATE_CONFLICT;
    if (entropy != BLUEKEY_OK && require_entropy) {
        platform_report_startup(BLUEKEY_STARTUP_ENTROPY_REQUIRED, entropy);
        return BLUEKEY_BOOTSTRAP_FAILED;
    }
    if (entropy != BLUEKEY_OK && !allow_crypto_failure)
        platform_report_startup(BLUEKEY_STARTUP_ENTROPY_DEGRADED, entropy);
    if (!skip_vault) {
        if (entropy == BLUEKEY_OK || !allow_crypto_failure) (void)bluekey_runtime_initialize();
        bluekey_load_settings();
    }
#ifdef BLUEKEY_APP_BLE
    if (!local_buttons_start(false, BLUEKEY_BLE_RADIO_HOLD_MS, BLUEKEY_OTP_SLOT_2_HOLD_MS)) return BLUEKEY_BOOTSTRAP_FAILED;
#elif defined(BLUEKEY_USB_OTP)
#ifdef BLUEKEY_USB_WEB
    if (!local_buttons_start(false, 0, BLUEKEY_OTP_SLOT_2_HOLD_MS)) return BLUEKEY_BOOTSTRAP_FAILED;
#else
    if (!local_buttons_start(true, 0, BLUEKEY_OTP_SLOT_2_HOLD_MS)) return BLUEKEY_BOOTSTRAP_FAILED;
#endif
#else
    if (!local_buttons_start(true, 0, 0)) return BLUEKEY_BOOTSTRAP_FAILED;
#endif
    return BLUEKEY_BOOTSTRAP_READY;
}

bool bluekey_runtime_initialize_bonds(void)
{
    const bluekey_result result = available ? protection_bonds_initialize() : BLUEKEY_ERR_STATE_CONFLICT;
    if (result != BLUEKEY_OK) platform_report_startup(BLUEKEY_STARTUP_BONDS_FAILED, result);
    return result == BLUEKEY_OK;
}

bool bluekey_runtime_available(void) { return available; }
bool bluekey_runtime_read_only(void) { return !available; }

void bluekey_runtime_lock(void)
{
    bluekey_shortcut_revoke();
    pin_vault_lock();
}
