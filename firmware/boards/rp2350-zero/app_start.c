#include "app.h"
#include "hal/platform_runtime.h"
#include "state_machine/light_state.h"
#include "protocol/usb_dispatch.h"

bool bluekey_app_board_prepare(void) { return true; }
void bluekey_app_board_startup_failed(void) {}

void bluekey_app_board_start_usb(int64_t boot_time)
{
#ifndef BLUEKEY_CCID_FIXTURE
    board_startup_indicator(false, platform_time_us());
#endif
    bluekey_usb_worker_start(boot_time);
    bluekey_app_usb_loop();
}

int main(void)
{
    bluekey_app_run((bluekey_app_start_options){
        .allow_crypto_failure = true,
        .initialize_usb_session = true,
#ifdef BLUEKEY_CCID_FIXTURE
        .skip_vault = true,
#endif
    });
    return 0;
}
