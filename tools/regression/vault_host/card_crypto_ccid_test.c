/* Verify card_crypto.c services CCID waits and aborts cleanly on reset/detach. */
#include "hal/card_crypto.h"
#include "common/card_key.h"
#include "hal/platform_wait.h"
#include "psa/crypto.h"

#include <assert.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

static unsigned wait_calls;
static bool link_reset, card_active = true;

void platform_wait_service(void) { ++wait_calls; }
bool platform_link_reset_pending(void) { return link_reset; }
bool usb_ccid_card_active(void) { return card_active; }

int main(void)
{
    assert(psa_crypto_init() == PSA_SUCCESS);
    uint8_t key[CARD_KEY_MAX];
    uint8_t zero[CARD_KEY_MAX] = {0};

    wait_calls = 0;
    link_reset = false;
    card_active = true;
    assert(steadkey_rsa_generate(256, key) == STEADKEY_OK);
    assert(wait_calls > 0);

    wait_calls = 0;
    link_reset = true;
    memset(key, 0xa5, sizeof(key));
    assert(steadkey_rsa_generate(256, key) == STEADKEY_ERR_CRYPTO_OPERATION_FAILED);
    assert(wait_calls > 0 && !memcmp(key, zero, card_rsa_key_size(256)));

    wait_calls = 0;
    link_reset = false;
    card_active = false;
    memset(key, 0xa5, sizeof(key));
    assert(steadkey_rsa_generate(256, key) == STEADKEY_ERR_CRYPTO_OPERATION_FAILED);
    assert(wait_calls > 0 && !memcmp(key, zero, card_rsa_key_size(256)));

    puts("PASS card_crypto CCID wait service and reset/inactive abort");
    return 0;
}
