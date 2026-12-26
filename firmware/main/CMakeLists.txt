idf_component_register(
    SRCS "usecase/local_input_policy.c" "input/local_buttons.c" "input/button_dispatch.c" "state_machine/light_state.c" "auth/physical_touch.c" "protocol/cbor.c" "protocol/ctap_wire.c" "auth/item_view_grants.c" "common/public_suffix.c" "app.c" "bootstrap.c" "hal/oath_crypto.c" "auth/oath_session.c" "usecase/oath.c" "root_key/root_service.c" "record/record_crypto.c" "protocol/private_pin.c" "protocol/fido_cbor.c" "protocol/client_pin.c" "protocol/private_passkey.c" "protocol/private_oath.c" "protocol/private_confirmation.c" "auth/credential_sessions.c" "usecase/device_reset.c" "usecase/device_backup.c" "protocol/private_reset.c" "record/device_reset_record.c" "usecase/settings.c" "usecase/shortcut.c" "usecase/device.c" "hal/crypto.c" "hal/mlkem768.c" "hal/random.c" "protocol/private_record.c" "protocol/private_fragments.c" "auth/private_session.c" "auth/ctap_grants.c" "auth/ctap_token.c" "auth/fido_access.c" "auth/autofill_session.c" "auth/ctap_pin_protocol.c" "auth/private_management.c" "protocol/private_message.c" "protocol/private_dispatch.c" ${STEADKEY_BOARD_SOURCES} ${STEADKEY_BOARD_APPLICATION}
         ${STEADKEY_BOARD_VAULT_STORAGE} "record/record_utils.c" "record/banked_record.c" "record/passkey_record.c" "record/pin_record.c" "usecase/pin_vault.c" "usecase/fido.c" "record/totp_record.c" "record/login_record.c" "record/note_record.c" "record/shortcut_record.c" "record/settings_record.c" "record/boot_record.c" "record/oath_id_record.c" "record/autofill_client_record.c" "record/fido_record.c" "record/u2f_record.c" "record/pgp_record.c" "record/piv_record.c" "record/usb_otp_record.c" "record/card_record.c" "protocol/private_items.c" "protocol/item_wire.c" "protocol/private_backup.c" "protocol/private_autofill.c" "protocol/private_settings.c" "usecase/item_access.c" "usecase/login.c" "usecase/card.c" "usecase/note.c" "usecase/autofill.c" "auth/autofill_selection.c"
         "../platform/tinyusb/usb_capabilities.c" "../platform/common/crypto_psa.c" "../platform/common/nist.c" "../platform/common/entropy_fallback.c"
    PRIV_INCLUDE_DIRS "." "${STEADKEY_BOARD_DIR}" ${STEADKEY_BOARD_EXTRA_INCLUDES}
        "../platform/esp-idf" "../platform/tinyusb"
    PRIV_REQUIRES app_update bootloader_support bt efuse esp_driver_gpio esp_hw_support esp_pm esp_timer mbedtls
                  nvs_flash esp_partition spi_flash esp_driver_rmt esp_driver_touch_sens
)
include("../cmake/curve25519.cmake")
steadkey_add_curve25519(${COMPONENT_LIB} "${CMAKE_CURRENT_LIST_DIR}")

if(CONFIG_STEADKEY_RESET_KEEP_BONDS_FIXTURE)
    target_compile_definitions(${COMPONENT_LIB} PRIVATE STEADKEY_RESET_KEEP_BONDS_FIXTURE=1)
endif()
if(CONFIG_STEADKEY_TRANSPORT_BLE AND STEADKEY_BOARD_BLE_SOURCES)
    target_compile_definitions(${COMPONENT_LIB} PRIVATE STEADKEY_APP_BLE=1)
    target_sources(${COMPONENT_LIB} PRIVATE "transport/ble.c" "protocol/ble_frames.c" "protocol/ble_dispatch.c" "auth/ble_access.c" "auth/ble_runtime.c" ${STEADKEY_BOARD_BLE_SOURCES})
elseif(STEADKEY_BOARD_BLE_DISABLED_SOURCES)
    target_sources(${COMPONENT_LIB} PRIVATE ${STEADKEY_BOARD_BLE_DISABLED_SOURCES})
endif()
if(CONFIG_STEADKEY_TRANSPORT_USB)
    target_compile_definitions(${COMPONENT_LIB} PRIVATE STEADKEY_APP_USB=1)
    target_compile_definitions(${COMPONENT_LIB} PRIVATE STEADKEY_USB_WEB=1)
    target_sources(${COMPONENT_LIB} PRIVATE "protocol/usb_private.c")
    if(NOT CONFIG_STEADKEY_TRANSPORT_BLE)
        target_sources(${COMPONENT_LIB} PRIVATE "protocol/ble_frames.c")
    endif()
    include("${STEADKEY_BOARD_USB_CMAKE}")
    steadkey_board_add_usb(${COMPONENT_LIB})
    set(card_provider "$ENV{IDF_PATH}/components/mbedtls/mbedtls/tf-psa-crypto/drivers/builtin")
    target_include_directories(${COMPONENT_LIB} PRIVATE "${card_provider}/include" "${card_provider}/src")
    if(CONFIG_STEADKEY_TRANSPORT_BLE AND STEADKEY_BOARD_USB_BLE_SOURCES)
        target_sources(${COMPONENT_LIB} PRIVATE ${STEADKEY_BOARD_USB_BLE_SOURCES})
    endif()
endif()
target_compile_definitions(${COMPONENT_LIB} PRIVATE
    LFS_NO_DEBUG LFS_NO_WARN LFS_NO_ERROR
    STEADKEY_FLASH_MIB=${STEADKEY_FLASH_MIB}
    ${STEADKEY_BOARD_VAULT_LIMITS_${STEADKEY_FLASH_MIB}})
if(NOT CONFIG_STEADKEY_TRANSPORT_BLE AND NOT CONFIG_STEADKEY_TRANSPORT_USB)
    message(FATAL_ERROR "Enable at least one transport: CONFIG_STEADKEY_TRANSPORT_BLE or CONFIG_STEADKEY_TRANSPORT_USB")
endif()
target_compile_definitions(${COMPONENT_LIB} PRIVATE STEADKEY_SECURE_NOTES=1)
target_link_libraries(${COMPONENT_LIB} INTERFACE "-Wl,-u,steadkey_image")
# Linker intercept: routes mbedTLS PSA external entropy through SteadKey's HAL random service.
# Provider: boards/<board>/entropy.c (__wrap_mbedtls_psa_external_get_random); enabled in all IDF builds.
target_link_libraries(${COMPONENT_LIB} INTERFACE "-Wl,--wrap=mbedtls_psa_external_get_random")
target_link_options(${COMPONENT_LIB} INTERFACE ${STEADKEY_BOARD_LINK_OPTIONS})
target_sources(${COMPONENT_LIB} PRIVATE ${STEADKEY_BOARD_PROTECTION_BONDS}
    ${STEADKEY_BOARD_RUNTIME})
target_include_directories(${COMPONENT_LIB} PRIVATE "$ENV{IDF_PATH}/components/bootloader_support/private_include")
steadkey_target_guard_app_startup(${COMPONENT_LIB})

# Linker intercept (observability only): counts NimBLE HCI ACL credits without altering transport.
# Provider: ${STEADKEY_BOARD_BLE_CREDIT_TRACE} (__wrap_ble_hs_hci_evt_process, __wrap_ble_transport_to_ll_acl_impl).
# Enabled when CONFIG_STEADKEY_OBSERVABILITY=y and CONFIG_STEADKEY_TRANSPORT_BLE=y.
if(CONFIG_STEADKEY_OBSERVABILITY AND CONFIG_STEADKEY_TRANSPORT_BLE AND STEADKEY_BOARD_BLE_CREDIT_TRACE)
    target_compile_definitions(${COMPONENT_LIB} PRIVATE STEADKEY_BLE_CREDIT_TRACE=1)
    target_sources(${COMPONENT_LIB} PRIVATE ${STEADKEY_BOARD_BLE_CREDIT_TRACE})
    target_include_directories(${COMPONENT_LIB} PRIVATE "${STEADKEY_FIRMWARE}/fixtures/observability")
    target_link_options(${COMPONENT_LIB} INTERFACE "LINKER:--wrap=ble_hs_hci_evt_process"
                                                        "LINKER:--wrap=ble_transport_to_ll_acl_impl")
endif()

if(COMMAND steadkey_test_trace_business)
    steadkey_test_trace_business(${COMPONENT_LIB})
    steadkey_test_trace_values(${COMPONENT_LIB} INTERFACE)
    steadkey_test_trace_protocol(${COMPONENT_LIB})
endif()
# Linker intercepts (test-only trace): observe private message RX and CCID polling.
# Providers: test-support/board_trace_uart.c (__wrap_steadkey_private_receive) and
#            test-support/board_trace_ccid.c (__wrap_usb_ccid_poll).
# Enabled only when STEADKEY_BOARD_TRACE_TEST is set by a test board.
if(STEADKEY_BOARD_TRACE_TEST)
    target_sources(${COMPONENT_LIB} PRIVATE "${STEADKEY_BUSINESS_TRACE_DIR}/board_trace_uart.c")
    if(CONFIG_STEADKEY_TRANSPORT_BLE)
        target_link_options(${COMPONENT_LIB} INTERFACE "LINKER:--wrap=steadkey_private_receive")
    endif()
    if(CONFIG_STEADKEY_TRANSPORT_USB)
        target_sources(${COMPONENT_LIB} PRIVATE "${STEADKEY_BUSINESS_TRACE_DIR}/board_trace_ccid.c")
        target_link_options(${COMPONENT_LIB} INTERFACE "LINKER:--wrap=usb_ccid_poll")
    endif()
endif()

# S3 BOOT and USB reply timing uses the existing physical trace build/console.
if(STEADKEY_BOARD_TRACE_TEST AND STEADKEY_BOARD STREQUAL "esp32-s3" AND CONFIG_STEADKEY_TRANSPORT_USB)
    target_sources(${COMPONENT_LIB} PRIVATE "${STEADKEY_BUSINESS_TRACE_DIR}/usb_touch_trace.c")
    target_link_options(${COMPONENT_LIB} INTERFACE "LINKER:--wrap=board_hardware_init"
        "LINKER:--wrap=steadkey_usb_ctaphid_dispatch" "LINKER:--wrap=wait_for_confirmation"
        "LINKER:--wrap=local_buttons_take" "LINKER:--wrap=usb_hid_send")
endif()

# Explicit physical-button fixture; never runs SteadKey startup or touches Vault.
if(STEADKEY_PROFILE STREQUAL "button-regression")
    if(NOT STEADKEY_BOARD STREQUAL "esp32-s3" OR NOT STEADKEY_ALLOW_TEST_FIRMWARE OR
       NOT CONFIG_ESP_CONSOLE_USB_SERIAL_JTAG)
        message(FATAL_ERROR "Button regression requires an isolated S3 test build with USB serial console")
    endif()
    target_sources(${COMPONENT_LIB} PRIVATE
        "${STEADKEY_FIRMWARE}/fixtures/esp32-s3/button_fixture.c")
    set(STEADKEY_BUTTON_FIXTURE_START "0" CACHE STRING "Button fixture start: 0 for all, 8 for hold only")
    if(NOT STEADKEY_BUTTON_FIXTURE_START MATCHES "^(0|8)$")
        message(FATAL_ERROR "Button fixture start must be 0 or 8")
    endif()
    target_compile_definitions(${COMPONENT_LIB} PRIVATE STEADKEY_BUTTON_FIXTURE_START=${STEADKEY_BUTTON_FIXTURE_START})
    target_link_libraries(${COMPONENT_LIB} INTERFACE "-Wl,--wrap=app_main")
endif()
