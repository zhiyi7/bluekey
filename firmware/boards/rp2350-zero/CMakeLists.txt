cmake_minimum_required(VERSION 3.21)
set(PICO_BOARD waveshare_rp2350_zero)
set(PICO_PLATFORM rp2350-arm-s)
set(STEADKEY_FLASH_MIB 4 CACHE STRING "RP2350 Flash capacity in MiB")
if(NOT STEADKEY_FLASH_MIB MATCHES "^(2|4)$")
    message(FATAL_ERROR "RP2350 requires 2 or 4 MiB Flash")
endif()
math(EXPR PICO_FLASH_SIZE_BYTES "${STEADKEY_FLASH_MIB} * 1024 * 1024")
include("${PICO_SDK_PATH}/external/pico_sdk_import.cmake")
project(steadkey_rp2350_zero C CXX ASM)
pico_sdk_init()
option(STEADKEY_CCID_FIXTURE "Expose a CCID transport without card applications for USB verification" OFF)
option(STEADKEY_OATH_FIXTURE "Expose synthetic USB OATH accounts without mounting Vault" OFF)
option(STEADKEY_PIV_FIXTURE "Expose test PIV signing slots without mounting Vault" OFF)
option(STEADKEY_OPENPGP_FIXTURE "Expose USB OpenPGP test slots without mounting Vault" OFF)
option(STEADKEY_ALLOW_TEST_FIRMWARE "Allow a test image in an isolated build directory" OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
set(steadkey_fixture OFF)
if(STEADKEY_CCID_FIXTURE OR STEADKEY_OATH_FIXTURE OR STEADKEY_PIV_FIXTURE OR STEADKEY_OPENPGP_FIXTURE)
    set(steadkey_fixture ON)
    if(NOT STEADKEY_ALLOW_TEST_FIRMWARE)
        message(FATAL_ERROR "Test firmware requires -DSTEADKEY_ALLOW_TEST_FIRMWARE=ON in a separate build directory")
    endif()
endif()
option(STEADKEY_DISABLE_USB_BOOTSEL "Disable the USB CTAPHID command that reboots into BOOTSEL without physical keys" OFF)

set(ENABLE_PROGRAMS OFF CACHE BOOL "" FORCE)
set(ENABLE_TESTING OFF CACHE BOOL "" FORCE)
set(GEN_FILES ON CACHE BOOL "" FORCE)
add_compile_definitions(TF_PSA_CRYPTO_USER_CONFIG_FILE="steadkey_psa_config.h")
include_directories("${CMAKE_CURRENT_SOURCE_DIR}")
add_subdirectory("${TF_PSA_CRYPTO_SOURCE}" psa)

include("../../cmake/usb-sources.cmake")
include("../../cmake/usb-identity.cmake")
# Keep the Web interface out of isolated card fixtures.
set(common
    usecase/local_input_policy input/local_buttons input/button_dispatch state_machine/light_state auth/physical_touch protocol/cbor protocol/ctap_wire
    hal/crypto hal/random usecase/settings usecase/shortcut bootstrap hal/oath_crypto auth/oath_session
    usecase/oath record/record_crypto root_key/root_service record/record_utils record/banked_record
    record/passkey_record record/pin_record usecase/pin_vault usecase/fido record/totp_record record/login_record
    record/shortcut_record record/settings_record record/boot_record record/oath_id_record
    record/autofill_client_record record/fido_record record/u2f_record record/pgp_record record/piv_record
    record/usb_otp_record protocol/fido_cbor protocol/client_pin auth/credential_sessions usecase/device_reset
    usecase/device_backup record/device_reset_record usecase/device usecase/item_access usecase/autofill
    auth/item_view_grants auth/private_session auth/ctap_grants auth/ctap_token auth/fido_access
    auth/autofill_session auth/ctap_pin_protocol auth/private_management protocol/private_message)
if(NOT steadkey_fixture)
    list(APPEND common protocol/usb_private protocol/ble_frames protocol/private_record
        protocol/private_fragments protocol/private_dispatch protocol/private_confirmation
        protocol/private_pin protocol/private_oath protocol/private_passkey protocol/private_settings
        protocol/private_reset protocol/private_backup protocol/private_items protocol/item_wire
        protocol/private_autofill auth/autofill_selection hal/mlkem768 common/public_suffix
        usecase/login usecase/card usecase/note record/card_record record/note_record)
endif()
list(TRANSFORM common PREPEND "${main}/")
list(TRANSFORM common APPEND ".c")
add_executable(steadkey_rp2350_zero
    ${common} "${main}/app.c" ../../platform/common/entropy_fallback.c ../../platform/common/nist.c app_start.c gpio.c runtime.c security.c crypto_rp2350.c sha256_hw.c platform_capabilities.c vault_storage_lfs.c
    button_input.c "../../platform/common/button_gesture.c"
    usb_platform.c "../../platform/tinyusb/usb_capabilities.c" ${STEADKEY_USB_BASE_SOURCES}
    "${LITTLEFS_SOURCE}/lfs.c" "${LITTLEFS_SOURCE}/lfs_util.c")
include("../../cmake/curve25519.cmake")
steadkey_add_curve25519(steadkey_rp2350_zero "${main}")
steadkey_configure_usb_identity(steadkey_rp2350_zero)
if(STEADKEY_CCID_FIXTURE OR STEADKEY_OATH_FIXTURE OR STEADKEY_PIV_FIXTURE OR STEADKEY_OPENPGP_FIXTURE)
    target_sources(steadkey_rp2350_zero PRIVATE ${STEADKEY_USB_CCID_SOURCES})
    target_compile_definitions(steadkey_rp2350_zero PRIVATE STEADKEY_CCID_FIXTURE=1 STEADKEY_USB_CCID=1)
endif()
if(NOT steadkey_fixture)
    target_sources(steadkey_rp2350_zero PRIVATE ${STEADKEY_USB_CCID_SOURCES} ${STEADKEY_USB_APPS_SOURCES})
    target_compile_definitions(steadkey_rp2350_zero PRIVATE STEADKEY_USB_WEB=1 STEADKEY_USB_CCID=1 STEADKEY_USB_OATH=1 STEADKEY_USB_PIV=1 STEADKEY_USB_OPENPGP=1 STEADKEY_USB_U2F=1 STEADKEY_USB_OTP=1)
endif()
if(STEADKEY_OATH_FIXTURE)
    target_sources(steadkey_rp2350_zero PRIVATE "../../fixtures/rp2350-zero/usb_oath_fixture.c" "${main}/protocol/oath_apdu.c" "${main}/protocol/oath_wire.c")
    target_compile_definitions(steadkey_rp2350_zero PRIVATE STEADKEY_OATH_FIXTURE=1)
endif()
if(STEADKEY_PIV_FIXTURE)
    target_sources(steadkey_rp2350_zero PRIVATE "../../fixtures/rp2350-zero/usb_piv_fixture.c")
    target_compile_definitions(steadkey_rp2350_zero PRIVATE STEADKEY_PIV_FIXTURE=1)
endif()
if(STEADKEY_OPENPGP_FIXTURE)
    target_sources(steadkey_rp2350_zero PRIVATE "../../fixtures/rp2350-zero/usb_openpgp_fixture.c")
    target_compile_definitions(steadkey_rp2350_zero PRIVATE STEADKEY_OPENPGP_FIXTURE=1)
endif()
# Never compile the host-triggered ROM path into a daily image.
if(STEADKEY_DISABLE_USB_BOOTSEL OR NOT steadkey_fixture)
    target_compile_definitions(steadkey_rp2350_zero PRIVATE STEADKEY_DISABLE_USB_BOOTSEL=1)
endif()
target_include_directories(steadkey_rp2350_zero PRIVATE
    "${main}" "../../platform/tinyusb" "${LITTLEFS_SOURCE}" "${TF_PSA_CRYPTO_SOURCE}/drivers/builtin/include" "${TF_PSA_CRYPTO_SOURCE}/drivers/builtin/src"
    "${TF_PSA_CRYPTO_SOURCE}/platform/include")
target_compile_definitions(steadkey_rp2350_zero PRIVATE STEADKEY_FLASH_MIB=${STEADKEY_FLASH_MIB} STEADKEY_USB_DEVICE=1 STEADKEY_APP_USB=1
    PICO_FLASH_SIZE_BYTES=${PICO_FLASH_SIZE_BYTES} STEADKEY_SECURE_NOTES=0 CREDENTIAL_CAPACITY=256

    PICO_STACK_SIZE=0x8000 LFS_NO_DEBUG LFS_NO_WARN LFS_NO_ERROR)
target_link_libraries(steadkey_rp2350_zero PRIVATE tfpsacrypto pico_stdlib pico_unique_id
    hardware_flash hardware_pio hardware_sha256 hardware_watchdog hardware_sync hardware_resets tinyusb_device)
target_link_options(steadkey_rp2350_zero PRIVATE
    "LINKER:--wrap=mbedtls_psa_external_get_random"
    "LINKER:--wrap=mbedtls_sha256_starts"
    "LINKER:--wrap=mbedtls_sha256_update"
    "LINKER:--wrap=mbedtls_sha256_finish"
    "LINKER:--wrap=mbedtls_sha256_clone"
    "LINKER:--wrap=mbedtls_sha256_free")
pico_generate_pio_header(steadkey_rp2350_zero "${CMAKE_CURRENT_SOURCE_DIR}/ws2812.pio")
pico_enable_stdio_usb(steadkey_rp2350_zero 0)
pico_enable_stdio_uart(steadkey_rp2350_zero 0)

# Reserve the top 32 KiB of main RAM for the nested Vault and PSA calls.
file(READ "${PICO_SDK_PATH}/src/rp2_common/pico_crt0/rp2350/memmap_default.ld" link_map)
foreach(expected "LENGTH = 512k" "} > SCRATCH_Y\n" "__StackTop = ORIGIN(SCRATCH_Y) + LENGTH(SCRATCH_Y)")
    string(FIND "${link_map}" "${expected}" position)
    if(position LESS 0)
        message(FATAL_ERROR "Review the RP2350 memory layout for this Pico SDK")
    endif()
endforeach()
string(REPLACE "LENGTH = 512k" "LENGTH = 480k\n    CORE0_STACK(rwx) : ORIGIN = 0x20078000, LENGTH = 32k"
    link_map "${link_map}")
string(REPLACE "} > SCRATCH_Y\n" "} > CORE0_STACK\n" link_map "${link_map}")
string(REPLACE "__StackTop = ORIGIN(SCRATCH_Y) + LENGTH(SCRATCH_Y)"
    "__StackTop = ORIGIN(CORE0_STACK) + LENGTH(CORE0_STACK)" link_map "${link_map}")
string(APPEND link_map "\nASSERT(__flash_binary_end <= 0x100ff000, \"Firmware overlaps reserved Flash or Vault\")\n")
file(CONFIGURE OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/steadkey_memmap.ld" CONTENT "${link_map}" @ONLY)
pico_set_linker_script(steadkey_rp2350_zero "${CMAKE_CURRENT_BINARY_DIR}/steadkey_memmap.ld")
set_target_properties(steadkey_rp2350_zero PROPERTIES PICOTOOL_EXTRA_UF2_ARGS
    "--abs-block;0x100fff00")
pico_set_program_name(steadkey_rp2350_zero "steadkey-rp2350-zero-${STEADKEY_FLASH_MIB}m")
include("../../cmake/firmware-version.cmake")
pico_set_program_version(steadkey_rp2350_zero "${STEADKEY_FIRMWARE_VERSION}")
pico_add_extra_outputs(steadkey_rp2350_zero)


if(NOT steadkey_fixture)
    add_custom_target(steadkey_release_isolation_check ALL
        COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/../../../tools/build_checks/check_release_isolation.py"
            "${CMAKE_BINARY_DIR}" --nm "${CMAKE_NM}" --rp2350
        VERBATIM)
    add_dependencies(steadkey_release_isolation_check steadkey_rp2350_zero)
endif()
