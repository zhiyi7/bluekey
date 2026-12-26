cmake_minimum_required(VERSION 3.16)
project(steadkey_vault_host C)

add_executable(steadkey_oath_native_host oath_native_test.c
    ../../../firmware/main/protocol/ccid_dispatch.c ../../../firmware/main/protocol/ccid_apdu.c
    ../../../firmware/main/auth/ccid_access.c
    ../../../firmware/main/usecase/oath.c ../../../firmware/main/record/oath_id_record.c
    ../../../firmware/main/record/totp_record.c ../../../firmware/main/record/record_utils.c
    ../../../firmware/main/record/banked_record.c ../../../firmware/main/protocol/usb_oath_dispatch.c ../../../firmware/main/auth/oath_presence.c
    ../../../firmware/main/protocol/oath_apdu.c ../../../firmware/main/protocol/oath_wire.c
    ../../../firmware/main/protocol/cbor.c ../../../firmware/main/auth/oath_session.c
    ../../../firmware/main/protocol/private_oath.c ../../../firmware/main/protocol/private_message.c
    ../../../firmware/main/protocol/ctap_wire.c
    ../../../firmware/main/hal/oath_crypto.c)
target_include_directories(steadkey_oath_native_host PRIVATE ../private_protocol_host_stubs ../../../firmware/main)
target_compile_options(steadkey_oath_native_host PRIVATE -UNDEBUG)
target_compile_definitions(steadkey_oath_native_host PRIVATE STEADKEY_USB_OATH=1)

set(item_native_sources item_native_test.c ../../../firmware/platform/tinyusb/usb_capabilities.c
    ../../../firmware/main/usecase/device_backup.c ../../../firmware/main/record/fido_record.c
    ../../../firmware/main/record/totp_record.c ../../../firmware/main/auth/autofill_selection.c ../../../firmware/main/record/autofill_client_record.c
    ../../../firmware/main/protocol/private_settings.c ../../../firmware/main/record/settings_record.c
    ../../../firmware/main/record/shortcut_record.c ../../../firmware/main/usecase/settings.c ../../../firmware/main/usecase/shortcut.c
    ../../../firmware/main/record/record_utils.c ../../../firmware/main/record/banked_record.c
    ../../../firmware/main/record/login_record.c ../../../firmware/main/record/card_record.c ../../../firmware/main/record/note_record.c
    ../../../firmware/main/usecase/item_access.c ../../../firmware/main/usecase/login.c ../../../firmware/main/usecase/card.c
    ../../../firmware/main/usecase/note.c ../../../firmware/main/usecase/autofill.c
    ../../../firmware/main/protocol/item_wire.c ../../../firmware/main/protocol/cbor.c
    ../../../firmware/main/common/public_suffix.c
    ../../../firmware/main/protocol/private_items.c ../../../firmware/main/auth/item_view_grants.c
    ../../../firmware/main/protocol/private_message.c ../../../firmware/main/protocol/ctap_wire.c)
foreach(target steadkey_items_native_host steadkey_items_no_notes_host)
    add_executable(${target} ${item_native_sources})
    target_include_directories(${target} PRIVATE ../private_protocol_host_stubs ../../../firmware/main)
    target_compile_options(${target} PRIVATE -UNDEBUG)
endforeach()
target_compile_definitions(steadkey_items_native_host PRIVATE STEADKEY_SECURE_NOTES=1 STEADKEY_APP_BLE=1)
target_compile_definitions(steadkey_items_no_notes_host PRIVATE STEADKEY_SECURE_NOTES=0)

add_executable(steadkey_piv_native_host piv_usecase_test.c
    ../../../firmware/main/protocol/piv_apdu.c ../../../firmware/main/protocol/card_key_wire.c
    ../../../firmware/main/protocol/ccid_apdu.c ../../../firmware/main/usecase/piv.c
    ../../../firmware/main/common/piv_certificate.c
    ../../../firmware/main/record/piv_record.c ../../../firmware/main/auth/card_pin_sessions.c
    ../../../firmware/main/auth/piv_presence.c)
add_executable(steadkey_openpgp_native_host openpgp_native_test.c
    ../../../firmware/main/protocol/ccid_apdu.c ../../../firmware/main/protocol/ccid_dispatch.c
    ../../../firmware/main/auth/ccid_access.c
    ../../../firmware/main/protocol/openpgp_apdu.c ../../../firmware/main/protocol/card_key_wire.c
    ../../../firmware/main/auth/openpgp_presence.c
    ../../../firmware/main/usecase/openpgp.c ../../../firmware/main/record/pgp_record.c
    ../../../firmware/main/auth/card_pin_sessions.c)
target_compile_definitions(steadkey_openpgp_native_host PRIVATE STEADKEY_USB_OPENPGP=1)
add_executable(steadkey_otp_slot_native_host otp_slot_native_test.c
    ../../../firmware/main/usecase/shortcut.c ../../../firmware/main/bootstrap.c
    ../../../firmware/main/usecase/otp_slot.c ../../../firmware/main/record/usb_otp_record.c
    ../../../firmware/main/protocol/usb_otp.c ../../../firmware/main/protocol/usb_otp_wire.c
    ../../../firmware/main/auth/usb_otp_presence.c ../../../firmware/main/protocol/usb_otp_reports.c)
target_include_directories(steadkey_otp_slot_native_host PRIVATE ../private_protocol_host_stubs)
foreach(target steadkey_piv_native_host steadkey_openpgp_native_host steadkey_otp_slot_native_host)
    target_include_directories(${target} PRIVATE ../../../firmware/main)
    target_compile_options(${target} PRIVATE -Wall -Wextra -Werror -UNDEBUG)
endforeach()

target_include_directories(steadkey_otp_slot_native_host BEFORE PRIVATE include)
target_compile_definitions(steadkey_otp_slot_native_host PRIVATE STEADKEY_USB_DEVICE=1 STEADKEY_USB_OTP=1)
target_compile_options(steadkey_otp_slot_native_host PRIVATE -ffunction-sections)
if(APPLE)
    target_link_options(steadkey_otp_slot_native_host PRIVATE -Wl,-dead_strip)
else()
    target_link_options(steadkey_otp_slot_native_host PRIVATE -Wl,--gc-sections)
endif()

add_executable(steadkey_fido_query_host fido_query_test.c ../../../firmware/main/usecase/fido.c)
target_include_directories(steadkey_fido_query_host PRIVATE ../private_protocol_host_stubs ../../../firmware/main)
target_compile_options(steadkey_fido_query_host PRIVATE -Wall -Wextra -Werror -UNDEBUG -ffunction-sections)
if(APPLE)
    target_link_options(steadkey_fido_query_host PRIVATE -Wl,-dead_strip)
else()
    target_link_options(steadkey_fido_query_host PRIVATE -Wl,--gc-sections)
endif()

option(STEADKEY_OATH_NATIVE_ONLY "Build only the isolated native OATH test" OFF)
if(STEADKEY_OATH_NATIVE_ONLY)
    return()
endif()

set(STEADKEY_BOARD "host-test" CACHE STRING "Native SteadKey test board")
if(NOT STEADKEY_BOARD STREQUAL "host-test")
    message(FATAL_ERROR "Native tests require the host-test board")
endif()
include(../../../firmware/fixtures/host-test/board.cmake)
include_directories("${STEADKEY_HOST_BOARD_DIR}")
set(ENABLE_PROGRAMS OFF CACHE BOOL "" FORCE)
set(ENABLE_TESTING OFF CACHE BOOL "" FORCE)
set(GEN_FILES OFF CACHE BOOL "" FORCE)
set(TF_PSA_CRYPTO_FATAL_WARNINGS OFF CACHE BOOL "" FORCE)
# The ESP-IDF fork also exposes its MPI and ECP interfaces through port headers.
include_directories(include "${TF_PSA_CRYPTO_SOURCE}/../../port/include")
add_subdirectory("${TF_PSA_CRYPTO_SOURCE}" psa)
add_library(steadkey_card_crypto STATIC ../../../firmware/platform/common/nist.c ../../../firmware/platform/common/card_crypto.c)
target_include_directories(steadkey_card_crypto PRIVATE ../../../firmware/main "${TF_PSA_CRYPTO_SOURCE}/drivers/builtin/src"
    PUBLIC "${TF_PSA_CRYPTO_SOURCE}/drivers/builtin/include" "${TF_PSA_CRYPTO_SOURCE}/platform/include")
target_link_libraries(steadkey_card_crypto PUBLIC tfpsacrypto)
add_executable(steadkey_card_crypto_ccid_host card_crypto_ccid_test.c ../../../firmware/platform/common/card_crypto.c)
target_include_directories(steadkey_card_crypto_ccid_host PRIVATE ../../../firmware/main
    "${TF_PSA_CRYPTO_SOURCE}/drivers/builtin/src" "${TF_PSA_CRYPTO_SOURCE}/drivers/builtin/include"
    "${TF_PSA_CRYPTO_SOURCE}/platform/include")
target_compile_definitions(steadkey_card_crypto_ccid_host PRIVATE STEADKEY_USB_CCID=1)
target_compile_options(steadkey_card_crypto_ccid_host PRIVATE -Wall -Wextra -Werror -UNDEBUG)
target_link_libraries(steadkey_card_crypto_ccid_host PRIVATE tfpsacrypto)
include(ctap_ppuat_host.cmake)
foreach(target steadkey_piv_native_host steadkey_openpgp_native_host steadkey_ctap_ppuat_host)
    target_link_libraries(${target} PRIVATE steadkey_card_crypto)
endforeach()
add_executable(steadkey_private_protocol_host
    ../private_protocol_host_test.c
    ../private_protocol_host_stubs/private_protocol_host_stubs.c
    ../../../firmware/main/hal/mlkem768.c
    ../../../firmware/main/protocol/private_record.c ../../../firmware/main/protocol/private_fragments.c ../../../firmware/main/auth/private_session.c
    ../../../firmware/main/protocol/private_message.c ../../../firmware/main/protocol/private_dispatch.c
    ../../../firmware/main/auth/private_management.c ../../../firmware/main/auth/ctap_grants.c
    ../../../firmware/main/auth/ble_access.c ../../../firmware/main/auth/ctap_pin_protocol.c
    ../../../firmware/main/protocol/ctap_wire.c ../../../firmware/main/protocol/cbor.c)
target_compile_definitions(steadkey_private_protocol_host PRIVATE STEADKEY_MLKEM768_INCLUDE_DECAPS=1)
target_include_directories(steadkey_private_protocol_host BEFORE PRIVATE
    ../private_protocol_host_stubs ../../../firmware/main)


add_executable(steadkey_public_suffix_host public_suffix_test.c
    ../../../firmware/main/common/public_suffix.c
    ../../../firmware/main/usecase/login.c)
target_include_directories(steadkey_public_suffix_host BEFORE PRIVATE ../private_protocol_host_stubs ../../../firmware/main)
target_compile_options(steadkey_public_suffix_host PRIVATE -ffunction-sections)
if(APPLE)
    target_link_options(steadkey_public_suffix_host PRIVATE -Wl,-dead_strip)
else()
    target_link_options(steadkey_public_suffix_host PRIVATE -Wl,--gc-sections)
endif()

add_executable(steadkey_button_dispatch_host ../button_dispatch_host_test.c
    ../../../firmware/main/input/button_dispatch.c)
add_executable(steadkey_button_gesture_host ../button_gesture_host_test.c
    ../../../firmware/platform/common/button_gesture.c)
foreach(target steadkey_button_dispatch_host steadkey_button_gesture_host)
    target_include_directories(${target} PRIVATE ../../../firmware/main)
    target_compile_options(${target} PRIVATE -UNDEBUG)
endforeach()

add_executable(steadkey_board_interaction_host
    board_interaction_test.c "${STEADKEY_BUSINESS_TRACE_DIR}/business_trace_test.c"
    ../../../firmware/main/usecase/local_input_policy.c
    ../../../firmware/main/input/local_buttons.c ../../../firmware/main/input/button_dispatch.c
    ../../../firmware/platform/common/button_gesture.c "${STEADKEY_BUSINESS_TRACE_DIR}/virtual_button_input.c"
    ../../../firmware/main/state_machine/light_state.c ../../../firmware/main/auth/physical_touch.c ../../../firmware/main/protocol/cbor.c ${STEADKEY_HOST_BOARD_GPIO})
target_include_directories(steadkey_board_interaction_host PRIVATE include ../../../firmware/main)

add_executable(steadkey_link_host link_test.c usb_private_test.c
    ../../../firmware/main/protocol/usb_private.c
    ../../../firmware/main/protocol/ble_frames.c ../../../firmware/main/transport/ble.c
    ../../../firmware/main/protocol/usb_ctaphid.c ../../../firmware/main/protocol/usb_ctaphid_link.c)
target_compile_definitions(steadkey_link_host PRIVATE STEADKEY_USB_WEB=1)
target_include_directories(steadkey_link_host PRIVATE ../../../firmware/main ../private_protocol_host_stubs)
target_compile_options(steadkey_link_host PRIVATE -Wall -Wextra -Werror -UNDEBUG)

add_executable(steadkey_entropy_fallback_host entropy_fallback_test.c
    ../../../firmware/platform/common/entropy_fallback.c)
target_include_directories(steadkey_entropy_fallback_host PRIVATE
    ../../../firmware/main ../../../firmware/platform/common include
    "${TF_PSA_CRYPTO_SOURCE}/platform/include")
target_link_libraries(steadkey_entropy_fallback_host PRIVATE tfpsacrypto)

get_property(native_tests DIRECTORY PROPERTY BUILDSYSTEM_TARGETS)
foreach(target IN LISTS native_tests)
    get_target_property(kind ${target} TYPE)
    if(kind STREQUAL "EXECUTABLE" AND NOT target MATCHES "^steadkey_(entropy_fallback|button_gesture|card_crypto_ccid)_host$")
        steadkey_test_trace_business(${target})
    endif()
endforeach()

steadkey_test_trace_values(steadkey_board_interaction_host PRIVATE)

add_executable(steadkey_device_reset_host device_reset_test.c ../../../firmware/main/usecase/device_reset.c)
target_include_directories(steadkey_device_reset_host BEFORE PRIVATE
    ../private_protocol_host_stubs include ../../../firmware/main)

target_compile_options(steadkey_device_reset_host PRIVATE -ffunction-sections)
if(APPLE)
    target_link_options(steadkey_device_reset_host PRIVATE -Wl,-dead_strip)
else()
    target_link_options(steadkey_device_reset_host PRIVATE -Wl,--gc-sections)
endif()

add_executable(steadkey_usb_otp_wire_host usb_otp_wire_test.c
    ../../../firmware/main/protocol/usb_otp_reports.c ../../../firmware/main/protocol/usb_otp_wire.c
    ../../../firmware/main/auth/usb_otp_presence.c)
target_include_directories(steadkey_usb_otp_wire_host BEFORE PRIVATE ../private_protocol_host_stubs ../../../firmware/main)

add_executable(steadkey_u2f_wire_host u2f_wire_test.c
    ../../../firmware/main/auth/u2f_presence.c ../../../firmware/main/protocol/u2f_wire.c)
target_include_directories(steadkey_u2f_wire_host BEFORE PRIVATE ../private_protocol_host_stubs ../../../firmware/main)

add_executable(steadkey_ccid_layers_host ccid_layers_test.c
    ../../../firmware/main/protocol/usb_management_wire.c
    ../../../firmware/main/protocol/oath_wire.c
    ../../../firmware/main/protocol/ccid_dispatch.c ../../../firmware/main/protocol/ccid_apdu.c
    ../../../firmware/main/auth/ccid_access.c ../../../firmware/main/auth/card_pin_sessions.c)
target_include_directories(steadkey_ccid_layers_host BEFORE PRIVATE
    ../private_protocol_host_stubs ../../../firmware/main)
target_compile_definitions(steadkey_ccid_layers_host PRIVATE STEADKEY_USB_OATH=1 STEADKEY_USB_PIV=1 STEADKEY_USB_OPENPGP=1)

add_executable(steadkey_app_start_host app_start_test.c ../../../firmware/main/app.c ../../../firmware/main/bootstrap.c
    ../../../firmware/main/auth/ble_access.c ../../../firmware/main/usecase/local_input_policy.c)
target_include_directories(steadkey_app_start_host PRIVATE include ../private_protocol_host_stubs ../../../firmware/main ../../../firmware/boards)
target_compile_definitions(steadkey_app_start_host PRIVATE STEADKEY_APP_BLE=1 STEADKEY_APP_USB=1)
target_compile_options(steadkey_app_start_host PRIVATE -UNDEBUG)

add_executable(steadkey_usb_local_input_host usb_local_input_test.c
    ../../../firmware/main/auth/usb_local_input.c ../../../firmware/main/auth/u2f_presence.c
    ../../../firmware/main/usecase/local_input_policy.c)
target_include_directories(steadkey_usb_local_input_host BEFORE PRIVATE ../../../firmware/platform/tinyusb
    ../private_protocol_host_stubs ../../../firmware/main)
target_compile_definitions(steadkey_usb_local_input_host PRIVATE STEADKEY_USB_OTP=1 STEADKEY_USB_U2F=1)

add_executable(steadkey_oath_layers_host oath_layers_test.c
    ../../../firmware/main/auth/oath_session.c ../../../firmware/main/protocol/oath_apdu.c ../../../firmware/main/protocol/oath_wire.c ../../../firmware/main/protocol/card_key_wire.c
    ../../../firmware/main/auth/usb_fido_access.c
    ../../../firmware/main/hal/oath_crypto.c ../../../firmware/main/usecase/oath.c
    ../../../firmware/main/protocol/cbor.c ../../../firmware/main/protocol/private_message.c
    ../../../firmware/main/protocol/ctap_wire.c)
target_include_directories(steadkey_oath_layers_host BEFORE PRIVATE
    ../private_protocol_host_stubs include ../../../firmware/main)
target_compile_options(steadkey_oath_layers_host PRIVATE -ffunction-sections)
if(APPLE)
    target_link_options(steadkey_oath_layers_host PRIVATE -Wl,-dead_strip)
else()
    target_link_options(steadkey_oath_layers_host PRIVATE -Wl,--gc-sections)
endif()

foreach(target steadkey_otp_slot_native_host steadkey_usb_otp_wire_host steadkey_u2f_wire_host
        steadkey_usb_local_input_host steadkey_private_protocol_host steadkey_ctap_ppuat_host)
    target_sources(${target} PRIVATE button_owner_stub.c)
endforeach()
