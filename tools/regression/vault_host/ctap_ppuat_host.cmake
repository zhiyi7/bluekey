# Focused desktop CTAP test with the production protocol, use cases and records,
# backed by the host board's file-backed NVS. No legacy Vault fixture is linked.
set(ppuat_main "${CMAKE_CURRENT_LIST_DIR}/../../../firmware/main")
set(ppuat_sources
    bootstrap.c root_key/root_service.c
    hal/crypto.c hal/oath_crypto.c
    auth/credential_sessions.c auth/fido_access.c auth/ctap_grants.c
    auth/ctap_token.c auth/ctap_pin_protocol.c auth/autofill_session.c
    auth/autofill_selection.c auth/item_view_grants.c auth/oath_session.c
    auth/private_session.c auth/private_management.c
    protocol/private_record.c protocol/private_fragments.c
    common/public_suffix.c common/piv_certificate.c usecase/piv.c
    protocol/fido_cbor.c protocol/client_pin.c protocol/ctap_wire.c
    protocol/cbor.c protocol/private_autofill.c protocol/private_message.c
    usecase/fido.c usecase/pin_vault.c usecase/device_reset.c
    usecase/item_access.c usecase/settings.c usecase/shortcut.c
    usecase/oath.c usecase/autofill.c usecase/login.c usecase/card.c usecase/note.c
    record/banked_record.c record/boot_record.c record/device_reset_record.c
    record/fido_record.c record/autofill_client_record.c record/login_record.c record/card_record.c record/note_record.c
    record/oath_id_record.c record/passkey_record.c record/pgp_record.c
    record/pin_record.c record/piv_record.c record/record_crypto.c
    record/record_utils.c record/settings_record.c record/shortcut_record.c
    record/totp_record.c record/u2f_record.c record/usb_otp_record.c)
list(TRANSFORM ppuat_sources PREPEND "${ppuat_main}/")
add_executable(steadkey_ctap_ppuat_host
    "${CMAKE_CURRENT_LIST_DIR}/ctap_ppuat_test.c" ${ppuat_sources}
    "${ppuat_main}/../platform/common/crypto_psa.c"
    "${ppuat_main}/../platform/esp-idf/protection_bonds_nvs.c"
    ${STEADKEY_HOST_BOARD_GPIO} ${STEADKEY_HOST_BOARD_STORAGE} ${STEADKEY_HOST_BOARD_SECURITY})
include("${ppuat_main}/../cmake/curve25519.cmake")
steadkey_add_curve25519(steadkey_ctap_ppuat_host "${ppuat_main}")
target_include_directories(steadkey_ctap_ppuat_host PRIVATE
    "${CMAKE_CURRENT_LIST_DIR}/include" "${ppuat_main}" "${ppuat_main}/../boards"
    "${STEADKEY_HOST_BOARD_DIR}"
    "${TF_PSA_CRYPTO_SOURCE}/drivers/builtin/include"
    "${TF_PSA_CRYPTO_SOURCE}/platform/include")
# Model the dual-stack board with SecureNote enabled for reset admission.
target_compile_definitions(steadkey_ctap_ppuat_host PRIVATE STEADKEY_SECURE_NOTES=1 STEADKEY_USB_U2F=1)
target_compile_options(steadkey_ctap_ppuat_host PRIVATE -UNDEBUG -ffunction-sections -fdata-sections)
target_link_libraries(steadkey_ctap_ppuat_host PRIVATE tfpsacrypto)
if(APPLE)
    target_link_options(steadkey_ctap_ppuat_host PRIVATE -Wl,-dead_strip)
else()
    target_link_options(steadkey_ctap_ppuat_host PRIVATE -Wl,--gc-sections)
endif()
unset(ppuat_sources)
unset(ppuat_main)
