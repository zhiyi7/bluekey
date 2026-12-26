idf_component_register(SRCS "../../signed_boot_guard.c"
    PRIV_INCLUDE_DIRS "$ENV{IDF_PATH}/components/bootloader_support/private_include"
    PRIV_REQUIRES bootloader_support efuse)
if(CONFIG_SECURE_BOOT_V2_ENABLED)
    # The IDF bootloader is a sub-build of the application build directory.
    set(pin_file "${CMAKE_BINARY_DIR}/../steadkey-sbv2.bin")
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${pin_file}")
    file(READ "${pin_file}" pin HEX)
    string(LENGTH "${pin}" pin_length)
    if(NOT pin_length EQUAL 64)
        message(FATAL_ERROR "Expected a 32-byte Secure Boot V2 public key digest")
    endif()
    string(REGEX REPLACE "(..)" "0x\\1," pin_bytes "${pin}")
    file(CONFIGURE OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/steadkey_boot_digest.h"
        CONTENT "static const uint8_t public_key_digest[32] = { @pin_bytes@ };\n" @ONLY)
    target_include_directories(${COMPONENT_LIB} PRIVATE "${CMAKE_CURRENT_BINARY_DIR}")
    target_link_libraries(${COMPONENT_LIB} INTERFACE
        "-Wl,-u,__wrap_esp_secure_boot_v2_permanently_enable"
        "-Wl,-u,__wrap_esp_secure_boot_verify_sbv2_signature_block"
        "-Wl,--wrap=esp_secure_boot_v2_permanently_enable"
        "-Wl,--wrap=esp_secure_boot_verify_sbv2_signature_block")
elseif(EXISTS "${CMAKE_BINARY_DIR}/../steadkey-unsigned")
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${CMAKE_BINARY_DIR}/../steadkey-unsigned")
    target_compile_definitions(${COMPONENT_LIB} PRIVATE STEADKEY_ALLOW_UNSIGNED=1)
endif()
