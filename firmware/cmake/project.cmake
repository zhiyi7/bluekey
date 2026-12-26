set(STEADKEY_BOARD "esp32-s3" CACHE STRING "SteadKey board support package")
if(NOT STEADKEY_BOARD STREQUAL "esp32-s3")
    message(FATAL_ERROR "Unsupported SteadKey ESP-IDF board: ${STEADKEY_BOARD}")
endif()
set(STEADKEY_BOARD_DIR "${STEADKEY_FIRMWARE}/boards/${STEADKEY_BOARD}")
include("${STEADKEY_BOARD_DIR}/board.cmake")
set(STEADKEY_FLASH_MIB "${STEADKEY_BOARD_FLASH_MIB}" CACHE STRING "SteadKey Flash layout in MiB")
if(NOT STEADKEY_FLASH_MIB IN_LIST STEADKEY_BOARD_SUPPORTED_FLASH_MIBS)
    message(FATAL_ERROR "Unsupported SteadKey Flash layout for this board (${STEADKEY_BOARD}: ${STEADKEY_FLASH_MIB} MiB)")
endif()
if(NOT STEADKEY_BOARD_PARTITION_TABLE)
    set(STEADKEY_BOARD_PARTITION_TABLE "${STEADKEY_FIRMWARE}/partitions/${STEADKEY_FLASH_MIB}m.csv")
endif()

option(STEADKEY_UNSIGNED "Build unsigned ESP32-S3 firmware without Secure Boot signature checks" OFF)
if(STEADKEY_UNSIGNED)
    file(WRITE "${CMAKE_BINARY_DIR}/steadkey-unsigned" "1\n")
else()
    file(REMOVE "${CMAKE_BINARY_DIR}/steadkey-unsigned")
endif()

# Select the managed profile before prepending board layout defaults.
include("${STEADKEY_FIRMWARE}/cmake/sdkconfig_profile.cmake")
set(layout "${CMAKE_BINARY_DIR}/steadkey-layout.defaults")
file(CONFIGURE OUTPUT "${layout}" CONTENT
    "CONFIG_PARTITION_TABLE_CUSTOM=y\nCONFIG_PARTITION_TABLE_OFFSET=${STEADKEY_BOARD_PARTITION_OFFSET}\nCONFIG_PARTITION_TABLE_CUSTOM_FILENAME=\"${STEADKEY_BOARD_PARTITION_TABLE}\"\nCONFIG_ESPTOOLPY_FLASHSIZE_${STEADKEY_FLASH_MIB}MB=y\n")
if(NOT SDKCONFIG_DEFAULTS)
    set(SDKCONFIG_DEFAULTS sdkconfig.defaults)
endif()
if(STEADKEY_UNSIGNED AND NOT STEADKEY_PROFILE)
    list(APPEND SDKCONFIG_DEFAULTS "${STEADKEY_FIRMWARE}/sdkconfig.unsigned.defaults")
endif()
list(PREPEND SDKCONFIG_DEFAULTS "${layout}")
function(steadkey_check_layout)
    if(NOT CONFIG_PARTITION_TABLE_CUSTOM OR
       NOT CONFIG_PARTITION_TABLE_OFFSET EQUAL ${STEADKEY_BOARD_PARTITION_OFFSET} OR
       NOT CONFIG_PARTITION_TABLE_CUSTOM_FILENAME STREQUAL "${STEADKEY_BOARD_PARTITION_TABLE}" OR
       NOT CONFIG_ESPTOOLPY_FLASHSIZE STREQUAL "${STEADKEY_FLASH_MIB}MB" OR
       CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE)
        message(FATAL_ERROR "SDKCONFIG does not match the selected SteadKey layout. Use a fresh profile build directory or regenerate its SDKCONFIG.")
    endif()
endfunction()

# Secure Boot support in an image is not authorization to provision the chip.
# The bootloader checks the authenticated opening request before any write.
function(steadkey_require_shared_security)
    if(CONFIG_ESP_COREDUMP_ENABLE_TO_FLASH OR CONFIG_ESP_COREDUMP_ENABLE_TO_UART)
        message(FATAL_ERROR "SteadKey must not dump credential memory to Flash or UART")
    endif()
    if(CONFIG_SECURE_DISABLE_ROM_DL_MODE OR
       CONFIG_SECURE_FLASH_ENC_ENABLED OR CONFIG_BOOTLOADER_APP_ANTI_ROLLBACK OR
       CONFIG_BOOTLOADER_ANTI_ROLLBACK_ENABLE OR CONFIG_NVS_SEC_KEY_PROTECT_USING_HMAC)
        message(FATAL_ERROR "Regenerate SDKCONFIG: unsupported SteadKey boot or storage security option")
    endif()
    if(STEADKEY_UNSIGNED)
        if(CONFIG_SECURE_BOOT_V2_ENABLED OR CONFIG_SECURE_BOOT_V1_ENABLED OR
           CONFIG_SECURE_SIGNED_ON_BOOT OR CONFIG_SECURE_SIGNED_ON_UPDATE OR
           CONFIG_SECURE_ENABLE_SECURE_ROM_DL_MODE)
            message(FATAL_ERROR "Regenerate SDKCONFIG: STEADKEY_UNSIGNED builds must disable Secure Boot and signature checks")
        endif()
    else()
        if(NOT CONFIG_SECURE_BOOT_V2_ENABLED OR NOT CONFIG_SECURE_BOOT_V2_ALLOW_EFUSE_RD_DIS OR
           NOT CONFIG_SECURE_SIGNED_ON_BOOT OR NOT CONFIG_SECURE_SIGNED_ON_UPDATE OR
           NOT CONFIG_SECURE_ENABLE_SECURE_ROM_DL_MODE)
            message(FATAL_ERROR "Regenerate SDKCONFIG: signed SteadKey builds require the gated Secure Boot V2 policy (or pass -DSTEADKEY_UNSIGNED=ON)")
        endif()
    endif()
endfunction()
