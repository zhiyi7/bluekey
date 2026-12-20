set(BLUEKEY_BOARD "esp32-s3" CACHE STRING "BlueKey board support package")
if(NOT BLUEKEY_BOARD STREQUAL "esp32-s3")
    message(FATAL_ERROR "Unsupported BlueKey ESP-IDF board: ${BLUEKEY_BOARD}")
endif()
set(BLUEKEY_BOARD_DIR "${BLUEKEY_FIRMWARE}/boards/${BLUEKEY_BOARD}")
include("${BLUEKEY_BOARD_DIR}/board.cmake")
set(BLUEKEY_FLASH_MIB "${BLUEKEY_BOARD_FLASH_MIB}" CACHE STRING "BlueKey Flash layout in MiB")
if(NOT BLUEKEY_FLASH_MIB IN_LIST BLUEKEY_BOARD_SUPPORTED_FLASH_MIBS)
    message(FATAL_ERROR "Unsupported BlueKey Flash layout for this board (${BLUEKEY_BOARD}: ${BLUEKEY_FLASH_MIB} MiB)")
endif()
if(NOT BLUEKEY_BOARD_PARTITION_OFFSET)
    set(BLUEKEY_BOARD_PARTITION_OFFSET 0x10000)
endif()
if(BLUEKEY_FLASH_MIB EQUAL 4)
    set(BLUEKEY_BOARD_PARTITION_OFFSET 0xF000)
endif()
if(NOT BLUEKEY_BOARD_PARTITION_TABLE)
    set(BLUEKEY_BOARD_PARTITION_TABLE "${BLUEKEY_FIRMWARE}/partitions/${BLUEKEY_FLASH_MIB}m.csv")
endif()

option(BLUEKEY_UNSIGNED "Build unsigned ESP32-S3 firmware without Secure Boot signature checks" OFF)
if(BLUEKEY_UNSIGNED)
    file(WRITE "${CMAKE_BINARY_DIR}/bluekey-unsigned" "1\n")
else()
    file(REMOVE "${CMAKE_BINARY_DIR}/bluekey-unsigned")
endif()

# Select the managed profile before prepending board layout defaults.
include("${BLUEKEY_FIRMWARE}/cmake/sdkconfig_profile.cmake")
set(layout "${CMAKE_BINARY_DIR}/bluekey-layout.defaults")
file(CONFIGURE OUTPUT "${layout}" CONTENT
    "CONFIG_PARTITION_TABLE_CUSTOM=y\nCONFIG_PARTITION_TABLE_OFFSET=${BLUEKEY_BOARD_PARTITION_OFFSET}\nCONFIG_PARTITION_TABLE_CUSTOM_FILENAME=\"${BLUEKEY_BOARD_PARTITION_TABLE}\"\nCONFIG_ESPTOOLPY_FLASHSIZE_${BLUEKEY_FLASH_MIB}MB=y\n")
if(NOT SDKCONFIG_DEFAULTS)
    set(SDKCONFIG_DEFAULTS sdkconfig.defaults)
endif()
if(BLUEKEY_UNSIGNED AND NOT BLUEKEY_PROFILE)
    list(APPEND SDKCONFIG_DEFAULTS "${BLUEKEY_FIRMWARE}/sdkconfig.unsigned.defaults")
endif()
list(PREPEND SDKCONFIG_DEFAULTS "${layout}")
function(bluekey_check_layout)
    if(NOT CONFIG_PARTITION_TABLE_CUSTOM OR
       NOT CONFIG_PARTITION_TABLE_OFFSET EQUAL ${BLUEKEY_BOARD_PARTITION_OFFSET} OR
       NOT CONFIG_PARTITION_TABLE_CUSTOM_FILENAME STREQUAL "${BLUEKEY_BOARD_PARTITION_TABLE}" OR
       NOT CONFIG_ESPTOOLPY_FLASHSIZE STREQUAL "${BLUEKEY_FLASH_MIB}MB" OR
       CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE)
        message(FATAL_ERROR "SDKCONFIG does not match the selected BlueKey layout. Use a fresh profile build directory or regenerate its SDKCONFIG.")
    endif()
endfunction()

# Secure Boot support in an image is not authorization to provision the chip.
# The bootloader checks the authenticated opening request before any write.
function(bluekey_require_shared_security)
    if(CONFIG_ESP_COREDUMP_ENABLE_TO_FLASH OR CONFIG_ESP_COREDUMP_ENABLE_TO_UART)
        message(FATAL_ERROR "BlueKey must not dump credential memory to Flash or UART")
    endif()
    if(CONFIG_SECURE_DISABLE_ROM_DL_MODE OR
       CONFIG_SECURE_FLASH_ENC_ENABLED OR CONFIG_BOOTLOADER_APP_ANTI_ROLLBACK OR
       CONFIG_BOOTLOADER_ANTI_ROLLBACK_ENABLE OR CONFIG_NVS_SEC_KEY_PROTECT_USING_HMAC)
        message(FATAL_ERROR "Regenerate SDKCONFIG: unsupported BlueKey boot or storage security option")
    endif()
    if(BLUEKEY_UNSIGNED)
        if(CONFIG_SECURE_BOOT_V2_ENABLED OR CONFIG_SECURE_BOOT_V1_ENABLED OR
           CONFIG_SECURE_SIGNED_ON_BOOT OR CONFIG_SECURE_SIGNED_ON_UPDATE OR
           CONFIG_SECURE_ENABLE_SECURE_ROM_DL_MODE)
            message(FATAL_ERROR "Regenerate SDKCONFIG: BLUEKEY_UNSIGNED builds must disable Secure Boot and signature checks")
        endif()
    else()
        if(NOT CONFIG_SECURE_BOOT_V2_ENABLED OR NOT CONFIG_SECURE_BOOT_V2_ALLOW_EFUSE_RD_DIS OR
           NOT CONFIG_SECURE_SIGNED_ON_BOOT OR NOT CONFIG_SECURE_SIGNED_ON_UPDATE OR
           NOT CONFIG_SECURE_ENABLE_SECURE_ROM_DL_MODE)
            message(FATAL_ERROR "Regenerate SDKCONFIG: signed BlueKey builds require the gated Secure Boot V2 policy (or pass -DBLUEKEY_UNSIGNED=ON)")
        endif()
    endif()
endfunction()
