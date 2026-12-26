set(steadkey_esp_idf "${STEADKEY_FIRMWARE}/platform/esp-idf")
set(STEADKEY_BOOTLOADER_COMPONENTS "${steadkey_esp_idf}/bootloader_components")
set(littlefs "${STEADKEY_FIRMWARE}/build/rp2350-deps/littlefs")
set(STEADKEY_BOARD_VAULT_STORAGE "${steadkey_esp_idf}/vault_storage_lfs.c"
    "${littlefs}/lfs.c" "${littlefs}/lfs_util.c")
list(APPEND STEADKEY_BOARD_EXTRA_INCLUDES "${littlefs}")
set(STEADKEY_BOARD_PROTECTION_BONDS "${steadkey_esp_idf}/protection_bonds_nvs.c")
set(STEADKEY_BOARD_RUNTIME "${steadkey_esp_idf}/runtime.c")
set(STEADKEY_BOARD_BLE_CREDIT_TRACE "${STEADKEY_FIRMWARE}/fixtures/observability/ble_credit_trace.c")

# SDK initialization precedes app_main in every ESP-IDF image.
function(steadkey_target_guard_app_startup target)
    target_sources(${target} PRIVATE "${steadkey_esp_idf}/protection_app_startup.c")
    target_link_libraries(${target} INTERFACE
        "-Wl,-u,__wrap_esp_secure_boot_init_checks" "-Wl,--wrap=esp_secure_boot_init_checks"
        "-Wl,-u,__wrap_esp_efuse_enable_rom_secure_download_mode" "-Wl,--wrap=esp_efuse_enable_rom_secure_download_mode")
endfunction()
