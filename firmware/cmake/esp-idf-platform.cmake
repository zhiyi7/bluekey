set(bluekey_esp_idf "${BLUEKEY_FIRMWARE}/platform/esp-idf")
set(BLUEKEY_BOOTLOADER_COMPONENTS "${bluekey_esp_idf}/bootloader_components")
set(littlefs "${BLUEKEY_FIRMWARE}/build/rp2350-deps/littlefs")
set(BLUEKEY_BOARD_VAULT_STORAGE "${bluekey_esp_idf}/vault_storage_lfs.c"
    "${littlefs}/lfs.c" "${littlefs}/lfs_util.c")
list(APPEND BLUEKEY_BOARD_EXTRA_INCLUDES "${littlefs}")
set(BLUEKEY_BOARD_PROTECTION_BONDS "${bluekey_esp_idf}/protection_bonds_nvs.c")
set(BLUEKEY_BOARD_RUNTIME "${bluekey_esp_idf}/runtime.c")
set(BLUEKEY_BOARD_BLE_CREDIT_TRACE "${BLUEKEY_FIRMWARE}/fixtures/observability/ble_credit_trace.c")

# SDK initialization precedes app_main in every ESP-IDF image.
function(bluekey_target_guard_app_startup target)
    target_sources(${target} PRIVATE "${bluekey_esp_idf}/protection_app_startup.c")
    target_link_libraries(${target} INTERFACE
        "-Wl,-u,__wrap_esp_secure_boot_init_checks" "-Wl,--wrap=esp_secure_boot_init_checks"
        "-Wl,-u,__wrap_esp_efuse_enable_rom_secure_download_mode" "-Wl,--wrap=esp_efuse_enable_rom_secure_download_mode")
endfunction()
