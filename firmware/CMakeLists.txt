cmake_minimum_required(VERSION 3.16)
set(BLUEKEY_FIRMWARE "${CMAKE_CURRENT_SOURCE_DIR}")
get_filename_component(BLUEKEY_TOOLS "${BLUEKEY_FIRMWARE}/../tools" ABSOLUTE)
if(NOT IS_DIRECTORY "${BLUEKEY_TOOLS}")
    message(FATAL_ERROR "Missing repository tools/. When firmware/ is mounted at /project, mount tools/ at /tools.")
endif()
option(BLUEKEY_BOARD_TRACE_TEST "Instrument physical ESP32 test firmware (never distribute)" OFF)
include(cmake/project.cmake)
if(BLUEKEY_BOARD_TRACE_TEST)
    include(fixtures/test-support/business_trace.cmake)
endif()
include(cmake/firmware-version.cmake)
set(PROJECT_VER "${BLUEKEY_FIRMWARE_VERSION}")
include($ENV{IDF_PATH}/tools/cmake/project.cmake)
idf_build_set_property(BOOTLOADER_EXTRA_COMPONENT_DIRS "${BLUEKEY_BOOTLOADER_COMPONENTS}")
project(bluekey)
bluekey_check_layout()
bluekey_require_shared_security()

option(BLUEKEY_ALLOW_TEST_FIRMWARE "Allow a test image in an isolated build directory" OFF)
set(bluekey_fixture OFF)
if(BLUEKEY_BOARD_TRACE_TEST OR BLUEKEY_PROFILE STREQUAL "button-regression" OR
   CONFIG_BLUEKEY_BLE_REGRESSION OR CONFIG_BLUEKEY_RESET_KEEP_BONDS_FIXTURE)
    set(bluekey_fixture ON)
endif()
if(BLUEKEY_BOARD_TRACE_TEST AND (CONFIG_BLUEKEY_BLE_REGRESSION OR
                                 CONFIG_BLUEKEY_RESET_KEEP_BONDS_FIXTURE OR CONFIG_BLUEKEY_OBSERVABILITY))
    message(FATAL_ERROR "Use the UART trace build without a legacy fixture or observability preset")
endif()
if(BLUEKEY_BOARD_TRACE_TEST AND NOT CONFIG_ESP_CONSOLE_UART)
    message(FATAL_ERROR "Physical board tracing requires the UART console")
endif()
if(BLUEKEY_PROFILE STREQUAL "production" AND
   (bluekey_fixture OR CONFIG_BLUEKEY_OBSERVABILITY OR NOT CONFIG_COMPILER_OPTIMIZATION_PERF OR
    NOT CONFIG_LOG_DEFAULT_LEVEL EQUAL 0 OR NOT CONFIG_BOOTLOADER_LOG_LEVEL EQUAL 0 OR
    NOT CONFIG_ESP_CONSOLE_NONE OR NOT CONFIG_ESP_CONSOLE_SECONDARY_NONE))
    message(FATAL_ERROR "Managed production must be optimized, quiet, and free of observation and fixtures")
endif()
if(BLUEKEY_PROFILE)
    file(SHA256 "${SDKCONFIG}" generated_sha)
    file(CONFIGURE OUTPUT "${bluekey_config_stamp}" CONTENT "${bluekey_config_key}:${generated_sha}")
endif()
set(bluekey_quiet_arg)
if(CONFIG_LOG_DEFAULT_LEVEL EQUAL 0)
    set(bluekey_quiet_arg --quiet)
    if(bluekey_fixture OR CONFIG_BLUEKEY_OBSERVABILITY)
        message(FATAL_ERROR "Quiet builds cannot contain BlueKey test or timing instrumentation")
    endif()
endif()
if(bluekey_fixture AND NOT BLUEKEY_ALLOW_TEST_FIRMWARE)
    message(FATAL_ERROR "Test firmware requires -DBLUEKEY_ALLOW_TEST_FIRMWARE=ON in a separate build directory")
endif()

idf_build_get_property(bluekey_python PYTHON)
set(bluekey_unsigned_arg)
if(BLUEKEY_UNSIGNED)
    set(bluekey_unsigned_arg --unsigned)
endif()
add_custom_target(bluekey_single_app_layout_check ALL
    COMMAND "${bluekey_python}" "${BLUEKEY_TOOLS}/build_checks/check_single_app.py"
        "${IDF_TARGET}" "${BLUEKEY_FLASH_MIB}" "${CMAKE_BINARY_DIR}/partition_table/partition-table.bin"
        "${CMAKE_BINARY_DIR}/bluekey.bin" --flash-map "${CMAKE_BINARY_DIR}/flasher_args.json"
        ${bluekey_unsigned_arg}
    VERBATIM)
add_dependencies(bluekey_single_app_layout_check partition_table_bin gen_project_binary)

# Install verified, signed artifacts using the board-specific release writer;
# do not write ESP-IDF-generated unsigned images.
add_custom_target(bluekey_single_app_no_flash
    COMMAND "${CMAKE_COMMAND}" -E echo "Use the signed BlueKey installer or the verified board-specific writer."
    COMMAND "${CMAKE_COMMAND}" -E false VERBATIM)
foreach(write_target flash app-flash bootloader-flash partition-table-flash
                     encrypted-flash encrypted-app-flash)
    if(TARGET "${write_target}")
        add_dependencies("${write_target}" bluekey_single_app_no_flash)
    endif()
endforeach()

add_custom_target(bluekey_no_provisioning_check ALL
    COMMAND "${bluekey_python}" "${BLUEKEY_TOOLS}/build_checks/check_no_provisioning.py"
        ${bluekey_unsigned_arg} "${CMAKE_BINARY_DIR}"
    VERBATIM)
add_dependencies(bluekey_no_provisioning_check ${CMAKE_PROJECT_NAME}.elf bootloader)


if(NOT bluekey_fixture)
    set(bluekey_audit_mode ${bluekey_quiet_arg})
    if(CONFIG_BLUEKEY_OBSERVABILITY)
        set(bluekey_audit_mode --observability)
    endif()
    add_custom_target(bluekey_release_isolation_check ALL
        COMMAND "${bluekey_python}" "${BLUEKEY_TOOLS}/build_checks/check_release_isolation.py"
            "${CMAKE_BINARY_DIR}" --nm "${CMAKE_NM}" ${bluekey_audit_mode}
        VERBATIM)
    add_dependencies(bluekey_release_isolation_check gen_project_binary bootloader)
endif()
