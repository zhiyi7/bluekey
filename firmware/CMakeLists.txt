cmake_minimum_required(VERSION 3.16)
set(STEADKEY_FIRMWARE "${CMAKE_CURRENT_SOURCE_DIR}")
get_filename_component(STEADKEY_TOOLS "${STEADKEY_FIRMWARE}/../tools" ABSOLUTE)
if(NOT IS_DIRECTORY "${STEADKEY_TOOLS}")
    message(FATAL_ERROR "Missing repository tools/. When firmware/ is mounted at /project, mount tools/ at /tools.")
endif()
option(STEADKEY_BOARD_TRACE_TEST "Instrument physical ESP32 test firmware (never distribute)" OFF)
include(cmake/project.cmake)
if(STEADKEY_BOARD_TRACE_TEST)
    include(fixtures/test-support/business_trace.cmake)
endif()
include(cmake/firmware-version.cmake)
set(PROJECT_VER "${STEADKEY_FIRMWARE_VERSION}")
include($ENV{IDF_PATH}/tools/cmake/project.cmake)
idf_build_set_property(BOOTLOADER_EXTRA_COMPONENT_DIRS "${STEADKEY_BOOTLOADER_COMPONENTS}")
project(steadkey)
steadkey_check_layout()
steadkey_require_shared_security()

option(STEADKEY_ALLOW_TEST_FIRMWARE "Allow a test image in an isolated build directory" OFF)
set(steadkey_fixture OFF)
if(STEADKEY_BOARD_TRACE_TEST OR STEADKEY_PROFILE STREQUAL "button-regression" OR
   CONFIG_STEADKEY_BLE_REGRESSION OR CONFIG_STEADKEY_RESET_KEEP_BONDS_FIXTURE)
    set(steadkey_fixture ON)
endif()
if(STEADKEY_BOARD_TRACE_TEST AND (CONFIG_STEADKEY_BLE_REGRESSION OR
                                 CONFIG_STEADKEY_RESET_KEEP_BONDS_FIXTURE OR CONFIG_STEADKEY_OBSERVABILITY))
    message(FATAL_ERROR "Use the UART trace build without a legacy fixture or observability preset")
endif()
if(STEADKEY_BOARD_TRACE_TEST AND NOT CONFIG_ESP_CONSOLE_UART)
    message(FATAL_ERROR "Physical board tracing requires the UART console")
endif()
if(STEADKEY_PROFILE STREQUAL "production" AND
   (steadkey_fixture OR CONFIG_STEADKEY_OBSERVABILITY OR NOT CONFIG_COMPILER_OPTIMIZATION_PERF OR
    NOT CONFIG_LOG_DEFAULT_LEVEL EQUAL 0 OR NOT CONFIG_BOOTLOADER_LOG_LEVEL EQUAL 0 OR
    NOT CONFIG_ESP_CONSOLE_NONE OR NOT CONFIG_ESP_CONSOLE_SECONDARY_NONE))
    message(FATAL_ERROR "Managed production must be optimized, quiet, and free of observation and fixtures")
endif()
if(STEADKEY_PROFILE)
    file(SHA256 "${SDKCONFIG}" generated_sha)
    file(CONFIGURE OUTPUT "${steadkey_config_stamp}" CONTENT "${steadkey_config_key}:${generated_sha}")
endif()
set(steadkey_quiet_arg)
if(CONFIG_LOG_DEFAULT_LEVEL EQUAL 0)
    set(steadkey_quiet_arg --quiet)
    if(steadkey_fixture OR CONFIG_STEADKEY_OBSERVABILITY)
        message(FATAL_ERROR "Quiet builds cannot contain SteadKey test or timing instrumentation")
    endif()
endif()
if(steadkey_fixture AND NOT STEADKEY_ALLOW_TEST_FIRMWARE)
    message(FATAL_ERROR "Test firmware requires -DSTEADKEY_ALLOW_TEST_FIRMWARE=ON in a separate build directory")
endif()

idf_build_get_property(steadkey_python PYTHON)
set(steadkey_unsigned_arg)
if(STEADKEY_UNSIGNED)
    set(steadkey_unsigned_arg --unsigned)
endif()
add_custom_target(steadkey_single_app_layout_check ALL
    COMMAND "${steadkey_python}" "${STEADKEY_TOOLS}/build_checks/check_single_app.py"
        "${IDF_TARGET}" "${STEADKEY_FLASH_MIB}" "${CMAKE_BINARY_DIR}/partition_table/partition-table.bin"
        "${CMAKE_BINARY_DIR}/steadkey.bin" --flash-map "${CMAKE_BINARY_DIR}/flasher_args.json"
        ${steadkey_unsigned_arg}
    VERBATIM)
add_dependencies(steadkey_single_app_layout_check partition_table_bin gen_project_binary)

# Install verified, signed artifacts using the board-specific release writer;
# do not write ESP-IDF-generated unsigned images.
add_custom_target(steadkey_single_app_no_flash
    COMMAND "${CMAKE_COMMAND}" -E echo "Use the signed SteadKey installer or the verified board-specific writer."
    COMMAND "${CMAKE_COMMAND}" -E false VERBATIM)
foreach(write_target flash app-flash bootloader-flash partition-table-flash
                     encrypted-flash encrypted-app-flash)
    if(TARGET "${write_target}")
        add_dependencies("${write_target}" steadkey_single_app_no_flash)
    endif()
endforeach()

add_custom_target(steadkey_no_provisioning_check ALL
    COMMAND "${steadkey_python}" "${STEADKEY_TOOLS}/build_checks/check_no_provisioning.py"
        ${steadkey_unsigned_arg} "${CMAKE_BINARY_DIR}"
    VERBATIM)
add_dependencies(steadkey_no_provisioning_check ${CMAKE_PROJECT_NAME}.elf bootloader)


if(NOT steadkey_fixture)
    set(steadkey_audit_mode ${steadkey_quiet_arg})
    if(CONFIG_STEADKEY_OBSERVABILITY)
        set(steadkey_audit_mode --observability)
    endif()
    add_custom_target(steadkey_release_isolation_check ALL
        COMMAND "${steadkey_python}" "${STEADKEY_TOOLS}/build_checks/check_release_isolation.py"
            "${CMAKE_BINARY_DIR}" --nm "${CMAKE_NM}" ${steadkey_audit_mode}
        VERBATIM)
    add_dependencies(steadkey_release_isolation_check gen_project_binary bootloader)
endif()
