# Managed builds take their settings from this profile and versioned defaults,
# never from a source-tree sdkconfig or an old generated config.
set(STEADKEY_PROFILE "" CACHE STRING "ESP-IDF profile (empty for an explicit custom build)")
set_property(CACHE STEADKEY_PROFILE PROPERTY STRINGS "" production development
    ble-regression reset-regression button-regression)

set(steadkey_defaults_dir "${STEADKEY_FIRMWARE}")
if(NOT STEADKEY_PROFILE)
    if(NOT SDKCONFIG)
        set(SDKCONFIG "${CMAKE_BINARY_DIR}/sdkconfig.single-app")
    endif()
    return()
endif()

set(SDKCONFIG_DEFAULTS "${steadkey_defaults_dir}/sdkconfig.defaults")
function(steadkey_add_defaults preset)
    list(APPEND SDKCONFIG_DEFAULTS "${steadkey_defaults_dir}/sdkconfig.${preset}.defaults")
    set(SDKCONFIG_DEFAULTS "${SDKCONFIG_DEFAULTS}" PARENT_SCOPE)
endfunction()

if(STEADKEY_PROFILE STREQUAL "production")
    steadkey_add_defaults(quiet)
elseif(STEADKEY_PROFILE STREQUAL "development")
    steadkey_add_defaults(observability)
elseif(STEADKEY_PROFILE MATCHES "^(ble-regression|reset-regression)$")
    steadkey_add_defaults(observability)
    steadkey_add_defaults("${STEADKEY_PROFILE}")
elseif(STEADKEY_PROFILE STREQUAL "button-regression")
    steadkey_add_defaults(button-regression)
else()
    message(FATAL_ERROR "Unknown STEADKEY_PROFILE: ${STEADKEY_PROFILE}")
endif()
if(STEADKEY_UNSIGNED)
    steadkey_add_defaults(unsigned)
endif()

if(STEADKEY_BOARD_TRACE_TEST)
    message(FATAL_ERROR "Physical tracing requires a separate explicit custom build")
endif()

set(SDKCONFIG "${CMAKE_BINARY_DIR}/sdkconfig.single-app")
set(steadkey_config_stamp "${CMAKE_BINARY_DIR}/steadkey-sdkconfig.sha256")
set(steadkey_config_inputs
    ${SDKCONFIG_DEFAULTS}
    "${CMAKE_CURRENT_LIST_FILE}"
    "${STEADKEY_FIRMWARE}/cmake/project.cmake"
    "${STEADKEY_BOARD_DIR}/board.cmake"
    "${STEADKEY_FIRMWARE}/cmake/esp-idf-platform.cmake"
    "${STEADKEY_FIRMWARE}/main/Kconfig.projbuild"
    "$ENV{IDF_PATH}/tools/cmake/version.cmake")
if(IDF_TARGET STREQUAL "esp32s3")
    list(APPEND steadkey_config_inputs "${STEADKEY_FIRMWARE}/cmake/esp32-s3-target.cmake")
endif()
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS ${steadkey_config_inputs})
set(steadkey_config_key "${STEADKEY_PROFILE}:${STEADKEY_UNSIGNED}:${STEADKEY_BOARD}:${STEADKEY_FLASH_MIB}:${IDF_TARGET}:${STEADKEY_BOARD_PARTITION_OFFSET}:${STEADKEY_BOARD_PARTITION_TABLE}:$ENV{IDF_PATH}")
foreach(input IN LISTS steadkey_config_inputs)
    file(SHA256 "${input}" input_sha)
    string(APPEND steadkey_config_key ":${input_sha}")
endforeach()
string(SHA256 steadkey_config_key "${steadkey_config_key}")
if(EXISTS "${steadkey_config_stamp}" AND EXISTS "${SDKCONFIG}")
    file(READ "${steadkey_config_stamp}" previous_config_key)
    file(SHA256 "${SDKCONFIG}" generated_sha)
endif()
if(NOT "${previous_config_key}" STREQUAL "${steadkey_config_key}:${generated_sha}")
    file(REMOVE "${SDKCONFIG}")
endif()
