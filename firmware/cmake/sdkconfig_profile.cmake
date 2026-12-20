# Managed builds take their settings from this profile and versioned defaults,
# never from a source-tree sdkconfig or an old generated config.
set(BLUEKEY_PROFILE "" CACHE STRING "ESP-IDF profile (empty for an explicit custom build)")
set_property(CACHE BLUEKEY_PROFILE PROPERTY STRINGS "" production development
    ble-regression reset-regression button-regression)

set(bluekey_defaults_dir "${BLUEKEY_FIRMWARE}")
if(NOT BLUEKEY_PROFILE)
    if(NOT SDKCONFIG)
        set(SDKCONFIG "${CMAKE_BINARY_DIR}/sdkconfig.single-app")
    endif()
    return()
endif()

set(SDKCONFIG_DEFAULTS "${bluekey_defaults_dir}/sdkconfig.defaults")
function(bluekey_add_defaults preset)
    list(APPEND SDKCONFIG_DEFAULTS "${bluekey_defaults_dir}/sdkconfig.${preset}.defaults")
    set(SDKCONFIG_DEFAULTS "${SDKCONFIG_DEFAULTS}" PARENT_SCOPE)
endfunction()

if(BLUEKEY_PROFILE STREQUAL "production")
    bluekey_add_defaults(quiet)
elseif(BLUEKEY_PROFILE STREQUAL "development")
    bluekey_add_defaults(observability)
elseif(BLUEKEY_PROFILE MATCHES "^(ble-regression|reset-regression)$")
    bluekey_add_defaults(observability)
    bluekey_add_defaults("${BLUEKEY_PROFILE}")
elseif(BLUEKEY_PROFILE STREQUAL "button-regression")
    bluekey_add_defaults(button-regression)
else()
    message(FATAL_ERROR "Unknown BLUEKEY_PROFILE: ${BLUEKEY_PROFILE}")
endif()
if(BLUEKEY_UNSIGNED)
    bluekey_add_defaults(unsigned)
endif()

if(BLUEKEY_BOARD_TRACE_TEST)
    message(FATAL_ERROR "Physical tracing requires a separate explicit custom build")
endif()

set(SDKCONFIG "${CMAKE_BINARY_DIR}/sdkconfig.single-app")
set(bluekey_config_stamp "${CMAKE_BINARY_DIR}/bluekey-sdkconfig.sha256")
set(bluekey_config_inputs
    ${SDKCONFIG_DEFAULTS}
    "${CMAKE_CURRENT_LIST_FILE}"
    "${BLUEKEY_FIRMWARE}/cmake/project.cmake"
    "${BLUEKEY_BOARD_DIR}/board.cmake"
    "${BLUEKEY_FIRMWARE}/cmake/esp-idf-platform.cmake"
    "${BLUEKEY_FIRMWARE}/main/Kconfig.projbuild"
    "$ENV{IDF_PATH}/tools/cmake/version.cmake")
if(IDF_TARGET STREQUAL "esp32s3")
    list(APPEND bluekey_config_inputs "${BLUEKEY_FIRMWARE}/cmake/esp32-s3-target.cmake")
endif()
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS ${bluekey_config_inputs})
set(bluekey_config_key "${BLUEKEY_PROFILE}:${BLUEKEY_UNSIGNED}:${BLUEKEY_BOARD}:${BLUEKEY_FLASH_MIB}:${IDF_TARGET}:${BLUEKEY_BOARD_PARTITION_OFFSET}:${BLUEKEY_BOARD_PARTITION_TABLE}:$ENV{IDF_PATH}")
foreach(input IN LISTS bluekey_config_inputs)
    file(SHA256 "${input}" input_sha)
    string(APPEND bluekey_config_key ":${input_sha}")
endforeach()
string(SHA256 bluekey_config_key "${bluekey_config_key}")
if(EXISTS "${bluekey_config_stamp}" AND EXISTS "${SDKCONFIG}")
    file(READ "${bluekey_config_stamp}" previous_config_key)
    file(SHA256 "${SDKCONFIG}" generated_sha)
endif()
if(NOT "${previous_config_key}" STREQUAL "${bluekey_config_key}:${generated_sha}")
    file(REMOVE "${SDKCONFIG}")
endif()
