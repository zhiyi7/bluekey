# Desktop test board. Reuse the NVS adapter over a file-backed NVS model.
set(STEADKEY_HOST_BOARD_DIR "${CMAKE_CURRENT_LIST_DIR}")
set(STEADKEY_HOST_BOARD_GPIO "${STEADKEY_HOST_BOARD_DIR}/host_gpio.c")
set(STEADKEY_HOST_BOARD_STORAGE
    "${STEADKEY_HOST_BOARD_DIR}/host_nvs.c"
    "${STEADKEY_HOST_BOARD_DIR}/vault_storage_nvs.c")
set(STEADKEY_HOST_BOARD_SECURITY "${STEADKEY_HOST_BOARD_DIR}/host_root.c")
include("${CMAKE_CURRENT_LIST_DIR}/../test-support/business_trace.cmake")
