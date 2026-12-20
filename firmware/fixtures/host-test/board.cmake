# Desktop test board. Reuse the NVS adapter over a file-backed NVS model.
set(BLUEKEY_HOST_BOARD_DIR "${CMAKE_CURRENT_LIST_DIR}")
set(BLUEKEY_HOST_BOARD_GPIO "${BLUEKEY_HOST_BOARD_DIR}/host_gpio.c")
set(BLUEKEY_HOST_BOARD_STORAGE
    "${BLUEKEY_HOST_BOARD_DIR}/host_nvs.c"
    "${BLUEKEY_HOST_BOARD_DIR}/vault_storage_nvs.c")
set(BLUEKEY_HOST_BOARD_SECURITY "${BLUEKEY_HOST_BOARD_DIR}/host_root.c")
include("${CMAKE_CURRENT_LIST_DIR}/../test-support/business_trace.cmake")
