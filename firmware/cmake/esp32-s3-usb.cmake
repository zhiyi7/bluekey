# Use the same TinyUSB API baseline as the RP2350 firmware. The SteadKey USB
# task owns USB event processing so nested CTAP/CCID waits can pump it.
function(steadkey_board_add_usb target)
    include(FetchContent)
    FetchContent_Declare(steadkey_tinyusb
        URL "https://codeload.github.com/hathach/tinyusb/tar.gz/86ad6e56c1700e85f1c5678607a762cfe3aa2f47"
        URL_HASH "SHA256=9f43fd2a745e2543a42ac79b99774c24155e6ef1e0d2ae3cb16ed4ffacf5c517")
    FetchContent_GetProperties(steadkey_tinyusb)
    if(NOT steadkey_tinyusb_POPULATED)
        FetchContent_Populate(steadkey_tinyusb)
    endif()

    set(tusb "${steadkey_tinyusb_SOURCE_DIR}/src")
    include("${STEADKEY_FIRMWARE}/cmake/usb-sources.cmake")
    include("${STEADKEY_FIRMWARE}/cmake/usb-identity.cmake")
    steadkey_configure_usb_identity(${target})
    target_include_directories(${target} PRIVATE "${tusb}")
    target_compile_definitions(${target} PRIVATE
        CFG_TUSB_CONFIG_FILE="s3_tinyusb_config.h"
        STEADKEY_USB_DEVICE=1 STEADKEY_USB_CCID=1 STEADKEY_USB_OATH=1
        STEADKEY_USB_PIV=1 STEADKEY_USB_OPENPGP=1 STEADKEY_USB_U2F=1 STEADKEY_USB_OTP=1)
    target_sources(${target} PRIVATE
        "${tusb}/tusb.c" "${tusb}/common/tusb_fifo.c"
        "${tusb}/device/usbd.c" "${tusb}/device/usbd_control.c"
        "${tusb}/class/hid/hid_device.c"
        "${tusb}/portable/synopsys/dwc2/dcd_dwc2.c" "${tusb}/portable/synopsys/dwc2/dwc2_common.c"
        ${STEADKEY_USB_BASE_SOURCES}
        ${STEADKEY_USB_CCID_SOURCES}
        ${STEADKEY_USB_APPS_SOURCES})
endfunction()
