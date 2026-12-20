# Use the same TinyUSB API baseline as the RP2350 firmware. The BlueKey USB
# task owns USB event processing so nested CTAP/CCID waits can pump it.
function(bluekey_board_add_usb target)
    include(FetchContent)
    FetchContent_Declare(bluekey_tinyusb
        URL "https://codeload.github.com/hathach/tinyusb/tar.gz/86ad6e56c1700e85f1c5678607a762cfe3aa2f47"
        URL_HASH "SHA256=9f43fd2a745e2543a42ac79b99774c24155e6ef1e0d2ae3cb16ed4ffacf5c517")
    FetchContent_GetProperties(bluekey_tinyusb)
    if(NOT bluekey_tinyusb_POPULATED)
        FetchContent_Populate(bluekey_tinyusb)
    endif()

    set(tusb "${bluekey_tinyusb_SOURCE_DIR}/src")
    include("${BLUEKEY_FIRMWARE}/cmake/usb-sources.cmake")
    include("${BLUEKEY_FIRMWARE}/cmake/usb-identity.cmake")
    bluekey_configure_usb_identity(${target})
    target_include_directories(${target} PRIVATE "${tusb}")
    target_compile_definitions(${target} PRIVATE
        CFG_TUSB_CONFIG_FILE="s3_tinyusb_config.h"
        BLUEKEY_USB_DEVICE=1 BLUEKEY_USB_CCID=1 BLUEKEY_USB_OATH=1
        BLUEKEY_USB_PIV=1 BLUEKEY_USB_OPENPGP=1 BLUEKEY_USB_U2F=1 BLUEKEY_USB_OTP=1)
    target_sources(${target} PRIVATE
        "${tusb}/tusb.c" "${tusb}/common/tusb_fifo.c"
        "${tusb}/device/usbd.c" "${tusb}/device/usbd_control.c"
        "${tusb}/class/hid/hid_device.c"
        "${tusb}/portable/synopsys/dwc2/dcd_dwc2.c" "${tusb}/portable/synopsys/dwc2/dwc2_common.c"
        ${BLUEKEY_USB_BASE_SOURCES}
        ${BLUEKEY_USB_CCID_SOURCES}
        ${BLUEKEY_USB_APPS_SOURCES})
endfunction()
