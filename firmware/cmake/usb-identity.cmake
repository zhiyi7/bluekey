# Generate USB device identity macros from a single JSON configuration file.
# Override with -DBLUEKEY_USB_IDENTITY_CONFIG=/path/to/file.json or the
# BLUEKEY_USB_IDENTITY_CONFIG environment variable.
function(bluekey_configure_usb_identity target)
    if(NOT BLUEKEY_USB_IDENTITY_CONFIG)
        if(DEFINED ENV{BLUEKEY_USB_IDENTITY_CONFIG} AND NOT "$ENV{BLUEKEY_USB_IDENTITY_CONFIG}" STREQUAL "")
            set(_usb_cfg "$ENV{BLUEKEY_USB_IDENTITY_CONFIG}")
        else()
            set(_usb_cfg "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/../../protocol/usb-identity.json")
        endif()
    else()
        set(_usb_cfg "${BLUEKEY_USB_IDENTITY_CONFIG}")
    endif()
    get_filename_component(_usb_cfg "${_usb_cfg}" ABSOLUTE)
    if(NOT EXISTS "${_usb_cfg}")
        message(FATAL_ERROR "BlueKey USB identity config not found: ${_usb_cfg}")
    endif()
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${_usb_cfg}")
    file(READ "${_usb_cfg}" _usb_json)

    foreach(_key vid pid_fido pid_fido_ccid pid_otp_fido_ccid bcd_device)
        string(JSON _val GET "${_usb_json}" "${_key}")
        string(LENGTH "${_val}" _length)
        if(NOT _val MATCHES "^0[xX][0-9A-Fa-f]+$" OR _length GREATER 6)
            message(FATAL_ERROR "Invalid hex uint16 for '${_key}' in ${_usb_cfg}: ${_val}")
        endif()
        string(TOUPPER "${_key}" _ukey)
        set("BLUEKEY_USB_${_ukey}" "${_val}")
    endforeach()

    foreach(_key manufacturer product_fido product_fido_ccid product_otp_fido_ccid ccid_fixture_name)
        string(JSON _val GET "${_usb_json}" "${_key}")
        if(_val STREQUAL "")
            message(FATAL_ERROR "Empty string for '${_key}' in ${_usb_cfg}")
        endif()
        string(REPLACE "\\" "\\\\" _val "${_val}")
        string(REPLACE "\"" "\\\"" _val "${_val}")
        string(TOUPPER "${_key}" _ukey)
        set("BLUEKEY_USB_${_ukey}" "${_val}")
    endforeach()

    set(_usb_out_dir "${CMAKE_CURRENT_BINARY_DIR}/bluekey_generated")
    file(MAKE_DIRECTORY "${_usb_out_dir}")
    file(CONFIGURE OUTPUT "${_usb_out_dir}/bluekey_usb_identity.generated.h" CONTENT
"/* Generated from ${_usb_cfg}. Do not edit by hand. */
#ifndef BLUEKEY_USB_IDENTITY_GENERATED_H
#define BLUEKEY_USB_IDENTITY_GENERATED_H

#define BLUEKEY_USB_VID ${BLUEKEY_USB_VID}
#define BLUEKEY_USB_PID_FIDO ${BLUEKEY_USB_PID_FIDO}
#define BLUEKEY_USB_PID_FIDO_CCID ${BLUEKEY_USB_PID_FIDO_CCID}
#define BLUEKEY_USB_PID_OTP_FIDO_CCID ${BLUEKEY_USB_PID_OTP_FIDO_CCID}
#define BLUEKEY_USB_BCD_DEVICE ${BLUEKEY_USB_BCD_DEVICE}

#define BLUEKEY_USB_MANUFACTURER \"${BLUEKEY_USB_MANUFACTURER}\"
#define BLUEKEY_USB_PRODUCT_FIDO \"${BLUEKEY_USB_PRODUCT_FIDO}\"
#define BLUEKEY_USB_PRODUCT_FIDO_CCID \"${BLUEKEY_USB_PRODUCT_FIDO_CCID}\"
#define BLUEKEY_USB_PRODUCT_OTP_FIDO_CCID \"${BLUEKEY_USB_PRODUCT_OTP_FIDO_CCID}\"
#define BLUEKEY_USB_CCID_FIXTURE_NAME \"${BLUEKEY_USB_CCID_FIXTURE_NAME}\"

#endif
")
    target_include_directories(${target} PRIVATE "${_usb_out_dir}")
endfunction()
