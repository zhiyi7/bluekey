#!/usr/bin/env python3
"""Check that shared SteadKey code does not bypass HAL or record ownership."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
C_TOKEN = re.compile(r'//[^\n]*|/\*[\s\S]*?\*/|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'')
LOW_LEVEL = re.compile(
    r'\b(?:CONFIG_IDF_TARGET_\w+|nvs_\w+|esp_efuse_\w+|efuse_ll_\w+|'
    r'lfs_\w+|fopen|openat|otp_hw|HMAC_UP|EFUSE_BLK\w*|platform_card_raw_\w+|rp2350_card_\w+)\b'
)
ROOT_HAL = re.compile(r'\bplatform_root_(?:hmac|candidates|usable)\b')
RECORD_KEY = re.compile(r'\broot_service_(?:scope_enc_key|named_record_key)\b')
VAULT_CRYPTO = re.compile(r'\bvault_(?:derive|seal|unseal)\b')
RECORD_IO = re.compile(r'\bvault_(?:read|write)_(?:prepared_pin|pin|scoped)_record\b')
LEGACY_OATH = re.compile(
    r'\b(?:oath_store_\w+|usb_oath_vault_\w+|vault_(?:oath|totp)_\w+|root_service_oath_key|'
    r'SECRET_TOTP|STEADKEY_TOTP_COUNT|VAULT_STORAGE_OATH|VAULT_AUTH_OATH_ID|steadkey_valid_totp|steadkey_totp)\b'
)
LAYOUT = re.compile(r'#\s*include\s*[<"](?:[^>"]*/)?(?:nvs(?:_flash)?|esp_efuse[^>"]*|hardware/otp)\.h[>"]')
PERSISTENT_LABEL = re.compile(
    r'^SteadKey (?:vault (?!RAM (?:data|old) v1$|old key v1$)|index |root binding |scope key |'
    r'FIDO PIN data |record v|named record |OATH store |bond (?:encryption|tweak) |(?:enc|auth) v)'
)
KEY_OWNERS = {"root_service.c", "vault_record.c", "record_crypto.c", "record_crypto.h"}
NS_NAMES = {"credentials", "vault_state", "usb_cards", "s3_radio", "meta_a", "rootbind"}
NS_OWNERS = {"boot_record.c", "vault_record.c", "root_service.c", "root_service.h"}


ERROR_REGISTRY = ROOT / "firmware/main/steadkey_errors.h"
STATUS_REGISTRY = ROOT / "firmware/main/protocol/steadkey_status.h"
REGISTERED_CODE = re.compile(
    r"\b(?:STEADKEY_ERR_|STEADKEY_FIDO_TRANSPORT_ERR_|STEADKEY_CCID_(?:ERR_|STATUS_)|"
    r"STEADKEY_APDU_SW_|STEADKEY_CTAP_STATUS_|STEADKEY_PRIVATE_STATUS_(?!UUID_INIT\b))\w+\b"
)
INTEGER_ASSIGNMENT = re.compile(r"\b(\w+)\s*=\s*(-?(?:0x[0-9a-fA-F]+|[0-9]+))\b")
WIRE_CODE_LIMITS = {
    "STEADKEY_FIDO_TRANSPORT_ERR_": 0xff,
    "STEADKEY_CCID_ERR_": 0xff,
    "STEADKEY_CCID_STATUS_": 0xff,
    "STEADKEY_APDU_SW_": 0xffff,
    "STEADKEY_CTAP_STATUS_": 0xff,
    "STEADKEY_PRIVATE_STATUS_": 0xff,
}


def registered_codes():
    codes = {}
    for registry in (ERROR_REGISTRY, STATUS_REGISTRY):
        source = C_TOKEN.sub("", registry.read_text(encoding="utf-8"))
        for symbol, raw in INTEGER_ASSIGNMENT.findall(source):
            if registry == ERROR_REGISTRY:
                valid = symbol.startswith("STEADKEY_ERR_") or symbol in {"STEADKEY_OK", "STEADKEY_CURSOR_END"}
            else:
                valid = symbol.startswith(tuple(WIRE_CODE_LIMITS))
            if not valid:
                raise RuntimeError(f"Unexpected code in {registry.name}: {symbol}")
            if symbol in codes:
                raise RuntimeError(f"Duplicate registered code name: {symbol}")
            codes[symbol] = int(raw, 0)
    seen = {}
    for symbol, value in codes.items():
        group = next((p for p in WIRE_CODE_LIMITS if symbol.startswith(p)), None)
        if symbol.startswith("STEADKEY_ERR_"):
            if value != -1 and not -196608 <= value <= -1025:
                raise RuntimeError(f"Internal error must occupy a non-reserved negative value: {symbol}")
            group = "internal"
        elif group and not 0 <= value <= WIRE_CODE_LIMITS[group]:
            raise RuntimeError(f"Wire code outside its protocol width: {symbol}")
        if group:
            key = (group, value)
            if key in seen:
                raise RuntimeError(f"Duplicate code within one domain: {seen[key]} and {symbol}")
            seen[key] = symbol
    return codes


def check() -> None:
    errors = []
    labels = {}
    codes = registered_codes()

    def error(path, source, offset, reason):
        errors.append(f"{path.relative_to(ROOT)}:{source.count(chr(10), 0, offset) + 1}: {reason}")

    def mask(match):
        return "".join("\n" if c == "\n" else " " for c in match[0])

    for directory in (ROOT / "firmware/main",):
        for path in sorted(directory.rglob("*")):
            if path.suffix not in {".c", ".h", ".inc"}:
                continue
            source = path.read_text(encoding="utf-8")
            sdk_code = re.search(r"\b(?:ESP_\w+|esp_err_t|esp_err_to_name|CONFIG_[A-Z0-9_]+|"
                                 r"vTask\w+|xTask\w+|tud_\w+|usbd_\w+|ble_(?:gap|gatts|hs|att)_\w+)\b",
                                 C_TOKEN.sub(mask, source))
            sdk_include = re.search(
                r'#\s*include\s*[<"](?:esp[^"/]*\.h|sdkconfig\.h|nvs[^"/]*\.h|tusb\.h|'
                r'freertos/|pico/|hardware/|host/|nimble/|device/|soc/)', source)
            if sdk_code or sdk_include:
                error(path, source, (sdk_code or sdk_include).start(),
                      "shared main uses only portable types and HAL; chipset SDK code belongs to boards")
            if path.parent == directory and path.name not in {"app.c", "app.h", "bootstrap.c", "bootstrap.h", "steadkey_errors.h"}:
                error(path, source, 0, "root of main allows only App, bootstrap and the global error registry; move implementation to its owner")
            if path.parent == directory / "runtime":
                error(path, source, 0, "put USB transport scheduling, command parsing or authorization in the corresponding layer")
            tokens = list(C_TOKEN.finditer(source))
            code = C_TOKEN.sub(mask, source)
            includes = C_TOKEN.sub(lambda m: mask(m) if m[0].startswith(("//", "/*")) else m[0], source)
            if path not in {ERROR_REGISTRY, STATUS_REGISTRY}:
                for symbol in REGISTERED_CODE.finditer(code):
                    if symbol[0] not in codes:
                        error(path, source, symbol.start(), f"unregistered error/status code: {symbol[0]}")
                for definition in re.finditer(r"(?m)^\s*#\s*define\s+(" + REGISTERED_CODE.pattern + r")\s+(-?(?:0x[0-9a-fA-F]+|[0-9]+))\b", code):
                    error(path, source, definition.start(), f"local error/status definition: {definition[1]}")
            if path.name in {"ctap.c", "ctap.h", "manage.c", "manage.h", "vault.c", "vault.h", "oath_operation.c", "oath_operation.h", "fill_web_match.c", "fill_web_match.h"}:
                error(path, source, 0, "retired compatibility implementation")
            if re.search(r'#\s*include\s*[<"](?:ctap|manage|vault|vault_state|vault_slots|oath_operation|fill_web_match)\.h[>"]', includes):
                error(path, source, 0, "retired compatibility header")
            rules = [(LOW_LEVEL, "hardware or obsolete storage symbol in a shared module"),
                     (re.compile(r"\b(?:ctap_private_pin_request|ctap_resume_management|manage_request|usb_device_(?:enabled_apps|enabled_apps_cached|apps_loaded))\b"),
                      "retired PIN or device management dispatch")]
            if path.parent.name == "transport":
                if re.search(r"\b(?:usb_(?:ccid|ctaphid|otp)_\w+|CCID_\w+|USB_CTAPHID_\w+|STEADKEY_USB_OTP_\w+)\b", code):
                    error(path, source, 0, "raw packet transport cannot interpret endpoint application formats")
                forbidden = re.search(r'#\s*include\s*[<"](?:app|protocol|auth|usecase|record|state_machine)/', includes)
                if forbidden:
                    error(path, source, forbidden.start(), "transport must not include upper-layer or local application headers")
                rules.append((re.compile(r"\b(?:ctap_run|steadkey_fido_cbor_request|cbor_(?:parse|key|field)|steadkey_gcm_key|steadkey_private_record_state|last_rx_hash|last_rx_sequence|usb_ccid_oath_expire|usb_device_(?:write_config|get_info|enabled_apps)|vault_\w+)\b"),
                              "transport owns frames, not command parsing, authorization or Vault access"))
            if path.name == "usb_ccid.c":
                rules.append((re.compile(r"\b(?:steadkey_ccid_dispatch_apdu|STEADKEY_CCID_ERR_\w+|t1_parameters)\b"),
                              "CCID endpoint transports frames; the CCID codec interprets their commands"))
            if path.name == "usb_otp_reports.c":
                rules.append((re.compile(r"\b(?:STEADKEY_USB_OTP_CMD_\w+|steadkey_usb_otp_response_checksum|"
                                         r"steadkey_usb_otp_encode_status)\b"),
                              "OTP HID transports bytes without interpreting commands or status"))
            if path.name == "usb_ctaphid_link.c":
                rules.append((re.compile(r"\b(?:STEADKEY_USB_U2F|USB_HID_CBOR|USB_HID_MSG)\b"),
                              "CTAPHID link reports opaque command tags; product capabilities are protocol policy"))
            if path.name in {"usb_worker.c", "usb_local_input.c"}:
                rules.append((re.compile(r"\b(?:usb_otp_is_loaded|usb_otp_init|steadkey_otp_slot_prepare|steadkey_otp_slot_status)\b"),
                              "USB transport schedules requests; the OTP use case owns when slot storage loads"))
            if path.name == "usb_worker.c":
                rules.append((re.compile(r"\b(?:usb_mgmt_decode_\w+|usb_device_write_config|"
                                         r"steadkey_device_usb_bootloader_schedule|usb_u2f_apdu|"
                                         r"ctap_pin_cache_clear|wait_for_confirmation)\b"),
                              "USB worker schedules requests; protocol and authorization own the operations"))
            if path.name not in {"local_buttons.c", "light_state.c", "light_state.h"}:
                rules.append((re.compile(r"\bboard_confirmation_indicator\b"),
                              "only the shared input route may show or hide physical confirmation"))
            if path.parent.name in {"protocol", "auth"}:
                rules.append((re.compile(r"\b(?:tud_\w+|ble_gap_\w+|ble_gatts_\w+)\b"),
                              "SDK link operations belong in the transport adapter"))
            if path.name in {"fido_cbor.c", "private_passkey.c", "client_pin.c", "u2f_dispatch.c"}:
                rules.append((re.compile(r"\b(?:vault_(?:read|write|delete)_item|vault_list_namespace|"
                                         r"passkey_(?:create|update|delete|find_unique|find_many)|"
                                         r"u2f_(?:state_\w+|increment_counter)|tud_\w+)\b"),
                              "FIDO dispatch uses business entry points, not record or controller APIs"))
            if path.name in {"fido_cbor.c", "private_passkey.c", "client_pin.c", "fido_access.c"}:
                legacy_header = re.search(r'#\s*include\s+"ctap.h"', includes)
                if legacy_header:
                    error(path, source, legacy_header.start(), "new FIDO path cannot include the legacy CTAP request adapter")
                rules.append((re.compile(r"\b(?:ctap_run|steadkey_legacy_settings_request|manage_request)\b"),
                              "new FIDO path cannot enter the legacy CTAP request adapter"))
            if path.name in {"private_oath.c", "usb_oath_dispatch.c", "oath.c", "oath_apdu.c"}:
                rules.append((re.compile(r"\b(?:ctap_run|steadkey_legacy_settings_request|ctap_resume_management|"
                                         r"vault_(?:totp_\w+|oath_\w+|read_item|write_item|delete_item)|"
                                         r"oath_store_\w+)\b"),
                              "OATH must use its own protocol and typed records, not legacy adapters"))
            if path.name in {"private_items.c", "private_autofill.c", "private_backup.c", "item_wire.c", "item_backup.c"}:
                legacy = re.search(r'#\s*include\s+"(?:ctap\.h|vault_items\.h|manage_items\.h)"', includes)
                if legacy:
                    error(path, source, legacy.start(), "item protocol cannot include a legacy request or storage adapter")
                rules.append((re.compile(r"\b(?:ctap_private_(?:item|fill)_request|manage_items_\w+|"
                                         r"vault_login_(?:index|site)_\w+|vault_item_(?:save_fields|read_ranges|summary|backup|restore))\b"),
                              "item paths must use the new typed use cases"))
            if path.name == "private_autofill.c":
                rules.append((re.compile(r"\b(?:steadkey_login_(?:find_site|match|read)|"
                                         r"autofill_client_(?:find_unique|upsert|clear_all)|steadkey_fido_presence|"
                                         r"steadkey_private_management_admitted|steadkey_autofill_(?:claim_release|release_pending))\b"),
                              "Autofill protocol must use typed business and authorization entry points"))
            if path.name == "item_access.c":
                rules.append((re.compile(r"\b(?:record_banked_key|RECORD_BANK_LOGIN_WEB)\b"),
                              "item use cases supply the active area and PIN material; Record selects the keys"))
            if path.name in {"private_settings.c", "private_autofill.c", "settings.c", "shortcut.c"}:
                rules.append((re.compile(r"\b(?:ctap_run|ctap_resume_management|steadkey_legacy_settings_request|"
                                         r"vault_(?:shortcut_\w+|(?:read|write|delete)_secret|(?:read|write)_(?:plain_)?settings))\b"),
                              "migrated settings, shortcuts and autofill cannot call retired dispatch or storage"))
            if path.name in {"piv.c", "openpgp.c", "otp_slot.c"}:
                if re.search(r'#\s*include\s*[<"]auth/', includes):
                    error(path, source, 0, "card and OTP use cases must not depend on authorization state")
                rules.append((re.compile(r"\b(?:wait_for_confirmation|usb_card_confirm_touch|"
                                         r"steadkey_(?:piv_authorize_key_use|openpgp_session_reset|usb_otp_presence_\w+))\b"),
                              "card and OTP use cases do not own physical confirmation or session lifecycle"))
            if path.parent.name not in {"record", "hal"}:
                rules.append((re.compile(r"\bvault_(?:read_(?:item\w*|boot_frame)|load_item|write_\w+|delete_\w+|list_namespace|count_namespace|check_namespace_sizes|item_exists)\b"),
                              "native persistence must go through a typed record"))
            if path.parent.name == "usecase":
                if re.search(r'#\s*include\s*[<"]hal/(?:ble_platform|usb_platform|board_hardware)\.h[>"]', includes):
                    error(path, source, 0, "usecase must not include transport or hardware I/O HAL headers")
            if path.parent.name == "hal" and re.search(r'#\s*include\s*[<"](?:auth|protocol|usecase|app)/', includes):
                error(path, source, 0, "HAL headers must not depend on upper layers")
            if path.parent.name == "protocol":
                if re.search(r'#\s*include\s*[<"]hal/usb_platform\.h[>"]', includes) and path.name != "usb_dispatch.c":
                    error(path, source, 0, "protocol codec must not depend on USB HAL state")
                rules.append((re.compile(r"\b(?:ctap_run|ctap_resume_management|vault_read_capacity)\b"),
                              "protocol adapters must not use legacy dispatch or native storage operations"))
            # The fixed boot record authenticates the persisted binding before a root is loaded.
            if path != ROOT / "firmware/main/record/boot_record.c" and path.name not in {"root_service.c", "crypto_platform.h"}:
                rules.append((ROOT_HAL, "hardware root access outside the root service"))
            # Only named fixed-record owners and the shared helper resolve
            # storage purposes via the root service. Transport and app code do not.
            record_key_owners = {"record_utils.c", "pin_record.c", "oath_id_record.c"}
            if path.name not in {"root_service.c", "root_service.h", "root_key_service.h", "vault_record.c"} and not (
                path.parent == ROOT / "firmware/main/record" and path.name in record_key_owners
            ):
                rules.append((RECORD_KEY, "record key resolved outside its owner"))
            if path == ROOT / "firmware/main/usecase/pin_vault.c":
                # PIN owns its RAM key envelope; it does not read or write native records.
                rules.append((re.compile(r"\bvault_(?:read_item|write_item|delete_item|list_namespace|item_exists)\b"),
                              "PIN persistence goes through the PIN record interface"))
            elif path.name not in KEY_OWNERS:
                rules.append((VAULT_CRYPTO, "Vault encryption or PIN derivation outside its owner"))
            if path.name not in {"vault_record.c", "vault_record.h"}:
                rules.append((RECORD_IO, "application bypasses the common Vault record boundary"))
            rules.append((LEGACY_OATH, "old OATH paths and slot model must not be reintroduced"))
            if path.name in {"local_buttons.c", "light_state.c", "board_hardware.h", "settings.c", "vault.c"}:
                rules.append((re.compile(r"\b(?:STEADKEY_BOARD_\w+|STEADKEY_VAULT_ROTATION_RESERVE_UNITS)\b"),
                              "shared business code reads board defaults through the platform interface"))
                if re.search(r'#\s*include\s*[<"]board_config\.h[>"]', includes):
                    error(path, source, 0, "board configuration header in shared business code")
            if path.parent.name == "state_machine":
                rules.append((re.compile(r"\b(?:vault_\w+|steadkey_(?:management|private_auth|ctap_token)_\w+|ctap_run|steadkey_fido_cbor_request)\b"),
                              "GPIO and light state machines must not execute authorization or record operations"))
                if re.search(r'#\s*include\s*[<"](?:auth/|protocol/|transport/|usecase/|record/|vault\.h)', includes):
                    error(path, source, 0, "state-machine dependency on an upper layer")
            if path.name not in {"board_hardware.h", "light_state.c"}:
                rules.append((re.compile(r"\bboard_hardware_(?:pressed|lights)\b"),
                              "use the shared GPIO and light state machines"))
            if path.name == "crypto.c":
                rules.append((re.compile(r"\b(?:PICO_RP2350|STEADKEY_HW_SHA256|ESP_PLATFORM)\b"),
                              "select crypto backend at link time"))
            if path.name in {"piv.c", "piv_apdu.c", "piv_presence.c", "openpgp.c", "openpgp_apdu.c",
                             "otp_slot.c", "usb_otp.c", "usb_device.c"}:
                rules.append((re.compile(r"\b(?:ctap_run|ctap_resume_management|steadkey_legacy_settings_request|"
                                         r"steadkey_card_storage_\w+|rp2350_card_\w+)\b"),
                              "card applications must use their own pipeline and native records"))
                if re.search(r'#\s*include\s*[<"](?:ctap|card_storage|rp2350_card_storage)\.h[>"]', includes):
                    error(path, source, 0, "legacy dispatch or storage header in card application")
                rules.append((re.compile(r"\b(?:STEADKEY_BOARD_\w+|STEADKEY_USB_PLATFORM_\w+|STEADKEY_S3_\w+|"
                                         r"steadkey_s3_\w+|CONFIG_STEADKEY_TRANSPORT_\w+|"
                                         r"save_and_disable_interrupts|restore_interrupts|sleep_us)\b"),
                              "USB board selection or runtime control belongs in the board adapter"))
                if re.search(r'#\s*include\s*[<"](?:hardware/|pico/|board_config\.h|sdkconfig\.h|usb_s3\.h|s3_\w+\.h)', includes):
                    error(path, source, 0, "board header in shared USB transport")
            if path.name not in {"crypto.c", "crypto_backend.h", "random.c"}:
                rules.append((re.compile(r"\b(?:psa_\w+|PSA_\w+|mbedtls_svc_key_id\w*|steadkey_import_key)\b"),
                              "provider details belong in the common crypto implementation"))
                if re.search(r'#\s*include\s*[<"](?:psa/|(?:hal/)?crypto_backend\.h)', includes):
                    error(path, source, 0, "crypto provider header outside its implementation")
            if path.name in {"usb_otp.c", "otp_slot.c", "usb_oath_dispatch.c", "piv.c", "piv_apdu.c",
                             "openpgp.c", "openpgp_apdu.c", "usb_device.c", "u2f_dispatch.c"}:
                rules.append((re.compile(r"\btud_\w+\b"), "USB controller calls belong in the transport adapter"))
                if re.search(r'#\s*include\s*[<"](?:transport/)?(?:tusb|usb_ccid|usb_fido)\.h[>"]', includes):
                    error(path, source, 0, "USB controller header in a card application")
            if path.parent in {directory / "protocol", directory / "transport"}:
                rules.append((re.compile(r"\bboard_(?:event|success|lights\w*|test_light|test_stop|"
                                         r"(?:touch|radio|startup)_indicator)\b"),
                              "lamp effects belong to the application, not wire handling"))
                if re.search(r'#\s*include\s*[<"]state_machine/light_state\.h[>"]', includes):
                    error(path, source, 0, "lamp state header outside the application boundary")
                rules.append((re.compile(r"\blocal_buttons_\w+\b"),
                              "wire handling reports link events; authorization owns button handoff"))
                if re.search(r'#\s*include\s*[<"]input/local_buttons\.h[>"]', includes):
                    error(path, source, 0, "button ownership header outside the application boundary")
            for expression, reason in rules:
                for match in expression.finditer(code):
                    error(path, source, match.start(), f"{reason}: {match[0]}")
            for match in LAYOUT.finditer(includes):
                error(path, source, match.start(), "board-specific header in shared code")
            for token in tokens:
                if not token[0].startswith('"'):
                    continue
                literal = token[0][1:-1]
                if literal in NS_NAMES and path.name not in NS_OWNERS and re.search(
                    r'\b(?:vault_fixed_position|nvs_open(?:_from_partition)?)\s*\([^;]*$', code[:token.start()]
                ):
                    error(path, source, token.start(), f"storage name outside its owner: {literal}")
                if not PERSISTENT_LABEL.search(literal):
                    continue
                if path.name not in KEY_OWNERS and not (
                    path == ROOT / "firmware/main/record/boot_record.c" and literal == "SteadKey root binding v4"
                ):
                    error(path, source, token.start(), f"persistent key label outside its owner: {literal}")
                if literal in labels:
                    error(path, source, token.start(), f"duplicate persistent key label: {literal}")
                labels[literal] = path
    # The BLE adapter schedules complete messages; framing owns RX internals.
    for relative, pattern, reason in (
        ("firmware/boards/esp32-s3/ble.c",
         r"\brx\.(?:received|total|incoming|fragment_deadline)\b", "framing state is owned by BLE transport"),
        ("firmware/main/protocol/private_dispatch.c",
         r"\bcbor_(?:parse|field|key|head|int)\b", "wire decoding and encoding belong in the private protocol codec"),
    ):
        path = ROOT / relative
        source = path.read_text(encoding="utf-8")
        for match in re.finditer(pattern, C_TOKEN.sub(mask, source)):
            error(path, source, match.start(), reason)
    if errors:
        raise RuntimeError("\n".join(errors))
    print("PASS firmware boundaries: HAL, root access, record keys, OATH ownership and error registry", flush=True)


if __name__ == "__main__":
    try:
        check()
    except RuntimeError as exc:
        raise SystemExit(f"FAIL firmware boundaries:\n{exc}")
