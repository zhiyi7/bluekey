"""Reject SteadKey fixture code in normal device firmware."""
import argparse
import json
from pathlib import Path
import re
import shlex
import subprocess

FLAGS = {
    "STEADKEY_BLE_REGRESSION",
    "STEADKEY_RESET_KEEP_BONDS_FIXTURE", "STEADKEY_BLE_CREDIT_TRACE",
    "STEADKEY_CCID_FIXTURE", "STEADKEY_OATH_FIXTURE", "STEADKEY_PIV_FIXTURE", "STEADKEY_OPENPGP_FIXTURE",
    "STEADKEY_USB_OATH_HOST", "STEADKEY_CTAP_PPUAT_HOST", "STEADKEY_USB_SHORTCUT_HOST",
}
SOURCES = {"usb_oath_fixture.c",
           "usb_piv_fixture.c", "usb_openpgp_fixture.c", "ble_credit_trace.c"}
SYMBOL = re.compile(r"(?:steadkey_ble_credit_trace_.*|steadkey_crypto_test_.*|vault_host_.*|vault_item_read|.*_fixture_.*|"
                    r"__cyg_profile_func_(?:enter|exit)|business_trace_.*|board_trace_.*|"
                    r"__wrap_(?:cbor_parse|cbor_text_is|steadkey_fido_cbor_request|steadkey_private_session_binding|steadkey_private_receive|usb_ccid_poll)|"
                    r"__wrap_ble_hs_hci_evt_process|__wrap_ble_transport_to_ll_acl_impl)(?:\..*)?$")
MARKERS = (b"STEADKEY_TRACE BEGIN", b"STEADKEY_TOUCH BEGIN", b"SteadKey OATH fixture:")


def deny(condition, message):
    if condition:
        raise ValueError(message)


def audit(build, nm, rp2350=False, quiet=False, observability=False):
    deny(observability and (quiet or rp2350), "observability is not allowed for this image")
    flags = (FLAGS | {"STEADKEY_OBSERVABILITY"}) - (
        {"STEADKEY_BLE_CREDIT_TRACE", "STEADKEY_OBSERVABILITY"} if observability else set())
    sources = SOURCES - ({"ble_credit_trace.c"} if observability else set())
    stem = "steadkey_rp2350_zero" if rp2350 else "steadkey"
    database = json.loads((build / "compile_commands.json").read_text())
    deny(not database, "empty compiler database")
    for command in database:
        src = Path(command["file"])
        observability_source = observability and src.parts[-3:] == (
            "fixtures", "observability", "ble_credit_trace.c")
        test_path = any(part in src.parts for part in (
            "fixtures", "vault_host", "host-test", "test-support"))
        deny(src.name in sources or (test_path and not observability_source),
             f"test source compiled: {src}")
        args = command.get("arguments") or shlex.split(command["command"])
        deny(any(arg.startswith("-finstrument-functions") for arg in args),
             f"function tracing enabled on {src.name}")
        defines = {name.removeprefix("CONFIG_") for arg in args
                   if (match := re.fullmatch(r"-D([A-Za-z_]\w*)(?:=(.*))?", arg))
                   for name, value in [match.groups()] if value not in {"0", "OFF", "false"}}
        deny(bool(flags & defines), f"test compiler defines on {src.name}: {sorted(flags & defines)}")

    images = [(build / f"{stem}.elf", build / f"{stem}.bin")]
    if not rp2350:
        images.append((build / "bootloader/bootloader.elf", build / "bootloader/bootloader.bin"))
        for elf, _ in images:
            config = dict(re.findall(r"^#define CONFIG_(\w+) (\d+)$",
                                     (elf.parent / "config/sdkconfig.h").read_text(), re.M))
            enabled = {flag for flag in flags if config.get(flag, "0") != "0"}
            deny(bool(enabled), f"test configuration in {elf.name}: {sorted(enabled)}")
            if quiet:
                key = "BOOTLOADER_LOG_LEVEL" if elf.stem == "bootloader" else "LOG_MAXIMUM_LEVEL"
                deny(config.get(key) != "0", f"quiet image has {key}={config.get(key)}")
    allowed_symbols = re.compile(r"(?:steadkey_ble_credit_trace_.*|__wrap_ble_hs_hci_evt_process|"
                                 r"__wrap_ble_transport_to_ll_acl_impl)(?:[.].*)?$")
    for elf, binary in images:
        symbols = subprocess.check_output([str(nm), "--defined-only", str(elf)], text=True, timeout=45)
        unexpected = [line.split()[-1] for line in symbols.splitlines()
                      if len(line.split()) >= 3 and SYMBOL.fullmatch(line.split()[-1])
                      and not (observability and elf == images[0][0] and allowed_symbols.fullmatch(line.split()[-1]))]
        deny(bool(unexpected), f"test symbols in {elf.name}: {', '.join(unexpected[:8])}")
        data = binary.read_bytes()
        deny(any(marker in data for marker in MARKERS), f"test marker in {binary.name}")
    print(f"PASS {build.name}: no SteadKey test code in compile inputs, ELF symbols or image markers")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("--nm", required=True)
    parser.add_argument("--rp2350", action="store_true")
    parser.add_argument("--quiet", action="store_true")
    parser.add_argument("--observability", action="store_true")
    args = parser.parse_args()
    try:
        audit(args.build, args.nm, args.rp2350, args.quiet, args.observability)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        parser.exit(1, f"FAIL release isolation: {exc}\n")
