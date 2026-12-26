#!/usr/bin/env python3
"""Daily SteadKey device and firmware workflow. Never provisions permanent bits."""
import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

from steadkey_shared.steadkey_workflow import IMAGE, ROOT, run, step_arguments, steps
from steadkey_shared import steadkey_rp2350_zero as rp
from steadkey_shared import steadkey_s3 as s3

OUT = ROOT / "firmware/build"
RP_DEPS = OUT / "rp2350-deps"
RP_SOURCES = (
    ("pico_sdk", "https://github.com/raspberrypi/pico-sdk.git", "2.2.0",
     "a1438dff1d38bd9c65dbd693f0e5db4b9ae91779", "external/pico_sdk_import.cmake"),
    ("psa_crypto", "https://github.com/Mbed-TLS/TF-PSA-Crypto.git", "v1.3.0",
     "1161f3fc92b07e4d9f88a80ea735891de20308a7", "CMakeLists.txt"),
    ("littlefs", "https://github.com/littlefs-project/littlefs.git", "v2.11.3",
     "6cb4e86540eca0d9ba62500a298385c9d863c8be", "lfs.c"),
)
COMMON = ("sdk-install", "sdk-check", "config", "device-info", "build", "sign", "verify", "clean")
RP_ONLY = ("enter-rom", "flash", "erase-data", "reboot")
S3_ONLY = ("web-flash", "startup-check")


def sdk(args, install):
    if args.board == "esp32-s3":
        if install:
            run(["docker", "pull", IMAGE], timeout=600)
        run(["docker", "image", "inspect", IMAGE])
        args.littlefs = RP_DEPS / "littlefs"
    for attr, url, tag, revision, marker in RP_SOURCES:
        if args.board == "esp32-s3" and attr != "littlefs":
            continue
        directory = getattr(args, attr)
        if install and not directory.exists():
            directory.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.TemporaryDirectory(prefix=".steadkey-sdk-", dir=directory.parent) as temp:
                source = Path(temp) / "source"
                run(["git", "clone", "--depth", "1", "--branch", tag, "--recurse-submodules",
                     "--shallow-submodules", url, str(source)], timeout=600)
                actual = run(["git", "-C", str(source), "rev-parse", "HEAD"])
                if actual != revision or not (source / marker).is_file():
                    raise ValueError(f"{attr}: checkout did not match the expected version")
                if directory.exists():
                    raise ValueError(f"{directory} appeared during download; refusing to replace it")
                source.rename(directory)
        if not (directory / marker).is_file():
            raise ValueError(f"{attr}: missing SDK source; run --only sdk-install")
    if args.board == "esp32-s3":
        return
    compiler = ((args.toolchain_bin / "arm-none-eabi-gcc").is_file() if args.toolchain_bin
                else shutil.which("arm-none-eabi-gcc") is not None)
    if not compiler or not shutil.which("cmake") or not shutil.which("ninja"):
        raise ValueError("RP2350 still needs ARM GCC, CMake and Ninja on the host; see firmware-build.md")


def config(args):
    if args.board == "esp32-s3":
        config_file = s3.directory_for(args.profile, args.flash_mib, unsigned=args.unsigned) / s3.UNIFIED_SDKCONFIG
        signing = "unsigned" if args.unsigned else "signed (Secure Boot V2)"
        print(f"ESP32-S3 profile={args.profile}, Flash={args.flash_mib} MiB, signing={signing}")
        print(f"Layout: firmware/partitions/{args.flash_mib}m.csv")
        label = "SDK configuration" if args.unsigned else "SDK configuration pending signing"
        print(f"{label}: {config_file}")
        if config_file.is_file():
            keys = ("CONFIG_IDF_TARGET=", "CONFIG_STEADKEY_TRANSPORT_", "CONFIG_SECURE_BOOT_V2_ENABLED=",
                    "CONFIG_PARTITION_TABLE_OFFSET=", "CONFIG_ESPTOOLPY_FLASHSIZE=")
            for line in config_file.read_text().splitlines():
                if line.removeprefix("# ").startswith(keys):
                    print(line)
        else:
            print("Generated SDK configuration is only retained between build and sign.")
    else:
        print(f"RP2350-Zero: {args.build_dir}, {args.flash_mib} MiB, Pico SDK Release")
        print(f"Application: first 1 MiB; user data: final {args.flash_mib - 1} MiB")
        generated = args.build_dir / "CMakeCache.txt"
        if generated.is_file():
            for line in generated.read_text().splitlines():
                if line.startswith(("PICO_BOARD:", "CMAKE_BUILD_TYPE:", "PICO_SDK_PATH:", "STEADKEY_")):
                    print(line)
        else:
            print("Generated CMake configuration is temporary and not retained.")


def device_info(args):
    if args.board == "rp2350":
        rp.rom_target(args)  # Explicit ROM identity, package and capacity checks; read only.
        return
    subprocess.run(["uv", "tool", "run", "--offline", "--from", "esptool==5.7.0", "esptool",
                    "--chip", "esp32s3", "--no-stub", "--before", "no-reset", "--after", "no-reset",
                    "--port", args.port, "get-security-info"], check=True, timeout=45)


S3_MANUAL_RESET = "ESP32-S3: release BOOT and briefly press RESET once. USB reboot is not supported by this script."


def startup_probe(serial):
    return ["uv", "run", "--offline", "--with", "fido2>=2,<3", "python", "-B",
            "-m", "steadkey_shared.usb_startup", serial]


def check_startup(args):
    subprocess.run(startup_probe(args.application_serial), cwd=ROOT / "tools", check=True, timeout=22)


def reboot_device(args):
    if args.board != "rp2350":
        raise ValueError(S3_MANUAL_RESET)
    if args.application_serial:
        try:
            subprocess.run([*startup_probe(args.application_serial), "--absent"], cwd=ROOT / "tools", check=True, timeout=30)
        except (OSError, subprocess.SubprocessError) as exc:
            raise ValueError(f"USB startup precheck failed; no reboot requested: {exc}") from exc
    try:
        rp.reboot(args)
        if args.application_serial:
            check_startup(args)
        else:
            print("USB reboot requested. Startup not verified (no --application-serial). "
                  "If the board remains in BOOTSEL, release BOOT and press RESET once.", flush=True)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        raise ValueError(f"USB reboot or startup check did not complete: {exc}. "
                         "If the target still shows BOOTSEL, release BOOT and press RESET once.") from exc


def clean(directory):
    if directory.is_symlink() or directory.parent.resolve() != OUT.resolve():
        raise ValueError("clean only removes a named direct child of firmware/build (not symlinks or dependency caches)")
    name = directory.name
    safe_names = {"rp2350-zero", "rp2350-zero-2m", "rp2350-zero-ccid-fixture", "rp2350-zero-oath-fixture",
                  "rp2350-zero-piv-fixture", "rp2350-zero-openpgp-fixture", "rp2350-zero-card-app-fixture"}
    safe_names.update(s3.standard_build_name(profile, capacity, unsigned=unsigned)
                      for profile in ("production", "development") for capacity in (4, 8)
                      for unsigned in (False, True))
    if name not in safe_names:
        raise ValueError("clean does not remove custom or unrecognized directories")
    if directory.exists():
        shutil.rmtree(directory)
        print(f"Removed {directory}")
    else:
        print(f"No build directory to remove: {directory}")


def parser_and_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, epilog=(
        "No default steps. Use --only. "
        "Common steps: " + ", ".join(COMMON) +
        ". RP2350 device steps: " + ", ".join(RP_ONLY) + ". S3: device-info, web-flash, startup-check. Press RESET manually after flashing."))
    parser.add_argument("--board", required=True, choices=("esp32-s3", "rp2350"))
    step_arguments(parser)
    parser.add_argument("--profile", choices=("production", "development"))
    parser.add_argument("--flash-mib", type=int, choices=(2, 4, 8))
    parser.add_argument("--firmware-version", help="Build version (overrides STEADKEY_FIRMWARE_VERSION, default dev)")
    parser.add_argument("--unsigned", action="store_true",
                        help="S3 only: build and verify without Secure Boot signing or signature checks")
    parser.add_argument("--port", help="exact S3 ROM serial-device path")
    parser.add_argument("--serial", help="exact RP2350 BOOTSEL serial")
    parser.add_argument("--application-serial", help="eight-digit USB application serial for startup checks and RP2350 enter-rom/flash")
    parser.add_argument("--confirm-erase-user-data", action="store_true")
    parser.add_argument("--confirm-clean-build", action="store_true")
    parser.add_argument("--picotool", default=str(rp.DEFAULT_PICOTOOL) if rp.DEFAULT_PICOTOOL.exists() else "picotool")
    parser.add_argument("--build-dir", type=Path)
    parser.add_argument("--pico-sdk", type=Path, default=RP_DEPS / "pico-sdk")
    parser.add_argument("--psa-crypto", type=Path, default=RP_DEPS / "tf-psa-crypto-1.3.0")
    parser.add_argument("--littlefs", type=Path, default=RP_DEPS / "littlefs")
    parser.add_argument("--toolchain-bin", type=Path, default=RP_DEPS / "arm/bin" if (RP_DEPS / "arm/bin").exists() else None)
    for option in ("ccid", "oath", "piv", "openpgp"):
        parser.add_argument(f"--{option}-fixture", action="store_true")
    parser.add_argument("--disable-usb-bootsel", action="store_true")
    args = parser.parse_args(argv)
    valid = COMMON + (RP_ONLY if args.board == "rp2350" else S3_ONLY)
    # Phase order is fixed even when --only is supplied in a different order.
    phases = ("clean", "sdk-install", "sdk-check", "config", "build", "sign", "verify",
              "enter-rom", "device-info", "flash", "erase-data", "reboot", "web-flash", "startup-check")
    ordered = tuple(step for step in phases if step in valid)
    if not args.only:
        parser.error("no default steps; explicitly supply --only")
    if args.board == "esp32-s3" and any("reboot" in (v.strip() for v in option.split(",")) for option in args.only):
        parser.error(S3_MANUAL_RESET)
    plan = steps(args, parser, ordered, ())
    selected = set(plan)
    if args.firmware_version is not None and "build" not in selected:
        parser.error("--firmware-version requires the build step")
    if "build" in selected:
        if args.firmware_version is None:
            args.firmware_version = os.environ.get("STEADKEY_FIRMWARE_VERSION", "dev")
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.+_-]{0,30}", args.firmware_version):
            parser.error("Firmware version must be 1-31 ASCII characters (letters, digits, . + _ -) starting with a letter or digit")
    if args.board == "rp2350":
        args.flash_mib = args.flash_mib or 4
        if args.flash_mib not in (2, 4) or args.profile is not None or args.unsigned:
            parser.error("RP2350 requires 2 or 4 MiB and Pico SDK Release without S3 profile/unsigned flags")
    elif args.flash_mib == 2:
        parser.error("ESP32-S3 requires 4 or 8 MiB")
    if args.build_dir is None:
        args.build_dir = rp.BUILD_2M if args.flash_mib == 2 else rp.BUILD
    if args.board == "esp32-s3" and args.unsigned and "sign" in selected:
        parser.error("S3 --unsigned cannot be combined with sign")
    if args.board == "esp32-s3" and selected & {"config", "build", "sign", "verify", "clean", "web-flash"}:
        if args.flash_mib is None or args.profile is None:
            parser.error("S3 artifact steps require explicit --flash-mib and --profile")
    if args.board == "esp32-s3" and "device-info" in selected and not args.port:
        parser.error("S3 device-info requires the exact ROM --port")
    if args.application_serial is not None and not re.fullmatch(r"[0-9]{8}", args.application_serial):
        parser.error("--application-serial must be the eight-digit SteadKey USB serial")
    if args.board == "esp32-s3" and bool(args.application_serial) != ("startup-check" in selected):
        parser.error("S3 --application-serial is required for startup-check and not used by other steps")
    if args.board == "rp2350" and selected & {"device-info", *RP_ONLY}:
        if not args.serial:
            parser.error("RP2350 device steps require the exact --serial")
        if "enter-rom" in selected and not args.application_serial:
            parser.error("enter-rom requires --application-serial")
        if {"device-info", "flash"} <= selected and args.application_serial and "enter-rom" not in selected:
            parser.error("device-info needs ROM first; include enter-rom in this sequence")
        if {"flash", "erase-data"} <= selected:
            parser.error("erase-data is independent; invoke separately from flash")
    if "erase-data" in selected and not args.confirm_erase_user_data:
        parser.error("erase-data requires --confirm-erase-user-data")
    if "clean" in selected and not args.confirm_clean_build:
        parser.error("clean requires --confirm-clean-build")
    args.build_dir = args.build_dir.absolute()
    fixture = any(getattr(args, f"{name}_fixture") for name in ("ccid", "oath", "piv", "openpgp"))
    if args.board == "rp2350" and fixture and args.build_dir.resolve() in (rp.BUILD, rp.BUILD_2M):
        parser.error("RP2350 fixtures require a separate --build-dir")
    args.key_path, args.key_pub = rp.SIGNING_KEY, rp.SIGNING_KEY_PUB
    return parser, args, plan


def main():
    parser, args, plan = parser_and_args()
    is_rp = args.board == "rp2350"
    directory = args.build_dir if is_rp else (
        s3.directory_for(args.profile, args.flash_mib, unsigned=args.unsigned)
        if args.profile and args.flash_mib else None
    )
    entered_rom = False
    try:
        for step in plan:
            if step in ("sdk-install", "sdk-check"):
                sdk(args, step == "sdk-install")
            elif step == "config":
                config(args)
            elif step == "device-info":
                device_info(args)
            elif step == "clean":
                clean(directory)
            elif step == "build":
                if is_rp:
                    rp.build(args)
                else:
                    s3.build_firmware(args.profile, args.flash_mib, unsigned=args.unsigned,
                                      firmware_version=args.firmware_version)
            elif step == "sign":
                if is_rp:
                    rp.sign_image(args)
                else:
                    s3.sign_build(args.profile, args.flash_mib)
            elif step == "verify":
                if is_rp:
                    rp.check_signed_image(args)
                elif args.unsigned:
                    s3.verify_unsigned(args.profile, args.flash_mib)
                else:
                    s3.verify_signed(args.profile, args.flash_mib)
            elif step == "enter-rom":
                rp.enter_bootsel(args)
                entered_rom = True
            elif step == "flash":
                rp.flash_image(args, already_in_rom=entered_rom)
            elif step == "erase-data":
                rp.erase_user_data(args)
            elif step == "reboot":
                reboot_device(args)
            elif step == "startup-check":
                check_startup(args)
            elif step == "web-flash":
                if args.unsigned:
                    print(s3.verify_unsigned(args.profile, args.flash_mib))
                    image = directory / "steadkey.bin"
                else:
                    print(s3.verify_signed(args.profile, args.flash_mib))
                    image = directory / "steadkey.signed.bin"
                print(f"Select {image} in SteadKey Web → USB 刷机与救援.")
                print("This step only prepares the file; the Web page verifies the board before writing.")
                print(S3_MANUAL_RESET)
    except (AssertionError, OSError, ValueError, subprocess.SubprocessError) as exc:
        parser.exit(1, f"{exc}\n")


if __name__ == "__main__":
    main()
