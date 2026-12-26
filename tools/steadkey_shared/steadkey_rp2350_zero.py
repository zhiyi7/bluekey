"""Build, inspect and flash SteadKey for the Waveshare RP2350-Zero."""

from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
import os
import plistlib
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
from threading import Event, Timer
import time
from types import SimpleNamespace

from .steadkey_workflow import configured_path, publish_artifacts, read_signing_key, run as run_buffered, run_private


ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "firmware/boards/rp2350-zero"
BUILD = ROOT / "firmware/build/rp2350-zero"
DEFAULT_PICOTOOL = ROOT / "firmware/build/rp2350-deps/picotool-native/picotool"
SIGNING_KEY = configured_path("STEADKEY_RP2350_SIGNING_KEY", ROOT / "keys/secure-boot/steadkey-rp2350-secure-boot.pem")
SIGNING_KEY_PUB = configured_path("STEADKEY_RP2350_SIGNING_PUBKEY", ROOT / "keys/secure-boot/steadkey-rp2350-secure-boot.pub.pem")
PRODUCT = "steadkey_rp2350_zero"
FLASH_START = 0x10000000
USER_DATA_START = 0x10100000
BUILD_2M = BUILD.with_name("rp2350-zero-2m")
E10_ADDRESS = 0x100FFF00
PAGE = 256
ARM_FAMILY = 0xE48BFF59
ABSOLUTE_FAMILY = 0xE48BFF57
UF2_MAGIC = (0x0A324655, 0x9E5D5157, 0x0AB16F30)


def run(*command, capture=False, env=None):
    return subprocess.run(command, env=env, check=True, timeout=600,
                          stdout=subprocess.PIPE if capture else None, text=capture).stdout


def load_signing_key(key_path=None):
    if key_path is not None and str(key_path) != "-":
        return Path(key_path).expanduser().read_bytes()
    return read_signing_key("STEADKEY_RP2350_SIGNING_KEY", SIGNING_KEY)


def public_key_bootkey_hash(pub_pem_path=SIGNING_KEY_PUB):
    text = subprocess.run(
        ["openssl", "ec", "-pubin", "-in", str(pub_pem_path), "-text", "-noout"],
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, check=True, timeout=30
    ).stdout
    match = re.search(r"pub:\s*((?:\s*[0-9a-fA-F]{2}:?)+)", text)
    if not match:
        raise ValueError("Unable to parse secp256k1 public key bytes")
    raw = bytes.fromhex(re.sub(r"[^0-9a-fA-F]", "", match.group(1)))
    if len(raw) != 65 or raw[0] != 0x04:
        raise ValueError("Expected uncompressed 65-byte secp256k1 public key")
    return hashlib.sha256(raw[1:]).digest()


@contextmanager
def _secret_tempdir(prefix):
    if sys.platform == "darwin":
        disk = run_buffered(["hdiutil", "attach", "-nomount", "ram://65536"])
        if not re.fullmatch(r"/dev/disk\d+", disk):
            raise ValueError("hdiutil did not return a single RAM disk device")
        try:
            run_buffered(["diskutil", "eraseVolume", "HFS+", "SteadKeySecrets", disk])
            info = subprocess.check_output(("diskutil", "info", "-plist", disk), timeout=30)
            mount = plistlib.loads(info).get("MountPoint")
            if not mount or not Path(mount).is_dir() or not Path(mount).is_mount():
                raise ValueError("The SteadKey RAM disk did not mount")
            with tempfile.TemporaryDirectory(prefix=prefix, dir=mount) as directory:
                yield directory
        finally:
            run_buffered(["hdiutil", "detach", disk])
    else:
        base = Path("/dev/shm")
        if not base.is_mount() or not os.access(base, os.W_OK):
            raise ValueError("A writable /dev/shm mount is required for temporary key material")
        with tempfile.TemporaryDirectory(prefix=prefix, dir=base) as directory:
            yield directory


def _write_secret_file(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())


def _secure_wipe_file(path):
    if not path.exists():
        return
    try:
        size = path.stat().st_size
        if size > 0:
            with open(path, "r+b") as handle:
                handle.write(b"\x00" * size)
                handle.flush()
                os.fsync(handle.fileno())
    finally:
        path.unlink(missing_ok=True)


def objcopy_for(args):
    compiler_bin = getattr(args, "toolchain_bin", None)
    if compiler_bin:
        return str(compiler_bin / "arm-none-eabi-objcopy")
    default = ROOT / "firmware/build/rp2350-deps/arm/bin/arm-none-eabi-objcopy"
    return str(default) if default.exists() else "arm-none-eabi-objcopy"


RP_UNSIGNED = f"{PRODUCT}.elf"
RP_SIGNED = (f"{PRODUCT}.signed.bin", f"{PRODUCT}.signed.uf2")
RP_MANIFEST = "steadkey-rp2350-sign.json"
RP_OLD_OUTPUTS = (f"{PRODUCT}.bin", f"{PRODUCT}.uf2", f"{PRODUCT}.hex", f"{PRODUCT}.dis",
                  f"{PRODUCT}.elf.map", f"{PRODUCT}.signed.elf")


def image_hashes(directory, names):
    return {name: hashlib.sha256((directory / name).read_bytes()).hexdigest() for name in names}


def sign_image(args):
    directory = args.build_dir
    if not (directory / RP_UNSIGNED).exists() and (directory / RP_MANIFEST).is_file():
        check_signed_image(args)
        return
    with tempfile.TemporaryDirectory(prefix=".steadkey-rp-sign-", dir=directory.parent) as temporary:
        staging = Path(temporary)
        # Copy only the input needed for the standalone signing step.
        (staging / RP_UNSIGNED).write_bytes((directory / RP_UNSIGNED).read_bytes())
        staged_args = SimpleNamespace(**{**vars(args), "build_dir": staging})
        _sign_image(staged_args)
        check_signed_image(staged_args)
        publish_artifacts(staging, directory, (*RP_SIGNED, RP_MANIFEST), (RP_UNSIGNED, *RP_OLD_OUTPUTS))


def _sign_image(args):
    manifest = args.build_dir / RP_MANIFEST
    probe = subprocess.run((args.picotool, "help", "seal"), capture_output=True, text=True, timeout=10)
    if probe.returncode != 0:
        raise ValueError(
            f"{args.picotool} was built without MbedTLS (no 'seal' subcommand). "
            "Rebuild picotool with HAS_MBEDTLS=1 to sign RP2350 images."
        )
    elf = args.build_dir / f"{PRODUCT}.elf"
    signed_elf = args.build_dir / f"{PRODUCT}.signed.elf"
    signed_uf2 = args.build_dir / f"{PRODUCT}.signed.uf2"
    signed_bin = args.build_dir / f"{PRODUCT}.signed.bin"
    if not elf.exists():
        raise ValueError(f"Missing built ELF: {elf}")
    priv_pem = load_signing_key(args.key_path)
    expected_digest = public_key_bootkey_hash(args.key_pub)
    with _secret_tempdir("steadkey-rp2350-sign-") as path:
        key_file = Path(path) / "key.pem"
        otp_json = Path(path) / "bootkey.json"
        _write_secret_file(key_file, priv_pem)
        try:
            run_buffered([args.picotool, "seal", "--hash", "--sign", str(elf), str(signed_elf),
                          str(key_file), str(otp_json)], timeout=600)
        finally:
            _secure_wipe_file(key_file)
        otp_data = json.loads(otp_json.read_text(encoding="utf-8"))
        # picotool 2.2.0 emits the digest as 32 bytes at the top level.
        if otp_data.get("bootkey0") != list(expected_digest):
            raise ValueError("picotool seal BOOTKEY0 digest does not match public key")
    run_buffered([args.picotool, "uf2", "convert", str(signed_elf), str(signed_uf2), "--abs-block", hex(E10_ADDRESS)])
    run_buffered([objcopy_for(args), "-O", "binary", str(signed_elf), str(signed_bin)])
    check_image(args.build_dir, signed=True, flash_mib=args.flash_mib)
    info = run(args.picotool, "info", "-a", str(signed_elf), capture=True)
    if not re.search(r"^\s*signature:\s+verified\s*$", info, re.M | re.I):
        raise ValueError("Signed ELF metadata verification did not report a signature block")
    manifest.write_text(json.dumps(image_hashes(args.build_dir, RP_SIGNED), indent=2) + "\n")


def check_security_host(args):
    psa = args.psa_crypto.resolve()
    lfs = ROOT / "firmware/build/rp2350-deps/littlefs"
    sdk = args.pico_sdk.resolve() / "src"
    main_dir = ROOT / "firmware/main"
    with tempfile.TemporaryDirectory(prefix="steadkey-rp2350-sec-host-") as directory:
        build_dir = Path(directory) / "build"
        cmake_lists = Path(directory) / "CMakeLists.txt"
        cmake_lists.write_text(f"""cmake_minimum_required(VERSION 3.16)
project(steadkey_rp2350_sec_host C)
set(ENABLE_PROGRAMS OFF CACHE BOOL "" FORCE)
set(ENABLE_TESTING OFF CACHE BOOL "" FORCE)
set(GEN_FILES ON CACHE BOOL "" FORCE)
add_compile_definitions(TF_PSA_CRYPTO_USER_CONFIG_FILE="steadkey_psa_config.h")
include_directories("{SOURCE}")
add_subdirectory("{psa}" psa)
set(crypto_sources
    "{main_dir / 'hal/crypto.c'}"
    "{ROOT / 'firmware/platform/common/crypto_psa.c'}")
include_directories(
    "{SOURCE}" "{main_dir}" "{ROOT / 'firmware/boards'}"
    "{psa / 'include'}" "{psa / 'drivers/builtin/include'}" "{psa / 'platform/include'}")
add_executable(rp2350_security_test
    "{ROOT / 'tools/regression/vault_host/rp2350_security_test.c'}" ${{crypto_sources}})
target_link_libraries(rp2350_security_test PRIVATE tfpsacrypto)
add_executable(rp2350_storage_test
    "{ROOT / 'tools/regression/vault_host/rp2350_storage_test.c'}"
    "{lfs / 'lfs.c'}" "{lfs / 'lfs_util.c'}"
    "{main_dir / 'record/record_crypto.c'}" ${{crypto_sources}})
target_include_directories(rp2350_storage_test PRIVATE "{lfs}"
    "{sdk / 'rp2_common/hardware_flash/include'}" "{sdk / 'rp2_common/hardware_sync/include'}"
    "{sdk / 'rp2350/hardware_regs/include'}")
target_link_libraries(rp2350_storage_test PRIVATE tfpsacrypto)
""", encoding="utf-8")
        run_buffered(["cmake", "-S", directory, "-B", str(build_dir), "-G", "Ninja",
                      f"-DPython3_EXECUTABLE={sys.executable}"], timeout=600)
        run_buffered(["cmake", "--build", str(build_dir)], timeout=600)
        run_buffered([str(build_dir / "rp2350_security_test")])
        run_buffered([str(build_dir / "rp2350_storage_test")])


def check_image(directory, signed=False, *, flash_mib):
    stem = f"{PRODUCT}.signed" if signed else PRODUCT
    binary = (directory / f"{stem}.bin").read_bytes()
    uf2 = (directory / f"{stem}.uf2").read_bytes()
    if not 0 < len(binary) <= 0xFF000 or not uf2 or len(uf2) % 512:
        raise ValueError("Malformed image or firmware overlaps the reserved sector/Vault")

    if f"steadkey-rp2350-zero-{flash_mib}m".encode() not in binary:
        raise ValueError("RP2350 image does not match selected Flash capacity")
    pages = (len(binary) + PAGE - 1) // PAGE
    addresses = set()
    workaround = False
    for offset in range(0, len(uf2), 512):
        magic0, magic1, flags, address, size, index, total, family = struct.unpack_from("<8I", uf2, offset)
        magic_end, = struct.unpack_from("<I", uf2, offset + 508)
        if (magic0, magic1, magic_end) != UF2_MAGIC or size != PAGE:
            raise ValueError(f"Malformed UF2 block at file offset {offset}")
        payload = uf2[offset + 32:offset + 32 + PAGE]
        if family == ABSOLUTE_FAMILY:
            extension, = struct.unpack_from("<I", uf2, offset + 32 + PAGE)
            if (offset or flags != 0xA000 or address != E10_ADDRESS or index != 0 or total != 2
                    or payload != bytes([0xEF]) * PAGE or extension != 0x9957E304):
                raise ValueError("Unexpected RP2350-E10 workaround block")
            workaround = True
            continue
        position = address - FLASH_START
        if (family != ARM_FAMILY or flags != 0x2000 or not 0 <= position < len(binary)
                or position % PAGE or index != position // PAGE or total != pages or address in addresses):
            raise ValueError(f"Unexpected UF2 Flash target {address:#010x}")
        expected = binary[position:position + PAGE]
        if payload[:len(expected)] != expected:
            raise ValueError(f"BIN and UF2 differ at Flash address {address:#010x}")
        addresses.add(address)
    if not workaround or len(addresses) != pages:
        raise ValueError("Incomplete UF2 image")
    return binary


def build(args):
    directory = args.build_dir
    directory.parent.mkdir(parents=True, exist_ok=True)
    log = directory.parent / f"{directory.name}-failure.log"
    with tempfile.TemporaryDirectory(prefix=".steadkey-rp-build-", dir=directory.parent) as temporary:
        staging = Path(temporary)
        staged_args = SimpleNamespace(**{**vars(args), "build_dir": staging})
        _build(staged_args, log)
        publish_artifacts(staging, directory, (RP_UNSIGNED,), (*RP_SIGNED, RP_MANIFEST, *RP_OLD_OUTPUTS))
    log.unlink(missing_ok=True)


def _build(args, log):
    env = {**os.environ, "TZ": "UTC", "LC_ALL": "C"}
    if args.toolchain_bin:
        env["PATH"] = str(args.toolchain_bin.resolve()) + os.pathsep + env["PATH"]
    started = datetime.now(timezone.utc)
    fixture = args.ccid_fixture or args.oath_fixture or args.piv_fixture or args.openpgp_fixture
    run_buffered(["cmake", "-S", str(SOURCE), "-B", str(args.build_dir), "-G", "Ninja",
        f"-DSTEADKEY_FLASH_MIB={args.flash_mib}", f"-DSTEADKEY_FIRMWARE_VERSION={args.firmware_version}",
        "-DCMAKE_BUILD_TYPE=Release", f"-DPython3_EXECUTABLE={sys.executable}",
        f"-DSTEADKEY_ALLOW_TEST_FIRMWARE={'ON' if fixture else 'OFF'}",
        f"-DPICO_SDK_PATH={args.pico_sdk.resolve()}",
        f"-DTF_PSA_CRYPTO_SOURCE={args.psa_crypto.resolve()}",
        f"-DLITTLEFS_SOURCE={args.littlefs.resolve()}",
        f"-DSTEADKEY_CCID_FIXTURE={'ON' if args.ccid_fixture else 'OFF'}",
        f"-DSTEADKEY_OATH_FIXTURE={'ON' if args.oath_fixture else 'OFF'}",
        f"-DSTEADKEY_PIV_FIXTURE={'ON' if args.piv_fixture else 'OFF'}",
        f"-DSTEADKEY_OPENPGP_FIXTURE={'ON' if args.openpgp_fixture else 'OFF'}",
        f"-DSTEADKEY_DISABLE_USB_BOOTSEL={'ON' if args.disable_usb_bootsel else 'OFF'}"], env=env, timeout=600, log=log)
    run_buffered(["cmake", "--build", str(args.build_dir)], env=env, timeout=600, log=log)
    image = check_image(args.build_dir, flash_mib=args.flash_mib)
    if (not fixture or args.disable_usb_bootsel) and b"SteadKey RP2350-Zero BOOTSEL v1" in image:
        raise ValueError("Unexpected USB BOOTSEL command in RP2350 firmware")
    info = run_buffered([args.picotool, "info", "-b", "-l", str(args.build_dir / f"{PRODUCT}.bin")])
    if not re.search(rf"^\s*version:\s+{re.escape(args.firmware_version)}\s*$", info, re.M):
        raise ValueError("RP2350 binary version does not match the requested version")
    dates = {f"{date:%b} {date.day} {date:%Y}" for date in (started, datetime.now(timezone.utc))}
    match = re.search(r"^\s*build date:\s+([A-Za-z]{3} +\d{1,2} +\d{4})\s*$", info, re.M)
    if not match or " ".join(match[1].split()) not in dates:
        raise ValueError("RP2350 binary build date does not match this full build")


def check_ccid_host(args):
    psa = args.psa_crypto.resolve()
    includes = (SOURCE, ROOT / "firmware/main", ROOT / "firmware/platform/tinyusb", args.pico_sdk.resolve() / "lib/tinyusb/src", psa / "include",
                psa / "drivers/builtin/include", psa / "platform/include")
    with tempfile.TemporaryDirectory(prefix="steadkey-ccid-host-") as directory:
        executable = Path(directory) / "usb_ccid_test"
        include_args = [flag for path in includes for flag in ("-I", str(path))]
        command = [args.cc, "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter", "-DCFG_TUSB_MCU=OPT_MCU_RP2040",
            *include_args, str(ROOT / "tools/regression/vault_host/usb_ccid_test.c"), str(ROOT / "firmware/platform/tinyusb/usb_ccid.c"), str(ROOT / "firmware/main/protocol/usb_ccid_service.c"), str(ROOT / "firmware/main/protocol/ccid_wire.c"),
            str(ROOT / "firmware/main/protocol/ccid_apdu.c"), str(ROOT / "firmware/main/protocol/ccid_dispatch.c"), str(ROOT / "firmware/main/auth/ccid_access.c"),
            "-o", str(executable)]
        run_buffered(command)
        run_buffered([str(executable)])
        run_buffered([*command, "-DSTEADKEY_USB_PIV=1"])
        run_buffered([str(executable)])


def rom_selection(args):
    if not re.fullmatch(r"[0-9A-Fa-f]{16}", args.serial):
        raise ValueError("Enter the 16-digit BOOTSEL USB serial number")
    return ("--vid", "0x2e8a", "--pid", "0x000f", "--ser", args.serial.upper())


def rom_target(args):
    selection = rom_selection(args)
    info = run(args.picotool, "info", "-d", *selection, capture=True)
    print(info.strip(), flush=True)
    if not re.search(r"^\s*type:\s+RP2350\s*$", info, re.M):
        raise ValueError("No matching RP2350 in BOOTSEL mode")
    if not re.search(r"^\s*package:\s+QFN60\s*$", info, re.M):
        raise ValueError("The selected device is not RP2350A")
    chip = re.search(r"^\s*chipid:\s+0x([0-9a-f]+)\s*$", info, re.M | re.I)
    flash = re.search(r"^\s*flash size:\s+(\d+)K\s*$", info, re.M)
    devinfo = re.search(r"^\s*flash devinfo:\s+0x([0-9a-f]+)\s*$", info, re.M | re.I)
    mib = args.flash_mib or 4
    # Prefer measured capacity. CS0_SIZE is encoded in bits 11:8 of FLASH_DEVINFO.
    flash_ok = (int(flash[1]) == mib * 1024 if flash else
                devinfo and (int(devinfo[1], 16) >> 8 & 15) == {2: 9, 4: 10}[mib])
    if not chip or int(chip[1], 16) != int(args.serial, 16) or not flash_ok:
        raise ValueError("Unable to verify the selected device and its Flash geometry")
    return selection


def enter_bootsel(args):
    selection = rom_selection(args)

    def present():
        probe = subprocess.run((args.picotool, "info", "-d", *selection), capture_output=True, text=True, timeout=5)
        return probe.returncode == 0 and "Device Information" in probe.stdout

    if present():
        rom_target(args)
        return
    # Use the application serial and its USB strings to disambiguate devices
    # sharing the configured VID/PID before issuing the SteadKey-only request.
    if not args.application_serial or not re.fullmatch(r"[0-9]{8}", args.application_serial):
        raise ValueError("Enter the eight-digit SteadKey application USB serial")
    try:
        from fido2.ctap import CtapError
        from fido2.ctap2 import Ctap2
        from fido2.hid import list_descriptors, open_device
    except ImportError as error:
        raise ValueError("Install python-fido2 for automatic BOOTSEL entry") from error
    from steadkey_shared.usb_identity import load_usb_identity
    identity = load_usb_identity()
    targets = [device for device in list_descriptors() if
               device.vid == identity.vid and (device.pid, device.product_name) in identity.product_pairs and
               device.serial_number == args.application_serial]
    if len(targets) != 1:
        raise ValueError("No uniquely matching SteadKey application. Enter BOOTSEL with BOOT + RESET.")
    event = Event()
    timer = Timer(5, event.set)
    try:
        device = open_device(targets[0].path)
        try:
            if bytes(Ctap2(device).info.aaguid).hex() != "6885e12d559c49cbab952b3d37438f01":
                raise ValueError("The selected device did not report the SteadKey AAGUID.")
            timer.start()
            device.call(0x50, b"SteadKey RP2350-Zero BOOTSEL v1", event=event)
        finally:
            timer.cancel()
            device.close()
    except CtapError as error:
        raise ValueError(f"Automatic BOOTSEL entry failed: {error}. BOOT + RESET is available.") from error
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        if present():
            rom_target(args)
            return
        time.sleep(0.25)
    raise ValueError("The expected ROM serial did not enumerate after automatic reboot")


def read_readable_otp(args, selection):
    # Picotool only identifies denied reads in its text output. The binary dump
    # can include undefined bytes for denied rows, including page lock rows.
    dump = run(args.picotool, "otp", "dump", "-r", *selection, capture=True)
    rows = []
    for line in dump.splitlines():
        match = re.fullmatch(r"([0-9a-fA-F]{4}):\s*((?:[0-9a-fA-FX]{8},\s*){8})", line)
        if not match:
            continue
        if int(match[1], 16) != len(rows):
            raise ValueError("Unexpected OTP dump row order")
        for token in match[2].split(",")[:-1]:
            row = token.strip()
            rows.append(None if row == "XXXXXXXX" else int(row, 16) & 0xffffff)
    if len(rows) != 4096 or all(row is None for row in rows):
        raise ValueError("Unexpected OTP dump length or access state")
    return rows


def check_signed_image(args):
    directory = args.build_dir
    manifest = directory / RP_MANIFEST
    if not manifest.is_file():
        raise ValueError("RP2350 signed output is missing; run --only sign,verify")
    stored = json.loads(manifest.read_text())
    names = RP_SIGNED
    # Accept existing coherent packages from the previous workflow as well.
    legacy = (*RP_SIGNED, RP_UNSIGNED, f"{PRODUCT}.signed.elf")
    if stored.keys() == set(legacy):
        names = legacy
    if stored != image_hashes(directory, names):
        raise ValueError("RP2350 signed output is stale; run --only build,sign,verify")
    image = check_image(directory, signed=True, flash_mib=args.flash_mib)
    info = run_buffered([args.picotool, "info", "-a", str(directory / RP_SIGNED[0])])
    if not re.search(r"^\s*signature:\s+verified\s*$", info, re.M | re.I):
        raise ValueError("picotool did not verify the RP2350 signed BIN")
    return image


def recheck_otp(args, target, before):
    if before != read_readable_otp(args, target):
        raise ValueError("OTP differs after Flash operation. Device remains in BOOTSEL mode.")


def flash_image(args, *, already_in_rom=False):
    image = check_signed_image(args)
    if args.application_serial and not already_in_rom:
        enter_bootsel(args)
    target = rom_target(args)
    with tempfile.TemporaryDirectory(prefix="steadkey-rp2350-") as path:
        before = read_readable_otp(args, target)
        binary = Path(path) / "application.bin"
        binary.write_bytes(image)
        # Write only the verified BIN at the fixed application address.
        run(args.picotool, "load", "--ignore-partitions", "-u", "-v", str(binary),
            "-o", hex(FLASH_START), *target)
        recheck_otp(args, target, before)
    print("Flash readback and OTP comparison passed. Board remains in BOOTSEL mode.", flush=True)


def erase_user_data(args):
    flash_end = FLASH_START + args.flash_mib * 1024 * 1024
    target = rom_target(args)
    with tempfile.TemporaryDirectory(prefix="steadkey-rp2350-erase-") as path:
        before = read_readable_otp(args, target)
        run(args.picotool, "erase", "-r", hex(USER_DATA_START), hex(flash_end), *target)
        erased = Path(path) / "erased.bin"
        run(args.picotool, "save", "-r", hex(USER_DATA_START), hex(flash_end), str(erased), *target)
        if erased.stat().st_size != flash_end - USER_DATA_START or any(
                byte != 0xff for byte in erased.read_bytes()):
            raise ValueError("User-data erase readback did not match the complete expected range")
        recheck_otp(args, target, before)
    print("User-data erase verified. Board remains in BOOTSEL mode.", flush=True)


def reboot(args):
    run(args.picotool, "reboot", "-a", *rom_target(args))
