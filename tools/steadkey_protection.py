"""Explicit permanent-protection entry for a named board; never used by the daily pipeline."""
import argparse
import hashlib
import io
import json
import os
import re
import sys
import time
import subprocess
from pathlib import Path

from steadkey_shared.steadkey_rp2350_zero import (
    DEFAULT_PICOTOOL, SIGNING_KEY_PUB, _secret_tempdir, _secure_wipe_file, _write_secret_file,
    public_key_bootkey_hash, rom_target, run,
)
import struct
from importlib.metadata import PackageNotFoundError, version

from steadkey_shared import steadkey_s3 as s3
from steadkey_shared.steadkey_workflow import ROOT, check, configured_path, step_arguments, steps
from build_checks.check_single_app import expected_layout

S3_ORDER = ("hmac-root", "secure-boot", "disable-jtag", "secure-download")
S3_JTAG_EFUSES = ("DIS_PAD_JTAG", "DIS_USB_JTAG")
S3_JTAG_UNCHANGED_FLAGS = (
    "DIS_USB_SERIAL_JTAG", "DIS_USB_OTG", "DIS_USB_OTG_DOWNLOAD_MODE",
    "DIS_USB_SERIAL_JTAG_DOWNLOAD_MODE", "DIS_DOWNLOAD_MODE",
    "DIS_DIRECT_BOOT", "DIS_FORCE_DOWNLOAD", "SPI_BOOT_CRYPT_CNT",
    "SOFT_DIS_JTAG", "STRAP_JTAG_SEL", "USB_PHY_SEL",
)
S3_PUB = configured_path("STEADKEY_S3_SIGNING_PUBKEY", ROOT / "keys/secure-boot/steadkey-secure-boot.pub.pem")
ESPTOOL_VERSION = "5.7.0"

def read_otp(args, selection, output):
    run(args.picotool, "otp", "dump", "-r", "--output", str(output), *selection)
    snapshot = output.read_bytes()
    if len(snapshot) != 4096 * 4:
        raise ValueError("Unexpected OTP snapshot size")
    return snapshot


def save_private_snapshot(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as output:
        output.write(data)


def _decode_vote3(raw24):
    b0, b1, b2 = raw24 & 0xff, (raw24 >> 8) & 0xff, (raw24 >> 16) & 0xff
    return (b0 & b1) | (b1 & b2) | (b0 & b2)


def _read_lock_voted_byte(args, target, row_name):
    out = run(args.picotool, "otp", "get", "-r", row_name, *target, capture=True)
    match = re.search(r"^\s*VALUE\s+0x([0-9a-fA-F]+)\s*$", out, re.M)
    if not match:
        raise ValueError(f"Unable to parse {row_name} readback from picotool")
    return _decode_vote3(int(match.group(1), 16))


def _apply_page_lock(args, target, tmp, page, lock_bl, lock_ns, lock_s, expected_byte):
    perms_json = tmp / f"perms_p{page}.json"
    perms_json.write_text(json.dumps({
        str(page): {
            "no_key_state": 0,
            "key_r": 0,
            "key_w": 0,
            "lock_bl": lock_bl,
            "lock_ns": lock_ns,
            "lock_s": lock_s,
        }
    }), encoding="utf-8")
    run(args.picotool, "otp", "permissions", str(perms_json), *target)
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        probe = subprocess.run((args.picotool, "info", "-d", *target), capture_output=True, text=True, timeout=5)
        if probe.returncode == 0 and "Device Information" in probe.stdout:
            break
        time.sleep(0.25)
    else:
        raise ValueError(f"RP2350 did not return to BOOTSEL after setting page {page} OTP permissions")
    if _read_lock_voted_byte(args, target, f"PAGE{page}_LOCK1") != expected_byte:
        raise ValueError(f"PAGE{page}_LOCK1 verification failed (expected 0x{expected_byte:02x})")


def _read_otp_fields(args, target, reg_name):
    out = run(args.picotool, "otp", "get", reg_name, *target, capture=True)
    fields = {}
    for line in out.splitlines():
        match = re.search(r"field\s+([A-Z0-9_]+)\b[^=]*=\s*([0-9a-fA-F]+)\s*$", line.strip())
        if match:
            fields[match.group(1)] = int(match.group(2), 16)
    return fields


def _verify_provisioned_otp(args, target, after_snapshot, bootkey_rows, keep_swd):
    if _read_lock_voted_byte(args, target, "PAGE2_LOCK1") != 0x15:
        raise ValueError("Post-provisioning check failed: PAGE2_LOCK1 != 0x15")
    if _read_lock_voted_byte(args, target, "PAGE48_LOCK1") != 0x3D:
        raise ValueError("Post-provisioning check failed: PAGE48_LOCK1 != 0x3D")
    bootkey_after = [
        int.from_bytes(after_snapshot[(0x0080 + i) * 4:(0x0080 + i) * 4 + 2], "little")
        for i in range(16)
    ]
    if bootkey_after != bootkey_rows:
        raise ValueError("Post-provisioning check failed: BOOTKEY0 does not match expected public key digest")

    flags1 = _read_otp_fields(args, target, "BOOT_FLAGS1")
    if flags1.get("KEY_VALID") != 0x1 or flags1.get("KEY_INVALID") != 0xe:
        raise ValueError(f"Post-provisioning check failed: unexpected BOOT_FLAGS1 {flags1}")

    flags0 = _read_otp_fields(args, target, "BOOT_FLAGS0")
    expected_flags0 = {
        "DISABLE_SRAM_WINDOW_BOOT": 1,
        "DISABLE_XIP_ACCESS_ON_SRAM_ENTRY": 1,
        "DISABLE_BOOTSEL_UART_BOOT": 1,
        "DISABLE_BOOTSEL_EXEC2": 1,
        "DISABLE_BOOTSEL_USB_MSD_IFC": 0,
        "DISABLE_BOOTSEL_USB_PICOBOOT_IFC": 0,
        "ROLLBACK_REQUIRED": 0,
    }
    for field, want in expected_flags0.items():
        if flags0.get(field) != want:
            raise ValueError(f"Post-provisioning check failed: BOOT_FLAGS0.{field}={flags0.get(field)} (expected {want})")

    crit1 = _read_otp_fields(args, target, "CRIT1")
    expected_crit1 = {"SECURE_BOOT_ENABLE": 1, "GLITCH_DETECTOR_ENABLE": 1}
    if not keep_swd:
        expected_crit1.update({"DEBUG_DISABLE": 1, "SECURE_DEBUG_DISABLE": 1})
    for field, want in expected_crit1.items():
        if crit1.get(field) != want:
            raise ValueError(f"Post-provisioning check failed: CRIT1.{field}={crit1.get(field)} (expected {want})")


def check_rp2350_reserved_keys(snapshot):
    # Plan A is fixed to BOOTKEY0 and root Page 48. Page 2 is shared by all four
    # signature digests, so never lock it when another key is already present.
    def occupied(first, end):
        return any(snapshot[first * 4:end * 4])

    check(not occupied(0x90, 0xC0), "Another RP2350 boot key is present; refusing to lock shared OTP Page 2")
    check(not occupied(0x0F84, 0x0F85) and not occupied(0x0FE0, 0x0FE1),
          "Unexpected existing RP2350 OTP access-key configuration")
    check(not occupied(0x0C11, 0x0C40), "OTP Page 48 contains unrelated data; refusing to lock the page")
    for page in range(49, 52):
        lock0 = 0x0FE0 + 2 * (page - 48)
        check(not occupied(page * 64, (page + 1) * 64) and not occupied(lock0, lock0 + 2),
              f"RP2350 reserved root Page {page} has data or locks; refusing to add another root")


def provision_otp(args):
    if not args.confirm_irreversible_otp_burn:
        raise ValueError(
            "Refusing to write irreversible OTP fuses without --confirm-irreversible-otp-burn. "
            "Use --only plan --protection plan-a to inspect the exact values first."
        )
    resume = args.resume_provision
    target = rom_target(args)
    expected_digest = public_key_bootkey_hash(args.key_pub)
    bootkey_rows = [int.from_bytes(expected_digest[i:i + 2], "little") for i in range(0, 32, 2)]

    with _secret_tempdir("steadkey-rp2350-prov-") as path:
        tmp = Path(path)
        before = read_otp(args, target, tmp / "otp-before.bin")
        check_rp2350_reserved_keys(before)
        boot_flags1 = _read_otp_fields(args, target, "BOOT_FLAGS1")
        check(boot_flags1.get("KEY_VALID") in (0, 1) and boot_flags1.get("KEY_INVALID") in (0, 0xE),
              "Unknown RP2350 boot-key policy; refusing Plan A")
        page48_slice = before[0x0c00 * 4:(0x0c11) * 4]
        page48_words = [
            int.from_bytes(before[(0x0c00 + i) * 4:(0x0c00 + i) * 4 + 2], "little")
            for i in range(17)
        ]
        page48_lock1_raw = int.from_bytes(before[0x0fe1 * 4:0x0fe2 * 4], "little")
        page48_lock1 = _decode_vote3(page48_lock1_raw)
        page48_already_locked = False
        if page48_lock1_raw:
            if page48_lock1 == 0x3D and resume:
                page48_already_locked = True
            elif page48_lock1 == 0x3D:
                raise ValueError(
                    "PAGE48_LOCK1 is already locked (0x3D). "
                    "Pass --resume-provision only if resuming an interrupted provision-otp before SECURE_BOOT_ENABLE."
                )
            else:
                raise ValueError(f"PAGE48_LOCK1 has unexpected non-zero lock byte 0x{page48_lock1:02x}; refusing.")
        elif any(page48_slice):
            if not resume:
                raise ValueError(
                    "OTP Page 48 is non-zero and unlocked. "
                    "Pass --resume-provision only if resuming an interrupted provision-otp on this test board."
                )
            if (page48_words[16] != 0xB10E or
                    all(w == 0 for w in page48_words[:16]) or
                    all(w == 0xffff for w in page48_words[:16])):
                raise ValueError("Existing unlocked Page 48 root is incomplete or invalid; refusing to lock.")

        crit1_fields_before = _read_otp_fields(args, target, "CRIT1")
        if crit1_fields_before.get("SECURE_BOOT_ENABLE") != 0:
            raise ValueError("CRIT1.SECURE_BOOT_ENABLE is already set or unreadable; refusing to provision.")

        page2_lock1_raw = int.from_bytes(before[0x0f85 * 4:0x0f86 * 4], "little")
        page2_lock1 = _decode_vote3(page2_lock1_raw)
        page2_already_locked = (page2_lock1 == 0x15)
        bootkey_before = [
            int.from_bytes(before[(0x0080 + i) * 4:(0x0080 + i) * 4 + 2], "little")
            for i in range(16)
        ]
        if page2_already_locked:
            if bootkey_before != bootkey_rows:
                raise ValueError("PAGE2_LOCK1 is already locked with a different BOOTKEY0; refusing to provision.")
        elif page2_lock1_raw:
            raise ValueError(f"PAGE2_LOCK1 has unexpected lock byte 0x{page2_lock1:02x}; refusing to provision.")

        if not page2_already_locked or not page48_already_locked:
            flags0_before = _read_otp_fields(args, target, "BOOT_FLAGS0")
            if flags0_before.get("DISABLE_BOOTSEL_EXEC2") != 0:
                raise ValueError("BOOT_FLAGS0.DISABLE_BOOTSEL_EXEC2 is already set or unreadable; cannot run otp permissions.")

        # Step 1: Write public BOOTKEY0 (ECC) + lock PAGE2_LOCK1 via otp permissions (EXEC2) and verify lock before writing any secret.
        if not page2_already_locked:
            if bootkey_before != bootkey_rows:
                if any(bootkey_before):
                    raise ValueError("BOOTKEY0 already contains different data; refusing to overwrite.")
                key_bin = tmp / "bootkey0.bin"
                key_bin.write_bytes(b"".join(struct.pack("<H", w) for w in bootkey_rows))
                run(args.picotool, "otp", "load", "-e", "-s", "0x0080", str(key_bin), *target)
            _apply_page_lock(args, target, tmp, 2, lock_bl=1, lock_ns=1, lock_s=1, expected_byte=0x15)

        # Step 2: Write Page 48 hardware root (unless resuming), immediately lock PAGE48_LOCK1, and verify lock.
        if not page48_already_locked:
            if not any(page48_slice):
                root_bin = tmp / "root.bin"
                _write_secret_file(root_bin, os.urandom(32) + struct.pack("<H", 0xB10E))
                try:
                    run(args.picotool, "otp", "load", "-e", "-s", "0x0c00", str(root_bin), *target)
                finally:
                    _secure_wipe_file(root_bin)
            _apply_page_lock(args, target, tmp, 48, lock_bl=3, lock_ns=3, lock_s=1, expected_byte=0x3D)

        # Step 3: BOOT_FLAGS1 (KEY_VALID=0x1, KEY_INVALID=0xe)
        run(args.picotool, "otp", "set", "BOOT_FLAGS1.KEY_VALID", "0x1", *target)
        run(args.picotool, "otp", "set", "BOOT_FLAGS1.KEY_INVALID", "0xe", *target)
        # Step 4: BOOT_FLAGS0 (minimal Plan A; keep USB MSD + PICOBOOT, scratch for software BOOTSEL, and ROLLBACK_REQUIRED=0)
        for field in (
            "BOOT_FLAGS0.DISABLE_SRAM_WINDOW_BOOT",
            "BOOT_FLAGS0.DISABLE_XIP_ACCESS_ON_SRAM_ENTRY",
            "BOOT_FLAGS0.DISABLE_BOOTSEL_UART_BOOT",
            "BOOT_FLAGS0.DISABLE_BOOTSEL_EXEC2",
        ):
            run(args.picotool, "otp", "set", field, "1", *target)
        # Step 5: CRIT1 (Page 1; SECURE_BOOT_ENABLE also permanently disables RISC-V; Page 0 CRIT0 is factory-locked)
        crit1_fields = ["CRIT1.GLITCH_DETECTOR_ENABLE"]
        if not args.keep_swd:
            crit1_fields.extend(["CRIT1.DEBUG_DISABLE", "CRIT1.SECURE_DEBUG_DISABLE"])
        crit1_fields.append("CRIT1.SECURE_BOOT_ENABLE")
        for field in crit1_fields:
            run(args.picotool, "otp", "set", field, "1", *target)
        after = read_otp(args, target, tmp / "otp-after.bin")
        check_rp2350_reserved_keys(after)
        _verify_provisioned_otp(args, target, after, bootkey_rows, args.keep_swd)
        if args.snapshot_after:
            save_private_snapshot(args.snapshot_after, after)
    swd_note = "SWD kept enabled" if args.keep_swd else "SWD permanently disabled"
    print(f"Provisioned and verified RP2350 Plan A OTP ({swd_note}, BOOTKEY0 {expected_digest.hex()}). Board remains in BOOTSEL.", flush=True)


def write_otp_plan(args):
    digest = public_key_bootkey_hash(args.key_pub)
    bootkey_rows = [int.from_bytes(digest[i:i + 2], "little") for i in range(0, 32, 2)]
    plan = {
        "comment": "SteadKey RP2350 Plan A minimal production OTP plan (read-only dry-run artifact; per-device hardware root on Page 48 is generated at provisioning time).",
        "bootkey0_sha256": digest.hex(),
        "bootkey0_ecc_rows_0x0080_to_0x008f": [f"0x{word:04x}" for word in bootkey_rows],
        "page2_lock1": {"LOCK_BL": "READ_ONLY (0x1)", "LOCK_S": "READ_ONLY (0x1)"},
        "hardware_root_page": {
            "page": 48,
            "data_rows": "0x0c00..0x0c0f (16 ECC rows = 32-byte per-device random root)",
            "magic_row": "0x0c10 (ECC 0xB10E)",
            "page48_lock1": {"LOCK_BL": "INACCESSIBLE (0x3)", "LOCK_NS": "INACCESSIBLE (0x3)", "LOCK_S": "READ_ONLY (0x1)"},
        },
        "BOOT_FLAGS1": {"KEY_VALID": "0x1", "KEY_INVALID": "0xe"},
        "BOOT_FLAGS0": {
            "DISABLE_SRAM_WINDOW_BOOT": 1,
            "DISABLE_XIP_ACCESS_ON_SRAM_ENTRY": 1,
            "DISABLE_BOOTSEL_UART_BOOT": 1,
            "DISABLE_BOOTSEL_EXEC2": 1,
            "DISABLE_BOOTSEL_USB_MSD_IFC": 0,
            "DISABLE_BOOTSEL_USB_PICOBOOT_IFC": 0,
            "ROLLBACK_REQUIRED": 0,
        },
        "CRIT0": {"RISCV_DISABLE": 1, "ARM_DISABLE": 0},
        "CRIT1": {
            "BOOT_ARCH": 0,
            "SECURE_BOOT_ENABLE": 1,
            "DEBUG_DISABLE": int(not args.keep_swd),
            "SECURE_DEBUG_DISABLE": int(not args.keep_swd),
            "GLITCH_DETECTOR_ENABLE": 1,
        },
    }
    text = json.dumps(plan, indent=2) + "\n"
    if args.output:
        with args.output.open("x", encoding="utf-8") as output:
            output.write(text)
        print(f"Wrote OTP plan to {args.output} (BOOTKEY0 {digest.hex()})", flush=True)
    else:
        print(text, end="", flush=True)


def snapshot_rp2350(args):
    target = rom_target(args)
    with _secret_tempdir("steadkey-rp-otp-snapshot-") as path:
        data = read_otp(args, target, Path(path) / "otp.bin")
    save_private_snapshot(args.output, data)
    print("Saved read-only OTP snapshot.")


def s3_plan(args):
    secure_download = {"ENABLE_SECURITY_DOWNLOAD": 1, "must_be_last": True}
    if "disable-jtag" not in args.protections:
        if args.keep_jtag:
            secure_download["keep_jtag"] = True
        else:
            secure_download["requires_jtag_decision"] = (
                "apply refuses if DIS_PAD_JTAG or DIS_USB_JTAG is unset unless "
                "disable-jtag or --keep-jtag is specified"
            )
    changes = {
        "hmac-root": {"default_slot": "KEY0",
                      "existing_slots": "stop without writing if any root or occupied non-public slot is found",
                      "new_root": "KEY0 only; protect reads, writes and key purpose"},
        "secure-boot": {"KEY1": "SECURE_BOOT_DIGEST0; readable, write-protected",
                        "SECURE_BOOT_EN": 1},
        "disable-jtag": {"DIS_PAD_JTAG": 1, "DIS_USB_JTAG": 1, "default": False, "idempotent": True,
                         "requires_clear": ["DIS_USB_SERIAL_JTAG"],
                         "note": "must run before secure-download; writes only unset bits"},
        "secure-download": secure_download,
    }
    unchanged = ["all unselected key slots", "global RD_DIS write-lock", "Flash Encryption",
                 "remaining Secure Boot digest slots/revocations"]
    if "disable-jtag" in args.protections:
        unchanged.extend(["DIS_USB_SERIAL_JTAG", "SOFT_DIS_JTAG", "STRAP_JTAG_SEL", "WR_DIS"])
    elif args.keep_jtag:
        unchanged.append("JTAG policy (explicitly kept via --keep-jtag)")
    else:
        unchanged.append("JTAG policy")
    payload = json.dumps({"board": args.board, "device_access": "none", "changes": {
        name: changes[name] for name in args.protections},
        "unchanged": unchanged}, ensure_ascii=False, indent=2) + "\n"
    if args.output:
        with args.output.open("x", encoding="utf-8") as output:
            output.write(payload)
    else:
        print(payload, end="")


def s3_flash_inputs(capacity):
    # Use the same production verification as the daily signing workflow.
    directory = s3.directory_for("production", capacity)
    _, table, app, layout = expected_layout(capacity * 1024 * 1024)
    paths = {0: directory / "bootloader/bootloader.signed.bin",
             table: directory / "partition_table/partition-table.bin",
             app: directory / "steadkey.signed.bin"}
    images = {address: path.read_bytes() for address, path in paths.items()}
    print(s3.verify_signed("production", capacity), flush=True)
    check(all(path.read_bytes() == images[address] for address, path in paths.items()),
          "Production artifacts changed during verification; retry separately")
    # Secure Boot V2 block stores the public-key material after the image digest.
    boot = images[0]
    digest = hashlib.sha256(boot[-4096 + 36:-4096 + 36 + 776]).digest()
    _, _, vault_addr, vault_size = layout[b"vault"]
    return images, digest, (vault_addr, vault_size)


def _s3_readback(esp, flash_mib, images, blank_vault):
    import esptool

    # The trusted vendor stub runs in RAM only. All flash operations here are reads.
    stub = esp.run_stub()
    actual = esptool.detect_flash_size(stub)
    check(actual == f"{flash_mib}MB", f"Unexpected physical Flash capacity: {actual!r}")
    for address, expected in images.items():
        check(esptool.read_flash(stub, address, len(expected), no_progress=True) == expected,
              f"Flash at {address:#x} does not match the signed production build")
    if blank_vault:
        address, size = blank_vault
        for offset in range(0, size, 256 * 1024):
            count = min(256 * 1024, size - offset)
            actual = esptool.read_flash(stub, address + offset, count, no_progress=True)
            check(actual == b"\xff" * count, "Vault is not blank; no root provisioned and no data erased")
    return stub


def check_s3_hmac_slots(fields):
    usable, occupied = [], []
    for i in range(6):
        block, purpose = fields[f"BLOCK_KEY{i}"], fields[f"KEY_PURPOSE_{i}"]
        purpose_name = purpose.get() if purpose.is_readable() else "unreadable"
        if purpose_name == "HMAC_UP" and not purpose.is_writeable() and not block.is_readable() and not block.is_writeable():
            usable.append(f"KEY{i} (HMAC_UP; slot and purpose protected)")
        elif purpose_name in ("SECURE_BOOT_DIGEST0", "SECURE_BOOT_DIGEST1", "SECURE_BOOT_DIGEST2") and block.is_readable():
            continue  # A readable public signing digest is not a private key.
        elif not (purpose_name == "USER" and purpose.is_writeable() and block.is_readable()
                  and block.is_writeable() and not any(block.get_raw())):
            occupied.append(f"KEY{i} (purpose={purpose_name}; "
                            f"data readable={block.is_readable()}, writable={block.is_writeable()}, "
                            f"purpose writable={purpose.is_writeable()})")
    if usable or occupied:
        details = "; ".join(usable + occupied)
        raise ValueError(f"HMAC root provisioning refused: existing key slots detected: {details}. "
                         "No eFuse written and no alternate slot selected. "
                         "Existing root state is unchanged. If only applying a different protection, omit hmac-root.")


def _s3_block0_bitmask(fields, names):
    block0 = fields.blocks[0]
    raw_len = len(block0.get_raw())
    mask = 0
    for name in names:
        field = fields[name]
        check(field.block == 0 and field.bit_len == 1, f"Unexpected eFuse layout for {name}")
        mask |= 1 << (field.word * 32 + field.pos)
    return mask.to_bytes(raw_len, "big")


def _s3_block0_matches_mask(before, after, expected_mask):
    return (len(before) == len(after) == len(expected_mask) and
            all((a ^ b) == m for a, b, m in zip(before, after, expected_mask)))


def burn_s3(esp, command_factory, serial, selections, *, flash_mib=None, flash_inputs=None, keep_jtag=False):
    """Validate and burn on the same open session; caller owns the port."""
    root_requested = "hmac-root" in selections
    jtag_requested = "disable-jtag" in selections
    needs_flash = "secure-boot" in selections or root_requested
    check(esp.CHIP_NAME == "ESP32-S3" and not esp.secure_download_mode and not esp.IS_STUB,
          "Expected ESP32-S3 in ordinary ROM download mode; cannot apply after Secure Download")
    cmd = command_factory(esp=esp)
    fields = cmd.efuses

    def flag(name):
        return fields[name].get_raw()

    def writable_flag(name):
        check(fields[name].is_readable() and fields[name].is_writeable() and not flag(name),
              f"{name} is not clear and writable; no protection applied")

    def empty_key(index):
        block, purpose = fields[f"BLOCK_KEY{index}"], fields[f"KEY_PURPOSE_{index}"]
        check(block.is_readable() and block.is_writeable() and not any(block.get_raw())
              and purpose.is_readable() and purpose.is_writeable() and purpose.get() == "USER",
              f"KEY{index} or its purpose is not blank and writable")

    check(flag("MAC").hex() == serial.lower(), "Factory MAC does not match --serial")
    check(not flag("ENABLE_SECURITY_DOWNLOAD") and not flag("DIS_DOWNLOAD_MODE"),
          "ROM download access is already restricted; refusing")
    check(not flag("SPI_BOOT_CRYPT_CNT"), "Nonzero Flash Encryption counter; refusing")
    check(not flag("SECURE_BOOT_AGGRESSIVE_REVOKE"), "Automatic digest revocation enabled; refusing")
    if root_requested:
        check_s3_hmac_slots(fields)
    changed_slots = {0} if root_requested else set()
    if "secure-boot" in selections:
        changed_slots.add(1)

    def untouched_slots():
        return [(flag(n), fields[n].is_readable(), fields[n].is_writeable())
                for i in range(6) if i not in changed_slots
                for n in (f"BLOCK_KEY{i}", f"KEY_PURPOSE_{i}")]

    untouched = untouched_slots()
    rd_before = flag("RD_DIS")
    rd_writable = fields["RD_DIS"].is_writeable()
    if root_requested:
        check(not flag("SECURE_BOOT_EN"), "Install a new hardware root before enabling Secure Boot")
        check(rd_writable, "Global read-protection register is locked")
        empty_key(0)
    if "secure-boot" in selections:
        writable_flag("SECURE_BOOT_EN")
        check(not flag("SECURE_BOOT_KEY_REVOKE0"), "Secure Boot digest 0 was revoked")
        check(all(fields[f"KEY_PURPOSE_{i}"].get() not in ("SECURE_BOOT_DIGEST0",
                  "SECURE_BOOT_DIGEST1", "SECURE_BOOT_DIGEST2") for i in range(6) if i != 1),
              "Unexpected Secure Boot digest in another slot")
        empty_key(1)
    jtag_to_burn = {}
    if jtag_requested:
        for name in S3_JTAG_EFUSES:
            check(fields[name].is_readable(), f"{name} is not readable; refusing")
            if not flag(name):
                check(fields[name].is_writeable(), f"{name} is clear and not writable; refusing")
                jtag_to_burn[name] = "1"
        if "DIS_USB_JTAG" in jtag_to_burn:
            # ESP32-S3 ROM bootloader bug: DIS_USB_JTAG and DIS_USB_SERIAL_JTAG
            # must never both be set.
            check(fields["DIS_USB_SERIAL_JTAG"].is_readable() and not flag("DIS_USB_SERIAL_JTAG"),
                  "DIS_USB_SERIAL_JTAG is set or unreadable; refusing to set DIS_USB_JTAG")
        if jtag_to_burn:
            check(all(fields[name].is_readable() for name in S3_JTAG_UNCHANGED_FLAGS),
                  "Cannot verify unrelated BLOCK0 fields; refusing to disable JTAG")
            check(fields.blocks[0].get_coding_scheme() == fields.REGS.CODING_SCHEME_NONE,
                  "Unexpected BLOCK0 coding scheme; refusing to disable JTAG")
    if "secure-download" in selections:
        writable_flag("ENABLE_SECURITY_DOWNLOAD")
        if jtag_requested and keep_jtag:
            raise ValueError("Cannot combine disable-jtag with --keep-jtag; no eFuse written")
        if not jtag_requested:
            for name in S3_JTAG_EFUSES:
                check(fields[name].is_readable(),
                      f"{name} is not readable; refusing secure-download without disable-jtag or readable JTAG state")
            jtag_still_enabled = [name for name in S3_JTAG_EFUSES if not flag(name)]
            if jtag_still_enabled and not keep_jtag:
                missing = ", ".join(jtag_still_enabled)
                raise ValueError(
                    f"Refusing to enable secure-download while JTAG eFuses remain unset ({missing}). "
                    "Add disable-jtag to --protection to disable JTAG before secure-download, "
                    "or pass --keep-jtag explicitly to keep JTAG enabled over ROM. No eFuse was written."
                )
    if needs_flash:
        check(flash_inputs is not None and flash_mib in (4, 8),
              "S3 root or Secure Boot requires verified production Flash inputs")
        images, digest, vault = flash_inputs()
        esp = _s3_readback(esp, flash_mib, images, vault if root_requested else None)
        cmd = command_factory(esp=esp)
        fields = cmd.efuses
        check(flag("MAC").hex() == serial.lower(), "Factory MAC changed during preflight")

    # No global read lock or automatic reset. Secure Download is deliberately last.
    if root_requested:
        block, purpose = "BLOCK_KEY0", "KEY_PURPOSE_0"
        with io.BytesIO(os.urandom(32)) as root:
            cmd.burn_key([block], [root], ["HMAC_UP"])
        check(fields[purpose].get() == "HMAC_UP" and not fields[purpose].is_writeable()
              and not fields[block].is_readable() and not fields[block].is_writeable(),
              "Hardware-root slot/purpose verification failed; stopping")
    if "secure-boot" in selections:
        with S3_PUB.open("rb") as key:
            cmd.burn_key_digest(["BLOCK_KEY1"], [key], ["SECURE_BOOT_DIGEST0"])
        check(fields["KEY_PURPOSE_1"].get() == "SECURE_BOOT_DIGEST0"
              and not fields["KEY_PURPOSE_1"].is_writeable()
              and fields["BLOCK_KEY1"].is_readable() and not fields["BLOCK_KEY1"].is_writeable()
              and flag("BLOCK_KEY1")[::-1] == digest, "Secure Boot digest/lock verification failed; stopping")
        cmd.burn_efuse({"SECURE_BOOT_EN": "1"})
        check(flag("SECURE_BOOT_EN"), "Secure Boot readback failed; stopping")
    if jtag_requested:
        if jtag_to_burn:
            block0_before = bytes(fields.blocks[0].get_raw())
            wr_before_jtag = flag("WR_DIS")
            wr_writable_jtag = fields["WR_DIS"].is_writeable()
            rd_before_jtag = flag("RD_DIS")
            other_before = {name: flag(name) for name in S3_JTAG_UNCHANGED_FLAGS}
            expected_mask = _s3_block0_bitmask(fields, tuple(jtag_to_burn))
            cmd.burn_efuse(jtag_to_burn)
            check(all(flag(name) for name in S3_JTAG_EFUSES),
                  "JTAG disable readback failed; stopping")
            check(flag("WR_DIS") == wr_before_jtag
                  and fields["WR_DIS"].is_writeable() == wr_writable_jtag
                  and flag("RD_DIS") == rd_before_jtag,
                  "Unexpected WR_DIS/RD_DIS change while disabling JTAG; stopping")
            check(all(flag(name) == value for name, value in other_before.items()),
                  "Unexpected unrelated eFuse change while disabling JTAG; stopping")
            check(_s3_block0_matches_mask(block0_before, bytes(fields.blocks[0].get_raw()), expected_mask),
                  "Unexpected BLOCK0 bit change while disabling JTAG; stopping")
        else:
            print("JTAG already disabled (DIS_PAD_JTAG=1, DIS_USB_JTAG=1); no eFuse written.", flush=True)
    check(untouched == untouched_slots(), "Unexpected change in unselected key slots; stopping")
    root_rd_mask = int(root_requested)
    check(flag("RD_DIS") == (rd_before | root_rd_mask)
          and fields["RD_DIS"].is_writeable() == rd_writable, "Unexpected RD_DIS change; stopping")
    if "secure-download" in selections:
        cmd.burn_efuse({"ENABLE_SECURITY_DOWNLOAD": "1"})
        check(flag("ENABLE_SECURITY_DOWNLOAD"), "Secure Download readback failed; stopping")


def provision_s3(args, argv):
    try:
        installed = version("esptool")
    except PackageNotFoundError:
        installed = None
    if installed != ESPTOOL_VERSION:
        subprocess.run(["uv", "run", "--offline", "--with", f"esptool=={ESPTOOL_VERSION}", "python", "-B",
                        str(Path(__file__).resolve()), *argv], check=True)
        return
    import espefuse
    import esptool

    needs_flash = bool(set(args.protections) & {"secure-boot", "hmac-root"})
    flash = (lambda: s3_flash_inputs(args.flash_mib)) if needs_flash else None
    try:
        with esptool.detect_chip(args.port, connect_mode="no-reset") as esp:
            def commands(**kwargs):
                return espefuse.init_commands(do_not_confirm=True, **kwargs)

            burn_s3(esp, commands, args.serial, args.protections,
                    flash_mib=args.flash_mib, flash_inputs=flash, keep_jtag=args.keep_jtag)
    except esptool.FatalError as exc:
        raise ValueError(f"S3 protection stopped (an interrupted burn may be partial): {exc}") from exc
    print("Selected S3 protections verified by readback. No reset requested.", flush=True)


def parser_and_args(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--board", required=True, choices=("esp32-s3", "rp2350"))
    step_arguments(parser)
    parser.add_argument("--protection", action="append", default=[], metavar="NAME[,NAME]",
                        help="S3: hmac-root, secure-boot, disable-jtag (optional), secure-download; RP2350: plan-a")
    parser.add_argument("--serial", help="RP2350 16-digit ROM serial or S3 factory MAC (12 hex digits)")
    parser.add_argument("--port", help="S3 ROM serial port (apply only)")
    parser.add_argument("--flash-mib", type=int, choices=(2, 4, 8), help="S3 production layout or RP2350 capacity (default 4 MiB)")
    parser.add_argument("--picotool", default=str(DEFAULT_PICOTOOL) if DEFAULT_PICOTOOL.exists() else "picotool")
    parser.add_argument("--key-pub", type=Path, default=SIGNING_KEY_PUB)
    parser.add_argument("--output", type=Path, help="plan or snapshot output (one step only)")
    parser.add_argument("--keep-swd", action="store_true")
    parser.add_argument("--keep-jtag", action="store_true")
    parser.add_argument("--resume-provision", action="store_true")
    parser.add_argument("--snapshot-after", type=Path)
    parser.add_argument("--confirm-irreversible-otp-burn", action="store_true")
    args = parser.parse_args(argv)
    allowed = ("plan", "apply") if args.board == "esp32-s3" else ("plan", "snapshot", "apply")
    if not args.only:
        parser.error("explicit --only plan, snapshot (RP2350 only), or apply is required")
    if args.excluded:
        parser.error("protection operations must be selected alone, without --except")
    plan = steps(args, parser, allowed, ())
    if len(plan) != 1:
        parser.error("select exactly one protection operation")
    action = plan[0]
    supported = S3_ORDER if args.board == "esp32-s3" else ("plan-a",)
    requested = {name.strip() for group in args.protection for name in group.split(",")}
    if action in ("plan", "apply") and (not requested or requested - set(supported)):
        parser.error("explicit --protection required: " + ", ".join(supported))
    if action == "snapshot" and requested:
        parser.error("snapshot does not select protection changes")
    args.protections = tuple(name for name in supported if name in requested)
    pattern = r"[0-9A-Fa-f]{12}" if args.board == "esp32-s3" else r"[0-9A-Fa-f]{16}"
    if action in ("snapshot", "apply") and not re.fullmatch(pattern, args.serial or ""):
        parser.error("snapshot/apply requires the exact --serial (hexadecimal, no separators)")
    if action == "snapshot" and not args.output:
        parser.error("snapshot requires --output")
    if args.board == "esp32-s3":
        if args.flash_mib == 2:
            parser.error("S3 requires 4 or 8 MiB")
        if args.keep_swd or args.resume_provision or args.snapshot_after or args.key_pub != SIGNING_KEY_PUB:
            parser.error("RP2350-only protection options are not allowed on S3")
        if args.keep_jtag:
            if "disable-jtag" in requested:
                parser.error("--keep-jtag cannot be combined with disable-jtag")
            if "secure-download" not in requested:
                parser.error("--keep-jtag only applies when selecting secure-download")
        if action == "apply":
            if not args.port:
                parser.error("S3 apply requires an explicit --port")
            if requested & {"hmac-root", "secure-boot"} and args.flash_mib is None:
                parser.error("S3 hmac-root/secure-boot apply requires --flash-mib")
    elif args.port or args.flash_mib == 8 or args.keep_jtag:
        parser.error("RP2350 supports 2 or 4 MiB without --port or --keep-jtag")
    if (args.resume_provision or args.snapshot_after or args.confirm_irreversible_otp_burn or
            args.port or (args.board == "esp32-s3" and args.flash_mib is not None)) and action != "apply":
        parser.error("programming options require --only apply")
    if args.keep_swd and action == "snapshot":
        parser.error("--keep-swd only applies to planning or applying Plan A")
    if action == "apply" and not args.confirm_irreversible_otp_burn:
        parser.error("apply requires --confirm-irreversible-otp-burn")
    if args.output and action == "apply":
        parser.error("--output is for plan/snapshot; use --snapshot-after with RP2350 apply")
    if args.snapshot_after and args.snapshot_after.exists():
        parser.error("--snapshot-after may not overwrite an existing file")
    return parser, args, action


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    parser, args, action = parser_and_args(argv)
    try:
        if action == "apply":
            if args.board == "esp32-s3":
                provision_s3(args, argv)
            else:
                provision_otp(args)
        elif action == "snapshot":
            snapshot_rp2350(args)
        elif args.board == "esp32-s3":
            s3_plan(args)
        else:
            write_otp_plan(args)
    except (AssertionError, OSError, ValueError, subprocess.SubprocessError) as exc:
        parser.exit(1, f"{exc}\n")


if __name__ == "__main__":
    main()
