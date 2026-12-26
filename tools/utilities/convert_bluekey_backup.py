#!/usr/bin/env python3
# /// script
# requires-python = ">=3.11"
# dependencies = ["cryptography>=44,<52"]
# ///
"""Convert a pre-v1.0.0 BlueKey v10 backup (.bluekey) into SteadKey v10 (.steadkey).

Changes performed:
  - Decrypts and authenticates the entire BlueKey v10 archive (36-byte header:
    "BLUEKEY" + version 10 + 16-byte salt + 12-byte nonce).
  - Re-encrypts every record into a SteadKey v10 archive (37-byte header:
    "STEADKEY" + version 10 + fresh 16-byte salt + fresh 12-byte nonce).
  - When a CTAP2 largeBlobs array (kind 7) is present, attempts to migrate any
    entries encrypted under "BlueKey largeBlobKey v1" to
    "SteadKey largeBlobKey v1" using the resident passkeys inside the same
    archive, recomputing the trailing SHA-256[:16] checksum.
  - Reports warnings for hmac-secret passkeys (whose CredRandom domain label
    changed) and for any largeBlobs entries that cannot be migrated.

No secrets, passwords, private scalars, or TOTP seeds are ever printed.
"""

from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import dataclass, field
import getpass
import hashlib
import hmac
import os
from pathlib import Path
import struct
import sys
import tempfile

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

OLD_MAGIC = b"BLUEKEY\x0a"
NEW_MAGIC = b"STEADKEY\x0a"
OLD_HEADER_LEN = 36
NEW_HEADER_LEN = 37
SALT_LEN = 16
NONCE_LEN = 12
TAG_LEN = 16
KEY_LEN = 32
PREFIX_LEN = 3
CHUNK_MAX = 540
FRAME_MAX = PREFIX_LEN + CHUNK_MAX + TAG_LEN
ARCHIVE_MAX_BYTES = 8 * 1024 * 1024
PBKDF2_ITERATIONS = 600_000
LARGE_BLOB_MAX_BYTES = 1024

FIRST = 1
LAST = 2

KIND_PASSKEY = 1
KIND_OATH = 2
KIND_SHORTCUT = 3
KIND_LOGIN = 4
KIND_CARD = 5
KIND_NOTE = 6
KIND_LARGE_BLOB = 7

KIND_NAMES = {
    KIND_PASSKEY: "passkey",
    KIND_OATH: "oath",
    KIND_SHORTCUT: "shortcut",
    KIND_LOGIN: "login",
    KIND_CARD: "card",
    KIND_NOTE: "note",
    KIND_LARGE_BLOB: "large_blob",
}

ENTRY_LIMITS = {
    KIND_PASSKEY: 540,
    KIND_OATH: 540,
    KIND_SHORTCUT: 128,
    KIND_LOGIN: 8342,
    KIND_CARD: 2038,
    KIND_NOTE: 16544,
    KIND_LARGE_BLOB: LARGE_BLOB_MAX_BYTES,
}

OLD_LARGE_BLOB_LABEL = b"BlueKey largeBlobKey v1"
NEW_LARGE_BLOB_LABEL = b"SteadKey largeBlobKey v1"

FLAG_LARGE_BLOB_KEY = 1 << 2
FLAG_HMAC_SECRET = 1 << 3


class BackupError(ValueError):
    """Raised when an input archive or password is invalid."""


@dataclass
class ConversionReport:
    counts: Counter[str] = field(default_factory=Counter)
    hmac_secret_passkeys: int = 0
    large_blob_migrated: int = 0
    large_blob_unmigrated: int = 0
    warnings: list[str] = field(default_factory=list)


# ---------- minimal strict CBOR codec (no external cbor2 dependency) ----------

def _cbor_read_arg(data: bytes, pos: int, ai: int) -> tuple[int, int]:
    if ai < 24:
        return ai, pos
    widths = {24: (1, "B"), 25: (2, ">H"), 26: (4, ">I"), 27: (8, ">Q")}
    if ai not in widths:
        raise BackupError(f"Unsupported CBOR additional info: {ai}")
    size, fmt = widths[ai]
    if pos + size > len(data):
        raise BackupError("Truncated CBOR integer")
    return struct.unpack_from(fmt, data, pos)[0], pos + size


def _cbor_decode_one(data: bytes, pos: int) -> tuple[object, int]:
    if pos >= len(data):
        raise BackupError("Truncated CBOR item")
    initial = data[pos]
    major = initial >> 5
    ai = initial & 0x1F
    pos += 1
    if major == 7:
        if ai == 20:
            return False, pos
        if ai == 21:
            return True, pos
        if ai == 22:
            return None, pos
        raise BackupError(f"Unsupported CBOR simple value: {ai}")
    arg, pos = _cbor_read_arg(data, pos, ai)
    if major == 0:
        return arg, pos
    if major == 1:
        return -1 - arg, pos
    if major == 2:
        if pos + arg > len(data):
            raise BackupError("Truncated CBOR byte string")
        return data[pos:pos + arg], pos + arg
    if major == 3:
        if pos + arg > len(data):
            raise BackupError("Truncated CBOR text string")
        try:
            return data[pos:pos + arg].decode("utf-8"), pos + arg
        except UnicodeDecodeError as exc:
            raise BackupError("Invalid UTF-8 in CBOR text string") from exc
    if major == 4:
        items = []
        for _ in range(arg):
            item, pos = _cbor_decode_one(data, pos)
            items.append(item)
        return items, pos
    if major == 5:
        mapping = {}
        for _ in range(arg):
            key, pos = _cbor_decode_one(data, pos)
            value, pos = _cbor_decode_one(data, pos)
            mapping[key] = value
        return mapping, pos
    raise BackupError(f"Unsupported CBOR major type: {major}")


def _cbor_decode_exact(data: bytes) -> object:
    value, pos = _cbor_decode_one(data, 0)
    if pos != len(data):
        raise BackupError("Trailing bytes after CBOR item")
    return value


def _cbor_head(major: int, value: int) -> bytes:
    prefix = major << 5
    if value < 24:
        return bytes([prefix | value])
    if value <= 0xFF:
        return struct.pack(">BB", prefix | 24, value)
    if value <= 0xFFFF:
        return struct.pack(">BH", prefix | 25, value)
    if value <= 0xFFFFFFFF:
        return struct.pack(">BI", prefix | 26, value)
    return struct.pack(">BQ", prefix | 27, value)


def _cbor_encode(value: object) -> bytes:
    if isinstance(value, bool):
        return b"\xf5" if value else b"\xf4"
    if value is None:
        return b"\xf6"
    if isinstance(value, int):
        if value >= 0:
            return _cbor_head(0, value)
        return _cbor_head(1, -1 - value)
    if isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
        return _cbor_head(2, len(raw)) + raw
    if isinstance(value, str):
        raw = value.encode("utf-8")
        return _cbor_head(3, len(raw)) + raw
    if isinstance(value, list):
        return _cbor_head(4, len(value)) + b"".join(_cbor_encode(item) for item in value)
    if isinstance(value, dict):
        items = sorted(value.items(), key=lambda pair: _cbor_encode(pair[0]))
        return _cbor_head(5, len(items)) + b"".join(
            _cbor_encode(k) + _cbor_encode(v) for k, v in items
        )
    raise BackupError(f"Unsupported CBOR value type: {type(value).__name__}")


# ---------- archive crypto & framing ----------

def _zeroize(buf: bytearray) -> None:
    for i in range(len(buf)):
        buf[i] = 0


def derive_backup_key(password: str, salt: bytes) -> bytearray:
    secret = bytearray(password.encode("utf-8"))
    try:
        if len(password) < 12 or len(secret) > 1024:
            raise BackupError(
                "Backup password must be at least 12 characters and at most 1024 UTF-8 bytes"
            )
        return bytearray(
            hashlib.pbkdf2_hmac("sha256", secret, salt, PBKDF2_ITERATIONS, dklen=KEY_LEN)
        )
    finally:
        _zeroize(secret)


def _frame_nonce_and_aad(header: bytes, sequence: int) -> tuple[bytes, bytes]:
    seq_bytes = struct.pack(">I", sequence)
    base_nonce = header[-NONCE_LEN:]
    nonce = base_nonce[:8] + bytes(a ^ b for a, b in zip(base_nonce[8:], seq_bytes))
    return nonce, header + seq_bytes


def _encrypt_frame(aesgcm: AESGCM, header: bytes, sequence: int, plaintext: bytes) -> bytes:
    nonce, aad = _frame_nonce_and_aad(header, sequence)
    return aesgcm.encrypt(nonce, plaintext, aad)


def _decrypt_frame(aesgcm: AESGCM, header: bytes, sequence: int, ciphertext: bytes) -> bytes:
    nonce, aad = _frame_nonce_and_aad(header, sequence)
    try:
        return aesgcm.decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise BackupError(
            "Wrong backup password or corrupted archive (authentication failed)"
        ) from exc


def parse_bluekey_archive(data: bytes) -> tuple[bytes, bytes, list[bytes], bytes]:
    """Return (header, header_tag, frames, footer) for a BlueKey v10 archive."""
    min_len = OLD_HEADER_LEN + 2 * TAG_LEN + 2
    if len(data) < min_len or len(data) > ARCHIVE_MAX_BYTES:
        raise BackupError("Invalid BlueKey backup file size")
    if data[:len(OLD_MAGIC)] != OLD_MAGIC:
        if data[:len(NEW_MAGIC)] == NEW_MAGIC:
            raise BackupError("Input file is already a SteadKey v10 backup")
        raise BackupError("Invalid BlueKey backup header (expected BLUEKEY v10)")
    header = data[:OLD_HEADER_LEN]
    header_tag = data[OLD_HEADER_LEN:OLD_HEADER_LEN + TAG_LEN]
    frames: list[bytes] = []
    cursor = OLD_HEADER_LEN + TAG_LEN
    while cursor + 2 <= len(data):
        frame_len = struct.unpack_from(">H", data, cursor)[0]
        cursor += 2
        end = cursor + frame_len
        if frame_len > FRAME_MAX or end > len(data):
            break
        if frame_len == TAG_LEN and end == len(data):
            return header, header_tag, frames, data[cursor:end]
        if frame_len <= TAG_LEN + PREFIX_LEN:
            break
        frames.append(data[cursor:end])
        cursor = end
    raise BackupError("Backup archive is truncated, corrupted, or exceeds device limits")


def decode_entries(
    aesgcm: AESGCM, header: bytes, header_tag: bytes, frames: list[bytes], footer: bytes
) -> list[tuple[int, bytes]]:
    """Authenticate and reassemble all logical entries as (kind, payload)."""
    if _decrypt_frame(aesgcm, header, 0, header_tag) != b"":
        raise BackupError("Invalid backup header authentication payload")

    entries: list[tuple[int, bytes]] = []
    active_kind: int | None = None
    active_buf = bytearray()

    for sequence, frame in enumerate(frames, 1):
        plain = bytearray(_decrypt_frame(aesgcm, header, sequence, frame))
        try:
            if len(plain) <= PREFIX_LEN:
                raise BackupError(f"Frame {sequence} is shorter than record prefix")
            kind, flags, reserved = plain[0], plain[1], plain[2]
            limit = ENTRY_LIMITS.get(kind, 0)
            if not limit or reserved != 0 or (flags & ~(FIRST | LAST)):
                raise BackupError(f"Frame {sequence} has invalid record header")
            chunk = bytes(plain[PREFIX_LEN:])
            if flags & FIRST:
                if active_kind is not None:
                    raise BackupError(f"Frame {sequence} started a new entry before previous finished")
                active_kind = kind
                active_buf = bytearray()
            elif active_kind != kind:
                raise BackupError(f"Frame {sequence} does not match active entry kind")
            if len(active_buf) + len(chunk) > limit:
                raise BackupError(f"Entry of kind {kind} exceeds maximum size {limit}")
            active_buf.extend(chunk)
            if flags & LAST:
                entries.append((kind, bytes(active_buf)))
                _zeroize(active_buf)
                active_kind = None
        finally:
            _zeroize(plain)

    if active_kind is not None:
        _zeroize(active_buf)
        raise BackupError("Backup archive ended in the middle of a fragmented entry")

    if _decrypt_frame(aesgcm, header, len(frames) + 1, footer) != b"":
        raise BackupError("Invalid backup footer authentication payload")

    return entries


# ---------- payload inspection & largeBlob migration ----------

def _derive_large_blob_key(key_material: bytes, label: bytes) -> bytes:
    return hmac.new(key_material, label, hashlib.sha256).digest()


def _migrate_large_blob(
    blob_array: bytes, passkey_keys: list[bytes], report: ConversionReport
) -> bytes:
    """Re-encrypt CTAP2 largeBlobs entries from BlueKey to SteadKey largeBlobKey."""
    if len(blob_array) < 17 or len(blob_array) > LARGE_BLOB_MAX_BYTES:
        report.warnings.append("largeBlobs entry has unexpected length; copied unchanged")
        return blob_array
    body, digest = blob_array[:-16], blob_array[-16:]
    if hashlib.sha256(body).digest()[:16] != digest:
        report.warnings.append("largeBlobs SHA-256 checksum mismatch; copied unchanged")
        return blob_array
    try:
        parsed = _cbor_decode_exact(body)
    except BackupError:
        report.warnings.append("largeBlobs payload is not valid CBOR; copied unchanged")
        return blob_array
    if not isinstance(parsed, list):
        report.warnings.append("largeBlobs payload is not a CBOR array; copied unchanged")
        return blob_array

    key_pairs = [
        (
            _derive_large_blob_key(km, OLD_LARGE_BLOB_LABEL),
            _derive_large_blob_key(km, NEW_LARGE_BLOB_LABEL),
        )
        for km in passkey_keys
    ]
    new_items: list[object] = []
    changed = False

    for item in parsed:
        if (
            not isinstance(item, dict)
            or not isinstance(item.get(1), bytes)
            or len(item[1]) < TAG_LEN
            or not isinstance(item.get(2), bytes)
            or len(item[2]) != NONCE_LEN
            or not isinstance(item.get(3), int)
            or isinstance(item.get(3), bool)
            or item[3] < 0
        ):
            new_items.append(item)
            report.large_blob_unmigrated += 1
            continue

        ciphertext, nonce, orig_size = item[1], item[2], item[3]
        aad = b"blob" + struct.pack("<Q", orig_size)
        migrated_item = None
        for old_lbk, new_lbk in key_pairs:
            try:
                plaintext = AESGCM(old_lbk).decrypt(nonce, ciphertext, aad)
            except InvalidTag:
                continue
            new_nonce = os.urandom(NONCE_LEN)
            new_ciphertext = AESGCM(new_lbk).encrypt(new_nonce, plaintext, aad)
            migrated_item = dict(item)
            migrated_item[1] = new_ciphertext
            migrated_item[2] = new_nonce
            changed = True
            report.large_blob_migrated += 1
            break
        if migrated_item is None:
            new_items.append(item)
            report.large_blob_unmigrated += 1
        else:
            new_items.append(migrated_item)

    if report.large_blob_unmigrated:
        report.warnings.append(
            f"{report.large_blob_unmigrated} largeBlobs entr"
            f"{'y' if report.large_blob_unmigrated == 1 else 'ies'} could not be decrypted "
            "with BlueKey largeBlobKey from resident passkeys in this archive and were copied unchanged."
        )

    if not changed:
        return blob_array

    new_body = _cbor_encode(new_items)
    new_blob = new_body + hashlib.sha256(new_body).digest()[:16]
    if len(new_blob) > LARGE_BLOB_MAX_BYTES:
        report.warnings.append(
            "Re-encoded largeBlobs array exceeded 1024 bytes; copied original bytes unchanged."
        )
        return blob_array
    return new_blob


def _inspect_and_migrate_entries(
    entries: list[tuple[int, bytes]]
) -> tuple[list[tuple[int, bytes]], ConversionReport]:
    report = ConversionReport()
    large_blob_passkeys: list[bytes] = []

    for kind, payload in entries:
        report.counts[KIND_NAMES[kind]] += 1
        if kind == KIND_PASSKEY:
            parsed = _cbor_decode_exact(payload)
            if not isinstance(parsed, list) or len(parsed) != 8:
                raise BackupError("Invalid passkey entry structure in backup archive")
            key_material = parsed[4]
            flags = parsed[7]
            if not isinstance(key_material, bytes) or not isinstance(flags, int) or isinstance(flags, bool):
                raise BackupError("Invalid passkey fields in backup archive")
            if flags & FLAG_LARGE_BLOB_KEY:
                large_blob_passkeys.append(key_material)
            if flags & FLAG_HMAC_SECRET:
                report.hmac_secret_passkeys += 1

    if report.hmac_secret_passkeys:
        report.warnings.append(
            f"{report.hmac_secret_passkeys} passkey(s) use hmac-secret; SteadKey changed the "
            "CredRandom domain label ('BlueKey CredRandom v1' -> 'SteadKey CredRandom v1'), "
            "so sites relying on previous hmac-secret outputs must be re-enrolled."
        )

    output_entries: list[tuple[int, bytes]] = []
    for kind, payload in entries:
        if kind == KIND_LARGE_BLOB:
            payload = _migrate_large_blob(payload, large_blob_passkeys, report)
        output_entries.append((kind, payload))

    return output_entries, report


def encode_steadkey_archive(
    entries: list[tuple[int, bytes]], password: str, *, salt: bytes | None = None, nonce: bytes | None = None
) -> bytes:
    """Encrypt logical entries into a SteadKey v10 archive."""
    new_salt = os.urandom(SALT_LEN) if salt is None else salt
    new_nonce = os.urandom(NONCE_LEN) if nonce is None else nonce
    if len(new_salt) != SALT_LEN or len(new_nonce) != NONCE_LEN:
        raise BackupError("Salt must be 16 bytes and nonce must be 12 bytes")

    header = NEW_MAGIC + new_salt + new_nonce
    if len(header) != NEW_HEADER_LEN:
        raise AssertionError("Unexpected SteadKey header length")

    new_key = derive_backup_key(password, new_salt)
    try:
        aesgcm = AESGCM(bytes(new_key))
    finally:
        _zeroize(new_key)

    parts = [header, _encrypt_frame(aesgcm, header, 0, b"")]
    total_bytes = NEW_HEADER_LEN + TAG_LEN
    sequence = 1

    for kind, payload in entries:
        if not payload:
            raise BackupError(f"Empty payload for entry kind {kind}")
        offset = 0
        while offset < len(payload):
            remaining = len(payload) - offset
            n = min(remaining, CHUNK_MAX)
            flags = (FIRST if offset == 0 else 0) | (LAST if offset + n == len(payload) else 0)
            plain = bytearray(PREFIX_LEN + n)
            plain[0] = kind
            plain[1] = flags
            plain[2] = 0
            plain[PREFIX_LEN:] = payload[offset:offset + n]
            try:
                frame = _encrypt_frame(aesgcm, header, sequence, bytes(plain))
            finally:
                _zeroize(plain)
            total_bytes += 2 + len(frame)
            if total_bytes > ARCHIVE_MAX_BYTES:
                raise BackupError("Converted backup exceeds maximum supported size (8 MiB)")
            parts.append(struct.pack(">H", len(frame)))
            parts.append(frame)
            offset += n
            sequence += 1

    footer = _encrypt_frame(aesgcm, header, sequence, b"")
    total_bytes += 2 + len(footer)
    if total_bytes > ARCHIVE_MAX_BYTES:
        raise BackupError("Converted backup exceeds maximum supported size (8 MiB)")
    parts.append(struct.pack(">H", len(footer)))
    parts.append(footer)
    return b"".join(parts)


def convert_backup_bytes(data: bytes, password: str) -> tuple[bytes, ConversionReport]:
    """Convert raw BlueKey v10 backup bytes into SteadKey v10 backup bytes."""
    old_header, header_tag, frames, footer = parse_bluekey_archive(data)
    old_salt = old_header[len(OLD_MAGIC):len(OLD_MAGIC) + SALT_LEN]
    old_key = derive_backup_key(password, old_salt)
    try:
        old_aesgcm = AESGCM(bytes(old_key))
    finally:
        _zeroize(old_key)

    entries = decode_entries(old_aesgcm, old_header, header_tag, frames, footer)
    migrated_entries, report = _inspect_and_migrate_entries(entries)
    converted = encode_steadkey_archive(migrated_entries, password)
    return converted, report


def _default_output_path(input_path: Path) -> Path:
    if input_path.suffix.lower() == ".bluekey":
        return input_path.with_suffix(".steadkey")
    return input_path.with_name(input_path.name + ".steadkey")


def _write_atomic_private(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        os.chmod(tmp_name, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _print_report(report: ConversionReport, *, output_path: Path | None) -> None:
    total = sum(report.counts.values())
    details = ", ".join(
        f"{name}={report.counts[name]}"
        for name in KIND_NAMES.values()
        if report.counts[name]
    )
    summary = f"{total} entries" + (f" ({details})" if details else "")
    if output_path is None:
        print(f"Verified BlueKey v10 backup: {summary}.")
    else:
        print(f"Converted BlueKey v10 backup to {output_path}: {summary}.")
    if report.large_blob_migrated:
        print(
            f"Migrated {report.large_blob_migrated} largeBlobs entr"
            f"{'y' if report.large_blob_migrated == 1 else 'ies'} to SteadKey largeBlobKey v1."
        )
    for warning in report.warnings:
        print(f"WARNING: {warning}", file=sys.stderr)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Convert a BlueKey v10 encrypted backup (.bluekey) into SteadKey v10 (.steadkey)."
    )
    parser.add_argument("input", type=Path, help="Path to the input .bluekey backup file")
    parser.add_argument(
        "-o", "--output", type=Path, default=None,
        help="Path to the output .steadkey file (default: replace .bluekey with .steadkey)",
    )
    parser.add_argument("--force", action="store_true", help="Allow overwriting an existing output file")
    parser.add_argument("--dry-run", action="store_true", help="Verify and report without writing output")
    parser.add_argument(
        "--password-stdin", action="store_true",
        help="Read the backup password from stdin instead of prompting interactively",
    )
    args = parser.parse_args(argv)

    if not args.input.is_file():
        print(f"ERROR: Input file not found: {args.input}", file=sys.stderr)
        return 1

    output_path = None if args.dry_run else (args.output or _default_output_path(args.input))
    if output_path is not None and output_path.exists() and not args.force:
        print(
            f"ERROR: Output file already exists: {output_path} (use --force to overwrite)",
            file=sys.stderr,
        )
        return 1

    if output_path is not None and output_path.resolve() == args.input.resolve():
        print("ERROR: Output path must differ from input path", file=sys.stderr)
        return 1

    if args.password_stdin:
        password = sys.stdin.readline().rstrip("\r\n")
    else:
        password = getpass.getpass("Backup password: ")

    try:
        raw = args.input.read_bytes()
        converted, report = convert_backup_bytes(raw, password)
    except BackupError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if output_path is not None:
        _write_atomic_private(output_path, converted)
    _print_report(report, output_path=output_path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
