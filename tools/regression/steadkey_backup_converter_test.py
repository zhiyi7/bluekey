#!/usr/bin/env python3
"""Unit tests for tools/utilities/convert_bluekey_backup.py."""

import contextlib
import hashlib
import hmac
import io
import os
from pathlib import Path
import stat
import struct
import sys
import tempfile
import unittest

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "utilities"))
sys.path.insert(0, str(ROOT / "tools" / "regression"))

import convert_bluekey_backup as conv  # noqa: E402

PASSWORD = "synthetic-test-password-1234"


def _build_bluekey_archive(
    entries: list[tuple[int, bytes]],
    password: str = PASSWORD,
    *,
    salt: bytes | None = None,
    nonce: bytes | None = None,
) -> tuple[bytes, bytes, bytes]:
    salt = os.urandom(16) if salt is None else salt
    nonce = os.urandom(12) if nonce is None else nonce
    header = b"BLUEKEY\x0a" + salt + nonce
    assert len(header) == 36
    key = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 600_000, dklen=32)
    aes = AESGCM(key)

    def enc(seq: int, plain: bytes) -> bytes:
        seq_b = struct.pack(">I", seq)
        iv = nonce[:8] + bytes(a ^ b for a, b in zip(nonce[8:], seq_b))
        return aes.encrypt(iv, plain, header + seq_b)

    parts = [header, enc(0, b"")]
    seq = 1
    for kind, payload in entries:
        offset = 0
        while offset < len(payload):
            rem = len(payload) - offset
            n = min(rem, 540)
            flags = (1 if offset == 0 else 0) | (2 if offset + n == len(payload) else 0)
            frame = enc(seq, bytes([kind, flags, 0]) + payload[offset:offset + n])
            parts.append(struct.pack(">H", len(frame)))
            parts.append(frame)
            offset += n
            seq += 1
    footer = enc(seq, b"")
    parts.append(struct.pack(">H", len(footer)))
    parts.append(footer)
    return b"".join(parts), salt, nonce


def _parse_steadkey_archive(data: bytes, password: str) -> tuple[bytes, list[bytes], bytes]:
    assert data[:9] == b"STEADKEY\x0a"
    header = data[:37]
    salt = header[9:25]
    nonce = header[25:37]
    key = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 600_000, dklen=32)
    aes = AESGCM(key)
    header_tag = data[37:53]
    assert aes.decrypt(nonce, header_tag, header + struct.pack(">I", 0)) == b""
    frames = []
    cursor = 53
    while cursor + 2 <= len(data):
        length = struct.unpack_from(">H", data, cursor)[0]
        cursor += 2
        end = cursor + length
        if length == 16 and end == len(data):
            seq_b = struct.pack(">I", len(frames) + 1)
            iv = nonce[:8] + bytes(a ^ b for a, b in zip(nonce[8:], seq_b))
            assert aes.decrypt(iv, data[cursor:end], header + seq_b) == b""
            return header, frames, key
        frames.append(data[cursor:end])
        cursor = end
    raise AssertionError("Missing terminator in SteadKey archive")


def _make_large_blob_entry(key_material: bytes, label: bytes, plaintext: bytes, orig_size: int) -> dict[int, object]:
    lbk = hmac.new(key_material, label, hashlib.sha256).digest()
    nonce = b"\x01" * 12
    aad = b"blob" + struct.pack("<Q", orig_size)
    ct = AESGCM(lbk).encrypt(nonce, plaintext, aad)
    return {1: ct, 2: nonce, 3: orig_size}


def _wrap_large_blob_array(items: list[dict[int, object]]) -> bytes:
    body = conv._cbor_encode(items)
    return body + hashlib.sha256(body).digest()[:16]


def _make_sample_entries() -> tuple[list[tuple[int, bytes]], bytes, bytes]:
    scalar = bytes(range(1, 33))
    blob_plain = b"synthetic-deflated-blob-payload"
    orig_size = 48
    blob_item = _make_large_blob_entry(scalar, b"BlueKey largeBlobKey v1", blob_plain, orig_size)
    large_blob = _wrap_large_blob_array([blob_item])

    passkey_id = b"\xaa" * 32
    passkey = conv._cbor_encode([
        passkey_id,
        b"example.test",
        b"\x11" * 16,
        b"alice",
        scalar,
        b"",
        1,
        0x0F,  # BE | BS | has_large_blob_key | has_hmac_secret (ES256 tag 1)
    ])
    oath_id = b"oath00000000001"
    oath = conv._cbor_encode([
        oath_id,
        b"Example:alice",
        b"alice",
        b"Example",
        b"\x22" * 20,
        1,
        6,
        30,
        False,
    ])
    shortcut = conv._cbor_encode([b"sc0000000000001\x00", 0, "hello"])
    login = conv._cbor_encode([b"lg0000000000001\x00", {5: "Example"}])
    card = conv._cbor_encode([b"cd0000000000001\x00", {5: "Test Card"}])
    # Force multi-frame fragmentation (> 540 bytes)
    note = conv._cbor_encode([b"nt0000000000001\x00", {5: "Long Note", 30: 1, 31: "x" * 1200}])

    entries = [
        (conv.KIND_LARGE_BLOB, large_blob),
        (conv.KIND_PASSKEY, passkey),
        (conv.KIND_OATH, oath),
        (conv.KIND_SHORTCUT, shortcut),
        (conv.KIND_LOGIN, login),
        (conv.KIND_CARD, card),
        (conv.KIND_NOTE, note),
    ]
    return entries, scalar, blob_plain


class BlueKeyBackupConverterTests(unittest.TestCase):
    def test_round_trip_converts_all_kinds_and_migrates_large_blob(self):
        entries, scalar, blob_plain = _make_sample_entries()
        old_archive, old_salt, old_nonce = _build_bluekey_archive(entries)

        converted, report = conv.convert_backup_bytes(old_archive, PASSWORD)

        header, frames, new_key = _parse_steadkey_archive(converted, PASSWORD)
        self.assertEqual(len(header), 37)
        self.assertNotEqual(header[9:25], old_salt)
        self.assertNotEqual(header[25:37], old_nonce)

        decoded = conv.decode_entries(
            AESGCM(new_key), header, converted[37:53], frames, converted[-16:]
        )
        self.assertEqual([k for k, _ in decoded], [k for k, _ in entries])

        # Non-largeBlob entries must be bit-for-bit identical.
        for (old_kind, old_payload), (new_kind, new_payload) in zip(entries[1:], decoded[1:]):
            self.assertEqual(old_kind, new_kind)
            self.assertEqual(old_payload, new_payload)

        # largeBlob entry must be re-encrypted under SteadKey largeBlobKey v1.
        new_blob = decoded[0][1]
        self.assertEqual(hashlib.sha256(new_blob[:-16]).digest()[:16], new_blob[-16:])
        parsed_blob = conv._cbor_decode_exact(new_blob[:-16])
        self.assertEqual(len(parsed_blob), 1)
        item = parsed_blob[0]
        self.assertNotEqual(item[2], b"\x01" * 12)
        aad = b"blob" + struct.pack("<Q", 48)
        new_lbk = hmac.new(scalar, b"SteadKey largeBlobKey v1", hashlib.sha256).digest()
        old_lbk = hmac.new(scalar, b"BlueKey largeBlobKey v1", hashlib.sha256).digest()
        self.assertEqual(AESGCM(new_lbk).decrypt(item[2], item[1], aad), blob_plain)
        with self.assertRaises(Exception):
            AESGCM(old_lbk).decrypt(item[2], item[1], aad)

        self.assertEqual(report.large_blob_migrated, 1)
        self.assertEqual(report.large_blob_unmigrated, 0)
        self.assertEqual(report.hmac_secret_passkeys, 1)
        self.assertTrue(any("hmac-secret" in w for w in report.warnings))
        for name in conv.KIND_NAMES.values():
            self.assertEqual(report.counts[name], 1)

        # Cross-check with steadkey_ble_regression.backup_entries when cbor2 is available.
        try:
            import steadkey_ble_regression as ble
        except ModuleNotFoundError:
            return
        ble_entries = ble.backup_entries(header, new_key, frames)
        self.assertEqual(len(ble_entries), len(entries))

    def test_unmigrated_large_blob_is_preserved_with_warning(self):
        unknown_key = b"\x55" * 32
        unknown_item = _make_large_blob_entry(unknown_key, b"BlueKey largeBlobKey v1", b"opaque", 12)
        raw_blob = _wrap_large_blob_array([unknown_item])
        old_archive, _, _ = _build_bluekey_archive([(conv.KIND_LARGE_BLOB, raw_blob)])

        converted, report = conv.convert_backup_bytes(old_archive, PASSWORD)
        header, frames, new_key = _parse_steadkey_archive(converted, PASSWORD)
        decoded = conv.decode_entries(
            AESGCM(new_key), header, converted[37:53], frames, converted[-16:]
        )
        self.assertEqual(decoded[0][1], raw_blob)
        self.assertEqual(report.large_blob_migrated, 0)
        self.assertEqual(report.large_blob_unmigrated, 1)
        self.assertTrue(any("copied unchanged" in w for w in report.warnings))

    def test_empty_archive_converts_cleanly(self):
        old_archive, _, _ = _build_bluekey_archive([])
        converted, report = conv.convert_backup_bytes(old_archive, PASSWORD)
        header, frames, _ = _parse_steadkey_archive(converted, PASSWORD)
        self.assertEqual(header[:9], b"STEADKEY\x0a")
        self.assertEqual(frames, [])
        self.assertEqual(sum(report.counts.values()), 0)

    def test_rejects_invalid_archives_and_passwords(self):
        entries, _, _ = _make_sample_entries()
        old_archive, _, _ = _build_bluekey_archive(entries)
        converted, _ = conv.convert_backup_bytes(old_archive, PASSWORD)

        with self.assertRaisesRegex(conv.BackupError, "already a SteadKey"):
            conv.convert_backup_bytes(converted, PASSWORD)
        with self.assertRaisesRegex(conv.BackupError, "authentication failed"):
            conv.convert_backup_bytes(old_archive, "wrong-password-123456")
        with self.assertRaisesRegex(conv.BackupError, "at least 12"):
            conv.convert_backup_bytes(old_archive, "short")

        bad_header_tag = bytearray(old_archive)
        bad_header_tag[40] ^= 0xFF
        with self.assertRaisesRegex(conv.BackupError, "authentication failed"):
            conv.convert_backup_bytes(bytes(bad_header_tag), PASSWORD)

        bad_frame = bytearray(old_archive)
        bad_frame[60] ^= 0xFF
        with self.assertRaisesRegex(conv.BackupError, "authentication failed"):
            conv.convert_backup_bytes(bytes(bad_frame), PASSWORD)

        with self.assertRaisesRegex(conv.BackupError, "truncated|size"):
            conv.convert_backup_bytes(old_archive[:-5], PASSWORD)
        with self.assertRaisesRegex(conv.BackupError, "truncated|corrupted"):
            conv.convert_backup_bytes(old_archive + b"\x00", PASSWORD)
        with self.assertRaisesRegex(conv.BackupError, "expected BLUEKEY"):
            conv.convert_backup_bytes(b"NOTVALID" + old_archive[8:], PASSWORD)

    def test_cli_dry_run_default_output_permissions_and_overwrite_guard(self):
        password_with_space = "synthetic-password-space "
        old_archive, _, _ = _build_bluekey_archive([], password=password_with_space)
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "backup.bluekey"
            dst = Path(tmp) / "backup.steadkey"
            src.write_bytes(old_archive)

            def run_cli(*argv: str) -> tuple[int, str, str]:
                out, err = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    saved_stdin = sys.stdin
                    sys.stdin = io.StringIO(password_with_space + "\n")
                    try:
                        code = conv.main(list(argv))
                    finally:
                        sys.stdin = saved_stdin
                return code, out.getvalue(), err.getvalue()

            code, out, _ = run_cli(str(src), "--dry-run", "--password-stdin")
            self.assertEqual(code, 0)
            self.assertIn("Verified BlueKey v10 backup", out)
            self.assertFalse(dst.exists())

            code, out, _ = run_cli(str(src), "--password-stdin")
            self.assertEqual(code, 0)
            self.assertTrue(dst.is_file())
            self.assertEqual(stat.S_IMODE(dst.stat().st_mode), 0o600)
            _parse_steadkey_archive(dst.read_bytes(), password_with_space)

            code, _, err = run_cli(str(src), "--password-stdin")
            self.assertEqual(code, 1)
            self.assertIn("already exists", err)

            code, _, _ = run_cli(str(src), "--force", "--password-stdin")
            self.assertEqual(code, 0)

            code, _, err = run_cli(str(src), "-o", str(src), "--force", "--password-stdin")
            self.assertEqual(code, 1)
            self.assertIn("must differ", err)

    def test_web_app_uses_steadkey_salt_offset(self):
        app_js = (ROOT / "web" / "app.js").read_text(encoding="utf-8")
        self.assertIn("const backupHeaderLength = 37;", app_js)
        self.assertIn("ciphertext.subarray(9, 25)", app_js)
        self.assertNotIn("ciphertext.subarray(8, 24)", app_js)


if __name__ == "__main__":
    unittest.main()
