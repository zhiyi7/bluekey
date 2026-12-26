# /// script
# requires-python = ">=3.11"
# dependencies = ["cbor2>=5,<7", "cryptography>=44,<49", "hidapi>=0.14,<1"]
# ///
"""Real-device regression for SteadKey's five-click USB Web Management interface."""

import argparse
import contextlib
from getpass import getpass
import hashlib
import hmac
import io
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import time
import unittest

import cbor2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
import hid

_TOOLS_DIR = Path(__file__).resolve().parents[1]
if str(_TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(_TOOLS_DIR))
_REG_DIR = Path(__file__).resolve().parent
if str(_REG_DIR) not in sys.path:
    sys.path.insert(0, str(_REG_DIR))

import steadkey_protocol_generated as proto
from steadkey_shared.usb_identity import load_usb_identity

OPEN, CLOSE, READY, CLOSED, CONSUMED, HEARTBEAT = 1, 2, 3, 4, 5, 6
MGMT_VID, MGMT_PID, MGMT_PAGE, MGMT_USAGE = 0x1209, 0x0004, 0xFF42, 1
DAILY_FIDO_PAGE, DAILY_FIDO_USAGE = 0xF1D0, 1
HEADER_BYTES = proto.MAIN_TRANSPORT_FRAME_HEADER_BYTES
REPORT_BYTES = 64
FRAME_BYTES = REPORT_BYTES - 1
CHUNK_BYTES = FRAME_BYTES - HEADER_BYTES

PRIVATE_RECORD_BUDGET = proto.MAX_RECORD_BYTES - proto.MAIN_FRAGMENTS["recordHeadroomBytes"]
PRIVATE_OUTER = struct.Struct(">4sBB16sQB")
PRIVATE_FRAGMENT = struct.Struct(">IIIII")
PRIVATE_TAG_BYTES = 16
OP_IDS = {name: code for code, name in proto.MAIN_BUSINESS_OPERATION.items()}
CARRIER_BLE, CARRIER_USB = 1, 2
KIND_LOGIN, KIND_CARD, KIND_NOTE = 1, 2, 3


class StatusError(RuntimeError):
    def __init__(self, status, code=None):
        self.status = status
        self.code = code
        super().__init__(f"SteadKey status={status!r} (code={code!r})")


def verify(condition, message):
    if not condition:
        raise AssertionError(message)


def daily_products():
    identity = load_usb_identity()
    return {
        (identity.vid, identity.pid_fido),
        (identity.vid, identity.pid_fido_ccid),
        (identity.vid, identity.pid_otp_fido_ccid),
    }


def filter_daily_fido_descriptors(descriptors, *, products, serial=None):
    """Return only FIDO HID interfaces (usage page 0xF1D0), excluding keyboard HID."""
    target_serial = None if serial is None else str(serial)
    return [
        d for d in descriptors
        if (d.get("vendor_id"), d.get("product_id")) in products
        and d.get("usage_page") == DAILY_FIDO_PAGE
        and d.get("usage") == DAILY_FIDO_USAGE
        and (target_serial is None or d.get("serial_number") == target_serial)
    ]


def filter_management_descriptors(descriptors, *, serial=None):
    """Return only SteadKey Management WebHID interfaces (0x1209:0x0004, 0xFF42:1)."""
    target_serial = None if serial is None else str(serial)
    return [
        d for d in descriptors
        if d.get("vendor_id") == MGMT_VID
        and d.get("product_id") == MGMT_PID
        and d.get("usage_page") == MGMT_PAGE
        and d.get("usage") == MGMT_USAGE
        and (target_serial is None or d.get("serial_number") == target_serial)
    ]


def find_daily_devices(serial, products=None):
    active_products = daily_products() if products is None else products
    found = []
    for vid, pid in sorted(active_products):
        found.extend(hid.enumerate(vid, pid))
    return filter_daily_fido_descriptors(found, products=active_products, serial=serial)


def find_management_devices(serial=None):
    return filter_management_descriptors(hid.enumerate(MGMT_VID, MGMT_PID), serial=serial)


def wait_for_management(serial, timeout=120):
    print(f"WAITING: Press BOOT or BOOTSEL five times quickly on serial {serial} (timeout {timeout}s)...", flush=True)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        found = find_management_devices(serial=serial)
        if found:
            verify(len(found) == 1, f"Expected one management HID device for serial {serial}, got {len(found)}")
            info = found[0]
            print(
                f"DETECTED management HID: product={info.get('product_string')!r} "
                f"serial={info.get('serial_number')!r}",
                flush=True,
            )
            return info
        time.sleep(0.15)
    raise TimeoutError(f"Timed out waiting for SteadKey Management HID (serial={serial})")


def wait_for_management_gone(serial, timeout=6):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not find_management_devices(serial=serial):
            return True
        time.sleep(0.1)
    return False


def wait_for_daily(serial, products, timeout=10):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if find_daily_devices(serial, products=products):
            return True
        time.sleep(0.15)
    return False


def private_nonce(base, sequence):
    return (int.from_bytes(base, "big") ^ sequence).to_bytes(12, "big")


def aes_cbc(key, data, decrypt=False):
    cipher = Cipher(algorithms.AES(key), modes.CBC(bytes(16)))
    op = cipher.decryptor() if decrypt else cipher.encryptor()
    return op.update(data) + op.finalize()


def proof16(key, data):
    return hmac.digest(key, data, "sha256")[:16]


def derive_session_keys(carrier, shared_secret, client_random, device_random,
                        client_public, device_public, client_kem_public, kem_ciphertext):
    """Derive SteadKey-Private-v2 keys with explicit carrier domain separation."""
    prefix = b"SteadKey-Private-v2"
    transcript = (
        prefix + b"\0" + bytes((proto.MAIN_PROTOCOL_VERSION, 2, carrier))
        + client_random + device_random + client_public + device_public
        + hashlib.sha256(client_kem_public).digest()
        + hashlib.sha256(kem_ciphertext).digest()
    )
    transcript_hash = hashlib.sha256(transcript).digest()
    salt = hashlib.sha256(prefix + b"\0salt\0" + client_random + device_random).digest()

    def derive(label, length):
        info = prefix + b"\0" + label.encode("ascii") + b"\0" + transcript_hash
        return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(shared_secret)

    return {
        "transcriptHash": transcript_hash,
        "sessionId": derive("sid", 16),
        "c2dKey": derive("key c2d", 32),
        "d2cKey": derive("key d2c", 32),
        "c2dIv": derive("iv c2d", 12),
        "d2cIv": derive("iv d2c", 12),
        "clientFinished": derive("finished c", 32),
        "deviceFinished": derive("finished d", 32),
    }


def seal_private_records(operation, body, message_id, session=None):
    op = operation.encode("ascii")
    limit = (
        proto.MAIN_OPERATION_BUDGETS.get(operation, {}).get(
            "requestMaxBytes", proto.MAIN_FRAGMENTS["defaultRequestBytes"]
        )
        if session else proto.MAIN_FRAGMENTS["maxPublicBytes"]
    )
    verify(0 < len(op) <= 32 and 0 < len(body) <= limit and message_id, "Private message bounds")
    tag = PRIVATE_TAG_BYTES if session else 0
    capacity = min(
        proto.MAX_PLAINTEXT_BYTES,
        PRIVATE_RECORD_BUDGET - PRIVATE_OUTER.size - len(op) - 2 - PRIVATE_FRAGMENT.size - tag,
    )
    count = (len(body) + capacity - 1) // capacity
    verify(
        count <= proto.MAIN_FRAGMENTS["maxFragments"]
        and (session["txSequence"] + count <= proto.MAIN_MAX_RECORDS_PER_DIRECTION if session else count == 1),
        "Private message fragment count and record sequence",
    )
    records = []
    for index, offset in enumerate(range(0, len(body), capacity)):
        piece = body[offset:offset + capacity]
        sid, sequence = (session["sessionId"], session["txSequence"]) if session else (bytes(16), 0)
        outer = PRIVATE_OUTER.pack(b"SKPR", proto.MAIN_PROTOCOL_VERSION, 0 if session else 2, sid, sequence, len(op))
        header = (
            outer + op + struct.pack(">H", len(piece) + tag)
            + PRIVATE_FRAGMENT.pack(message_id, index, count, len(body), offset)
        )
        if session:
            piece = session["tx"].encrypt(private_nonce(session["txIv"], sequence), piece, header)
            session["txSequence"] += 1
        records.append(header + piece)
    return records


class PrivateResponse:
    def __init__(self, operation, message_id, session=None):
        self.operation = operation.encode("ascii")
        self.message_id = message_id
        self.session = session
        self.body = bytearray()
        self.index = 0
        self.total = self.count = None

    def open(self, record):
        session = self.session
        tag = PRIVATE_TAG_BYTES if session else 0
        outer_length = PRIVATE_OUTER.size + len(self.operation) + 2
        header_length = outer_length + PRIVATE_FRAGMENT.size
        verify(header_length + tag < len(record) <= PRIVATE_RECORD_BUDGET, "Private response record budget")
        magic, version, direction, sid, sequence, op_length = PRIVATE_OUTER.unpack_from(record)
        payload_length = struct.unpack_from(">H", record, outer_length - 2)[0]
        verify(magic == b"SKPR" and version == proto.MAIN_PROTOCOL_VERSION, "Bad response magic or version")
        verify(direction == (1 if session else 3), f"Bad response direction {direction}")
        verify(sid == (session["sessionId"] if session else bytes(16)), "Bad response session id")
        verify(sequence == (session["rxSequence"] if session else 0), "Bad response sequence")
        verify(
            op_length == len(self.operation)
            and record[PRIVATE_OUTER.size:outer_length - 2] == self.operation,
            "Bad response operation",
        )
        verify(payload_length == len(record) - header_length, "Bad response payload length")
        piece = bytes(record[header_length:])
        if session:
            piece = session["rx"].decrypt(private_nonce(session["rxIv"], sequence), piece, bytes(record[:header_length]))
            session["rxSequence"] += 1
        message_id, index, count, total, offset = PRIVATE_FRAGMENT.unpack_from(record, outer_length)
        verify(message_id == self.message_id and index == self.index and offset == len(self.body), "Bad fragment order")
        if self.total is None:
            self.total, self.count = total, count
        verify(self.total == total and self.count == count, "Inconsistent fragment metadata")
        self.body.extend(piece)
        self.index += 1
        if self.index == self.count:
            return bytes(self.body)
        return None


def verify_device_info(info):
    """Validate public device.info semantics (matching BLE regression)."""
    verify(isinstance(info, dict), "device.info must be a map")
    verify(type(info.get(22)) is int and info[22] >= 0, "device.info format metadata (key 22) must be numeric")
    verify(type(info.get(23)) is int and info[23] > 0, "device.info passkey capacity (key 23) must be positive")
    verify(24 in info and info[24] is None, "device.info must report no artificial TOTP cap (key 24)")
    capacity = info.get(35)
    verify(isinstance(capacity, dict) and set(capacity) == {1, 2, 3, 4, 5}, "device.info native capacity shape (key 35)")
    verify(isinstance(capacity[1], str) and bool(capacity[1]), "device.info storage backend must be non-empty")
    total = capacity[2]
    verify(type(total) is int and total > 0, "device.info storage partition size must be positive")
    for field in (3, 4, 5):
        value = capacity[field]
        verify(value is None or (type(value) is int and 0 <= value <= total), f"device.info capacity field {field} out of range")


def extract_settings(settings):
    """Read editable device settings using current wire keys (name=1, click_ms=6, key_ms=7)."""
    verify(isinstance(settings, dict), "settings.read must return a map")
    verify(isinstance(settings.get(1), str) and settings[1], "settings.read missing name (key 1)")
    verify(type(settings.get(6)) is int and settings[6] > 0, "settings.read missing click_ms (key 6)")
    verify(type(settings.get(7)) is int and settings[7] > 0, "settings.read missing key_ms (key 7)")
    return settings[1], settings[6], settings[7]


def build_settings_write_args(name, click_ms, key_ms):
    """Build settings.write arguments (name=2, click_ms=7, key_ms=8)."""
    return {2: name, 7: click_ms, 8: key_ms}


def build_totp_list_args(grant, now=None):
    return {2: int(time.time() if now is None else now), 3: 0, 98: grant}


def advertised_item_kinds(capabilities):
    verify(isinstance(capabilities, dict) and isinstance(capabilities.get(5), list), "item.capabilities missing kind list")
    kinds = set()
    for entry in capabilities[5]:
        verify(isinstance(entry, dict) and type(entry.get(1)) is int, f"Malformed item capability entry: {entry!r}")
        kinds.add(entry[1])
    return kinds


def build_plain_envelope(operation, args=None):
    """Public (unencrypted) requests never carry requestId."""
    return {"version": proto.MAIN_PROTOCOL_VERSION, "operation": operation, "args": args or {}}


def build_encrypted_envelope(request_id, args=None):
    return {"version": proto.MAIN_PROTOCOL_VERSION, "requestId": request_id, "args": args or {}}


def build_login_item_fields(title):
    """Build a multi-record synthetic login item within item.capabilities limits."""
    return {
        5: title,
        10: "user-" + "u" * 400,
        11: "pass-" + "p" * 400,
        12: [{1: 0, 2: "https://usb-regression.example/" + "a" * 300, 4: 1}],
        13: "usb-web-fragment-" * 55,
        15: [],
        16: [],
    }


def build_note_item_fields(title):
    return {5: title, 30: 0, 31: "usb-web-note-" * 160}


def choose_multirecord_item(capabilities, title):
    """Choose an enabled category for multi-record CRUD (prefer login, fallback note)."""
    kinds = advertised_item_kinds(capabilities)
    if KIND_LOGIN in kinds:
        return KIND_LOGIN, build_login_item_fields(title), 13
    if KIND_NOTE in kinds:
        return KIND_NOTE, build_note_item_fields(title), 31
    return None, None, None


class UsbMgmtClient:
    def __init__(self, device):
        self.dev = device
        self.admitted = False
        self.session = None
        self.identity_token = None
        self.management_token = None
        self.pin_entry = None
        self.vault_phase = None

    @classmethod
    def open_path(cls, path):
        dev = hid.device()
        dev.open_path(path)
        dev.set_nonblocking(False)
        return cls(dev)

    def close(self, send_close=True):
        try:
            if send_close and self.admitted:
                self._send_code(CLOSE)
        except Exception:
            pass
        try:
            self.dev.close()
        except Exception:
            pass
        self.admitted = False

    def _send_raw(self, payload_64):
        verify(len(payload_64) == REPORT_BYTES, f"Expected {REPORT_BYTES}-byte report")
        written = self.dev.write(b"\x00" + bytes(payload_64))
        verify(written in (REPORT_BYTES, REPORT_BYTES + 1), f"Short HID write: {written}")

    def _send_code(self, code):
        buf = bytearray(REPORT_BYTES)
        buf[0] = code
        self._send_raw(buf)

    def _read_report(self, timeout_ms=5000):
        data = self.dev.read(REPORT_BYTES, timeout_ms)
        if not data:
            raise TimeoutError(f"HID read timed out after {timeout_ms}ms")
        if len(data) == REPORT_BYTES + 1 and data[0] == 0:
            data = data[1:]
        verify(len(data) == REPORT_BYTES, f"Unexpected HID report length: {len(data)}")
        return bytes(data)

    def open(self):
        self._send_code(OPEN)
        rep = self._read_report(5000)
        if rep[0] == CLOSED:
            raise RuntimeError("CLOSED: management window is closed")
        verify(rep[0] == READY, f"Expected READY ({READY}), got {rep[0]}")
        self.admitted = True

    def heartbeat(self):
        self._send_code(HEARTBEAT)

    def _write_record(self, req_id, record, wait_consumed=False):
        total = len(record)
        for offset in range(0, total, CHUNK_BYTES):
            part = record[offset:offset + CHUNK_BYTES]
            frame = struct.pack(">BIHH", 1, req_id, total, offset) + part
            buf = bytearray(REPORT_BYTES)
            buf[0] = len(frame)
            buf[1:1 + len(frame)] = frame
            self._send_raw(buf)
        if wait_consumed:
            rep = self._read_report(5000)
            verify(rep[0] == CONSUMED, f"Expected CONSUMED ({CONSUMED}), got {rep[0]}")

    def _exchange_record(self, req_id, record, receiver, timeout_s=45):
        self._write_record(req_id, record, wait_consumed=False)
        deadline = time.monotonic() + timeout_s
        buf = bytearray()
        total = None
        while time.monotonic() < deadline:
            remaining_ms = max(100, int((deadline - time.monotonic()) * 1000))
            rep = self._read_report(min(5000, remaining_ms))
            n = rep[0]
            if n == CONSUMED:
                raise RuntimeError("Device returned CONSUMED instead of response")
            if n == CLOSED:
                raise RuntimeError("Device returned CLOSED during exchange")
            verify(HEADER_BYTES + 1 <= n <= FRAME_BYTES, f"Unexpected frame length {n}")
            frame = rep[1:1 + n]
            kind, ident, size, offset = struct.unpack(">BIHH", frame[:HEADER_BYTES])
            if ident != req_id:
                continue
            piece = frame[HEADER_BYTES:]
            if kind == 4:
                continue
            verify(
                kind == 3 and piece and offset == len(buf),
                f"Bad frame kind/offset: kind={kind} off={offset} have={len(buf)}",
            )
            if total is None:
                total = size
            verify(total == size and len(buf) + len(piece) <= total, "Bad record total")
            buf.extend(piece)
            if len(buf) == total:
                msg = receiver.open(bytes(buf))
                if msg is not None:
                    return msg
                buf.clear()
                total = None
        raise TimeoutError(f"Timed out waiting for response to {receiver.operation!r}")

    def send_plain(self, operation, args=None):
        req_id = int.from_bytes(os.urandom(4), "big") or 1
        body = cbor2.dumps(build_plain_envelope(operation, args), canonical=True)
        (record,) = seal_private_records(operation, body, req_id)
        receiver = PrivateResponse(operation, req_id)
        raw = self._exchange_record(req_id, record, receiver, timeout_s=15)
        env = cbor2.loads(raw)
        verify(
            env.get("version") == proto.MAIN_PROTOCOL_VERSION and isinstance(env.get("status"), str),
            f"Bad plain envelope: {env!r}",
        )
        if env["status"] != "ok":
            raise StatusError(env["status"], proto.STATUS_CODE.get(env["status"]))
        return env.get("result")

    def hello(self):
        res = self.send_plain("device.hello", {})
        self.vault_phase = res.get(3, 0)
        return res

    def handshake(self, carrier=CARRIER_USB):
        private = ec.generate_private_key(ec.SECP256R1())
        client_public = private.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
        client_random = os.urandom(32)
        with tempfile.TemporaryDirectory() as td:
            priv_der, pub_der, ct_file, ss_file = (Path(td) / n for n in ("priv.der", "pub.der", "ct.bin", "ss.bin"))
            subprocess.check_call(
                ["openssl", "genpkey", "-algorithm", "ML-KEM-768", "-outform", "DER", "-out", str(priv_der)],
                stderr=subprocess.DEVNULL,
            )
            subprocess.check_call(
                ["openssl", "pkey", "-in", str(priv_der), "-inform", "DER", "-pubout", "-outform", "DER", "-out", str(pub_der)],
                stderr=subprocess.DEVNULL,
            )
            client_kem_public = pub_der.read_bytes()[-1184:]
            begun = self.send_plain("handshake.begin", {
                "clientRandom": client_random,
                "clientPublicKey": client_public,
                "clientKemPublicKey": client_kem_public,
            })
            device_random = begun["deviceRandom"]
            device_public = begun["devicePublicKey"]
            kem_ct = begun["kemCiphertext"]
            session_id = begun["sessionId"]
            ct_file.write_bytes(kem_ct)
            subprocess.check_call(
                ["openssl", "pkeyutl", "-decap", "-inkey", str(priv_der), "-keyform", "DER", "-in", str(ct_file), "-out", str(ss_file)],
                stderr=subprocess.DEVNULL,
            )
            shared_kem = ss_file.read_bytes()
        peer = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), device_public)
        shared = private.exchange(ec.ECDH(), peer) + shared_kem
        keys = derive_session_keys(
            carrier, shared, client_random, device_random,
            client_public, device_public, client_kem_public, kem_ct,
        )
        if carrier == CARRIER_USB:
            verify(keys["sessionId"] == session_id, "Derived session id mismatch for USB carrier")
        client_proof = hmac.digest(keys["clientFinished"], keys["transcriptHash"], "sha256")
        finished = self.send_plain("handshake.finish", {"sessionId": session_id, "proof": client_proof})
        verify(
            finished.get("sessionId") == session_id
            and hmac.compare_digest(
                finished.get("proof", b""),
                hmac.digest(keys["deviceFinished"], keys["transcriptHash"], "sha256"),
            ),
            "Device finished proof mismatch",
        )
        self.session = {
            "sessionId": session_id,
            "tx": AESGCM(keys["c2dKey"]),
            "rx": AESGCM(keys["d2cKey"]),
            "txIv": keys["c2dIv"],
            "rxIv": keys["d2cIv"],
            "txSequence": 0,
            "rxSequence": 0,
        }

    def send(self, operation, args=None, timeout_s=45):
        verify(self.session is not None, "Encrypted session is not established")
        req_id = int.from_bytes(os.urandom(4), "big") or 1
        body = cbor2.dumps(build_encrypted_envelope(req_id, args), canonical=True)
        msg_id = self.session["txSequence"] + 1
        records = seal_private_records(operation, body, msg_id, self.session)
        receiver = PrivateResponse(operation, msg_id, self.session)
        for rec in records[:-1]:
            self._write_record(req_id, rec, wait_consumed=True)
        raw = self._exchange_record(req_id, records[-1], receiver, timeout_s=timeout_s)
        env = cbor2.loads(raw)
        verify(env.get("version") == proto.MAIN_PROTOCOL_VERSION and env.get("requestId") == req_id, "Envelope mismatch")
        if env.get("status") != "ok":
            raise StatusError(env["status"], proto.STATUS_CODE.get(env["status"]))
        return env.get("result")

    def mgmt(self, operation, args=None):
        payload = dict(args or {})
        payload[1] = OP_IDS[operation]
        payload[97] = self.identity_token
        payload[99] = self.management_token
        return self.send(operation, payload)

    def agreement(self):
        ag = self.send("pin.getAgreement", {})
        cose = ag[1]
        peer = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), b"\x04" + cose[-2] + cose[-3])
        priv = ec.generate_private_key(ec.SECP256R1())
        pub = priv.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
        key = hashlib.sha256(priv.exchange(ec.ECDH(), peer)).digest()
        return key, {1: 2, 3: -25, -1: 1, -2: pub[1:33], -3: pub[33:65]}

    def open_pin_entry(self):
        entry = self.send("pin.openEntry", {2: 10})
        verify(set(entry) == {90, 91, 92, 93}, f"Unexpected pin.openEntry keys: {sorted(entry)}")
        verify(
            len(entry[90]) == 16 and len(entry[93]) == 16
            and 0 < entry[91] <= 60_000 and entry[92] is False,
            "Invalid pin.openEntry fields",
        )
        self.pin_entry, self.identity_token = entry[90], entry[93]
        return entry

    def wait_touch(self, cid, timeout_s, *, token=None, prompt="Short-press BOOT/BOOTSEL once to confirm"):
        print(f"WAITING: {prompt} (timeout {timeout_s}s)...", flush=True)
        poll_args = {2: 11, 3: cid, 97: self.identity_token}
        if token is not None:
            poll_args[99] = token
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            time.sleep(0.3)
            state = self.send("pin.confirm.poll", poll_args)
            if state.get(92) is True:
                return
        raise TimeoutError(f"Timed out waiting for physical confirmation: {prompt}")

    def login_with_pin(self, pin_str, touch_timeout=120):
        if self.pin_entry is None:
            self.open_pin_entry()
        key, cose = self.agreement()
        pin_hash = hashlib.sha256(pin_str.encode("utf-8")).digest()[:16]
        res = self.send("pin.login", {
            1: 1, 2: 5, 3: cose, 6: aes_cbc(key, pin_hash),
            97: self.identity_token, 98: self.pin_entry,
        })
        verify(2 not in res and 90 in res and 91 in res and res.get(92) is False, f"Unexpected pin.login challenge: {res!r}")
        cid = res[90]
        self.pin_entry = None
        try:
            self.send("pin.confirm.login", {2: 14, 3: cid, 97: self.identity_token})
            raise AssertionError("pin.confirm.login succeeded before physical confirmation")
        except StatusError as exc:
            verify(exc.code == 0x30, f"Expected 0x30 before touch, got {exc}")
        self.wait_touch(cid, touch_timeout, prompt="Short-press BOOT/BOOTSEL once to confirm login")
        final = self.send("pin.confirm.login", {2: 14, 3: cid, 97: self.identity_token})
        wrap_label = b"SteadKey management token wrap v1"
        wrap_key = hmac.digest(key, wrap_label, "sha256")
        blob = final[2]
        verify(isinstance(blob, bytes) and len(blob) == 60, f"Unexpected wrapped token length {len(blob)}")
        aad = wrap_label + self.session["sessionId"] + self.identity_token
        self.management_token = AESGCM(wrap_key).decrypt(blob[:12], blob[12:], aad)
        return self.management_token


def run_settings_roundtrip(client):
    before = client.mgmt("settings.read")
    old_name, old_click, old_key = extract_settings(before)
    test_name = "SteadKey-USB-Test" if old_name != "SteadKey-USB-Test" else "SteadKey-USB-T2"
    try:
        client.mgmt("settings.write", build_settings_write_args(test_name, old_click, old_key))
        mid = client.mgmt("settings.read")
        verify(extract_settings(mid)[0] == test_name, "settings.write did not persist test name")
    finally:
        client.mgmt("settings.write", build_settings_write_args(old_name, old_click, old_key))
    after = client.mgmt("settings.read")
    verify(extract_settings(after) == (old_name, old_click, old_key), "settings restore mismatch")
    print(f"PASS settings round-trip and restore (name={old_name!r}, click_ms={old_click}, key_ms={old_key})", flush=True)


def run_item_checks(client, touch_timeout, *, check_crud):
    caps = client.mgmt("item.capabilities")
    kinds = advertised_item_kinds(caps)
    print(f"PASS item.capabilities: advertised kinds={sorted(kinds)}", flush=True)

    # Boards without secure notes must reject kind=3 explicitly.
    if KIND_NOTE not in kinds:
        try:
            client.mgmt("item.save", {2: KIND_NOTE, 5: build_note_item_fields("Unsupported Note")})
            raise AssertionError("Unadvertised secure note kind=3 must be rejected")
        except StatusError as exc:
            verify(exc.status == "unsupported", f"Expected unsupported for kind=3, got {exc}")
        print("PASS unadvertised item kind=3 rejected as unsupported", flush=True)

    if not check_crud:
        return
    kind, item_fields, body_key = choose_multirecord_item(caps, "USB Web Regression Item")
    verify(kind is not None, f"No supported multi-record item kind in {sorted(kinds)}")
    save_res = client.mgmt("item.save", {2: kind, 5: item_fields})
    item_id, rev = save_res[1], save_res[2]
    print(f"PASS item.save (kind={kind}, multi-record ~{len(cbor2.dumps(item_fields))}B, rev={rev})", flush=True)
    challenge = client.mgmt("item.view.open", {2: kind})
    client.wait_touch(
        challenge[90], touch_timeout, token=client.management_token,
        prompt=f"Short-press BOOT/BOOTSEL once to confirm kind={kind} item view",
    )
    view_res = client.send("pin.confirm.continue", {
        "confirmationId": challenge[90],
        "identityToken": client.identity_token,
        "managementToken": client.management_token,
        "approvedOperation": "item.view.open",
        "approvedArgs": {1: OP_IDS["item.view.open"], 2: kind, 97: client.identity_token, 99: client.management_token},
    })
    grant = view_res[1]
    try:
        read_res = client.mgmt("item.read", {2: kind, 3: item_id, 4: rev, 98: grant})
        chunks = b"".join(entry[2] for entry in read_res[6])
        decoded = cbor2.loads(chunks)
        verify(decoded.get(body_key) == item_fields[body_key], f"kind={kind} multi-record body mismatch")
        print(f"PASS item.read (kind={kind}, {len(chunks)}B verified byte-for-byte)", flush=True)
        deleted = client.mgmt("item.delete", {2: kind, 3: item_id, 4: rev, 98: grant})
        verify(deleted.get(3) is True, f"Unexpected item.delete result: {deleted!r}")
        print(f"PASS item.delete (kind={kind} temporary item removed)", flush=True)
    finally:
        client.mgmt("item.view.close", {2: kind, 98: grant})


def run_live(args):
    products = daily_products()
    existing_mgmt = find_management_devices(serial=args.serial)
    if existing_mgmt:
        info_mgmt = existing_mgmt[0]
        print(f"INFO attaching to active management HID for serial {args.serial}", flush=True)
    else:
        daily = find_daily_devices(args.serial, products=products)
        verify(len(daily) == 1, f"Expected 1 daily FIDO HID device for serial {args.serial}, got {len(daily)}")
        print(f"PASS baseline: daily FIDO interface present for serial {args.serial}", flush=True)
        info_mgmt = wait_for_management(args.serial, timeout=args.wait_timeout)
    time.sleep(0.3)
    verify(not find_daily_devices(args.serial, products=products), "Daily USB interface must vanish in management mode")
    print("PASS enumeration switch: daily FIDO vanished, SteadKey Management appeared", flush=True)

    # Negative carrier test: BLE carrier=1 must be rejected on USB.
    client = UsbMgmtClient.open_path(info_mgmt["path"])
    try:
        client.open()
        hello = client.hello()
        verify(hello.get(2) == FRAME_BYTES, f"Expected maxFrame {FRAME_BYTES}, got {hello.get(2)!r}")
        try:
            client.handshake(carrier=CARRIER_BLE)
            raise AssertionError("CRITICAL: BLE carrier=1 handshake succeeded over USB")
        except (AssertionError, StatusError, RuntimeError) as exc:
            if "CRITICAL" in str(exc):
                raise
            print(f"PASS carrier separation: BLE carrier=1 rejected on USB ({exc})", flush=True)
    finally:
        client.close(send_close=False)

    time.sleep(0.3)
    found = find_management_devices(serial=args.serial)
    verify(len(found) == 1, "Management device disappeared before positive handshake")

    client = UsbMgmtClient.open_path(found[0]["path"])
    try:
        client.open()
        client.hello()
        client.handshake(carrier=CARRIER_USB)
        print(f"PASS hybrid P-256 + ML-KEM-768 handshake (carrier=2, vaultPhase={client.vault_phase})", flush=True)

        fwd = client.send("ctap.forward", {"request": b"\x04"})
        verify(isinstance(fwd, bytes) and len(fwd) > 10 and fwd[0] == 0, "Invalid forwarded GetInfo")
        verify(1 in cbor2.loads(fwd[1:]), "Forwarded GetInfo missing versions")
        print("PASS ctap.forward(0x04 GetInfo)", flush=True)

        for label, op, payload in (
            ("ctap.forward(non-GetInfo)", "ctap.forward", {"request": b"\x06\xa1\x01\x01"}),
            ("device.shortcut.bind", "device.shortcut.bind", {}),
            ("fill.query", "fill.query", {}),
        ):
            try:
                client.send(op, payload)
                raise AssertionError(f"{label} must be rejected on USB")
            except StatusError as exc:
                verify(exc.status == "unsupported", f"Expected unsupported for {label}, got {exc}")
        print("PASS USB policy rejects non-GetInfo forward and BLE-only ops", flush=True)

        try:
            client.send("settings.read", {1: OP_IDS["settings.read"]})
            raise AssertionError("settings.read without token must fail")
        except StatusError as exc:
            verify(exc.code == 0x36, f"Expected 0x36 without token, got {exc}")
        print("PASS pre-login gate rejects settings.read (0x36)", flush=True)

        first = client.open_pin_entry()
        client.send("pin.confirm.cancel", {2: 12, 3: first[90], 97: first[93]})
        try:
            client.send("pin.confirm.poll", {2: 11, 3: first[90], 97: first[93]})
            raise AssertionError("Cancelled PIN entry ticket must not poll")
        except StatusError as exc:
            verify(exc.code == 0xE2, f"Expected 0xE2 after cancel, got {exc}")
        second = client.open_pin_entry()
        verify(
            second[90] != first[90] and second[93] != first[93] and second[91] < first[91],
            "Replacement PIN entry ticket must preserve the physical-window deadline",
        )
        print(f"PASS pin.openEntry cancel and deadline preserved ({second[91]}ms < {first[91]}ms)", flush=True)

        pin = args.pin
        if pin is None and not args.no_login:
            pin = getpass("Management PIN (test PIN 1111): ")
        if pin:
            client.login_with_pin(pin, touch_timeout=args.wait_timeout)
            print("PASS login with PIN and physical confirmation", flush=True)
            dev_info = client.mgmt("device.info")
            verify_device_info(dev_info)
            print(f"PASS device.info (format={dev_info[22]}, pk_cap={dev_info[23]}, storage={dev_info[35]})", flush=True)
            run_settings_roundtrip(client)
            run_item_checks(client, args.wait_timeout, check_crud=args.test_items)
            pk = client.mgmt("passkey.list", {2: 0})
            verify(isinstance(pk, dict) and isinstance(pk.get(1), list), "Invalid passkey.list response")
            print(f"PASS passkey.list (count={len(pk[1])})", flush=True)
            oath_view = client.mgmt("totp.view.open")
            if oath_view.get(3) is False and 1 in oath_view:
                grant = oath_view[1]
                try:
                    page = client.mgmt("totp.list", build_totp_list_args(grant))
                    verify(isinstance(page, dict) and isinstance(page.get(1), list), "Invalid totp.list response")
                    print(f"PASS totp.view.open and totp.list (count={len(page[1])})", flush=True)
                finally:
                    client.mgmt("totp.view.close", {98: grant})
            else:
                print(f"INFO totp.view.open password-protected ({oath_view.get(3)!r})", flush=True)
            client.heartbeat()
            verify_device_info(client.mgmt("device.info"))
            print("PASS heartbeat keeps USB management session alive", flush=True)
        else:
            client.send("pin.confirm.cancel", {2: 12, 3: second[90], 97: second[93]})
    finally:
        client.close(send_close=True)

    verify(wait_for_management_gone(args.serial, timeout=6), "Management HID did not disappear after CLOSE")
    verify(wait_for_daily(args.serial, products=products, timeout=10), "Daily FIDO HID did not reappear after CLOSE")
    print("PASS CLOSE restored daily USB interface", flush=True)


class FakeHidDevice:
    def __init__(self, handler):
        self.handler = handler
        self.written = []
        self.closed = False

    def write(self, data):
        payload = bytes(data[1:] if len(data) == REPORT_BYTES + 1 and data[0] == 0 else data)
        self.written.append(payload)
        self.handler(payload)
        return len(data)

    def read(self, length, timeout_ms=5000):
        raise AssertionError(f"Unexpected read({length}, {timeout_ms})")

    def close(self):
        self.closed = True


class SelfTest(unittest.TestCase):
    def test_descriptor_filters_separate_fido_keyboard_and_management(self):
        products = {(0x1209, 0x0002)}
        descriptors = [
            {"vendor_id": 0x1209, "product_id": 0x0002, "usage_page": 1, "usage": 6, "serial_number": "12345678"},
            {"vendor_id": 0x1209, "product_id": 0x0002, "usage_page": 0xF1D0, "usage": 1, "serial_number": "12345678"},
            {"vendor_id": 0x1209, "product_id": 0x0002, "usage_page": 0xF1D0, "usage": 1, "serial_number": "99999999"},
            {"vendor_id": 0x1209, "product_id": 0x0004, "usage_page": 0xFF42, "usage": 1, "serial_number": "12345678"},
            {"vendor_id": 0x1209, "product_id": 0x0004, "usage_page": 0xFF42, "usage": 2, "serial_number": "12345678"},
        ]
        daily = filter_daily_fido_descriptors(descriptors, products=products, serial="12345678")
        self.assertEqual(len(daily), 1)
        self.assertEqual(daily[0]["usage_page"], 0xF1D0)
        mgmt = filter_management_descriptors(descriptors, serial="12345678")
        self.assertEqual(len(mgmt), 1)
        self.assertEqual((mgmt[0]["vendor_id"], mgmt[0]["product_id"]), (0x1209, 0x0004))

    def test_plain_envelope_omits_request_id(self):
        env = build_plain_envelope("device.hello", {})
        self.assertEqual(env, {"version": proto.MAIN_PROTOCOL_VERSION, "operation": "device.hello", "args": {}})
        self.assertNotIn("requestId", env)
        enc = build_encrypted_envelope(42, {1: 1})
        self.assertEqual(enc["requestId"], 42)

    def test_carrier_domain_separation_changes_session_keys(self):
        shared = bytes(range(64))
        args = (b"\x01" * 32, b"\x02" * 32, b"\x04" + b"\x03" * 64, b"\x04" + b"\x05" * 64, b"\x06" * 32, b"\x07" * 32)
        ble_keys = derive_session_keys(CARRIER_BLE, shared, *args)
        usb_keys = derive_session_keys(CARRIER_USB, shared, *args)
        self.assertNotEqual(ble_keys["sessionId"], usb_keys["sessionId"])
        self.assertNotEqual(ble_keys["clientFinished"], usb_keys["clientFinished"])
        self.assertNotEqual(ble_keys["c2dKey"], usb_keys["c2dKey"])

    def test_wire_keys_for_device_info_settings_and_totp_list(self):
        verify_device_info({22: 7, 23: 256, 24: None, 35: {1: "LittleFS", 2: 3145728, 3: 1024, 4: None, 5: 3144704}})
        with self.assertRaises(AssertionError):
            verify_device_info({22: 7, 23: 256, 24: None, 25: 4})
        self.assertEqual(extract_settings({1: "SteadKey", 6: 300, 7: 12}), ("SteadKey", 300, 12))
        self.assertEqual(build_settings_write_args("New", 300, 12), {2: "New", 7: 300, 8: 12})
        self.assertEqual(build_totp_list_args(b"\xaa" * 16, now=1700000000), {2: 1700000000, 3: 0, 98: b"\xaa" * 16})

    def test_item_capabilities_selects_enabled_kind(self):
        rp_caps = {5: [{1: KIND_LOGIN}, {1: KIND_CARD}]}
        kind, fields, body_key = choose_multirecord_item(rp_caps, "Test")
        self.assertEqual((kind, body_key), (KIND_LOGIN, 13))
        self.assertGreater(len(cbor2.dumps(fields)), 1500)
        s3_caps = {5: [{1: KIND_NOTE}]}
        kind, fields, body_key = choose_multirecord_item(s3_caps, "Test")
        self.assertEqual((kind, body_key), (KIND_NOTE, 31))
        self.assertGreater(len(cbor2.dumps(fields)), 1500)

    def test_client_close_sends_close_code(self):
        fake = FakeHidDevice(lambda _: None)
        client = UsbMgmtClient(fake)
        client.admitted = True
        client.close(send_close=True)
        self.assertTrue(fake.closed)
        self.assertEqual(fake.written[0][0], CLOSE)

    def test_cli_gates_self_test_and_serial(self):
        parser = build_parser()
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            validate_args(parser, parser.parse_args([]))
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            validate_args(parser, parser.parse_args(["--self-test", "--serial", "12345678"]))
        validate_args(parser, parser.parse_args(["--self-test"]))
        validate_args(parser, parser.parse_args(["--serial", "12345678"]))


def build_parser():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true", help="run offline protocol and filter checks")
    parser.add_argument("--serial", help="8-digit application USB serial number")
    parser.add_argument("--pin", help="management PIN (defaults to interactive prompt; use test PIN 1111)")
    parser.add_argument("--no-login", action="store_true", help="skip authenticated checks after PIN-entry tests")
    parser.add_argument("--test-items", action="store_true", help="run multi-record CRUD for an advertised item kind")
    parser.add_argument("--wait-timeout", type=int, default=120)
    return parser


def validate_args(parser, args):
    if args.self_test:
        if args.serial or args.pin or args.test_items or args.no_login:
            parser.error("--self-test does not accept device or test options")
    elif not args.serial:
        parser.error("--serial is required for hardware runs (or pass --self-test)")


def main():
    parser = build_parser()
    args = parser.parse_args()
    validate_args(parser, args)
    if args.self_test:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(SelfTest)
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        return 0 if result.wasSuccessful() else 1
    run_live(args)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
