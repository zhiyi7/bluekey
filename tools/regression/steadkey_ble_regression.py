# /// script
# requires-python = ">=3.11"
# dependencies = ["bleak>=1,<3", "cbor2>=5,<7", "cryptography>=44,<49", "fido2>=2,<3", "pyserial>=3.5,<4"]
# ///
"""Run the standard FIDO and SteadKey relay protocols against the regression image."""

import argparse
import asyncio
from contextlib import asynccontextmanager
import getpass
import hashlib
import hmac
import io
import json
import os
from pathlib import Path
import stat
import struct
import sys
import time

import cbor2
import serial
from bleak import BLEDevice, BleakClient, BleakScanner
from bleak.exc import BleakError
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from steadkey_protocol_generated import (
    MAIN_BUSINESS_OPERATION, MAIN_FRAGMENTS, MAIN_ITEM_MESSAGE_BUDGETS, MAIN_OPERATION_BUDGETS,
    MAIN_MAX_RECORDS_PER_DIRECTION, MAIN_PIN_SUBCOMMAND,
    MAIN_PROTOCOL_VERSION, MAIN_TRANSPORT_FRAME_HEADER_BYTES, MAIN_UUIDS, MAX_PLAINTEXT_BYTES, MAX_RECORD_BYTES,
    STATUS_CODE,
)


NAME = "SteadKey Regression"
PIN = b"1111"
ROTATED_PIN = b"2468"
PASSWORD = b"SteadKey hardware regression password"
RELAY_WRITE, RELAY_NOTIFY, RELAY_READY = [MAIN_UUIDS[key] for key in ("request", "response", "status")]
FIDO_SERVICE = "0000fffd-0000-1000-8000-00805f9b34fb"
FIDO_WRITE, FIDO_NOTIFY, FIDO_SIZE, FIDO_VERSION = [f"f1d0fff{i}-deaa-ecee-b42f-c9ba7ed623bb" for i in (1, 2, 3, 4)]
TEST_RP = "steadkey-regression.example"
LONG_RP = ".".join(["x" * 63] * 3 + ["y" * 61])
USER_NAME = "ü" * 32
TIME = 45  # Same RFC 6238 step as t=59, with room for the physical confirmation.


class StatusError(Exception):
    def __init__(self, code):
        self.code = code
        super().__init__(f"CTAP status 0x{code:02x}")


def verify(condition, label):
    if not condition:
        raise AssertionError(label)


def verify_device_info(info):
    """Check public capacity semantics, not the firmware's revision literal."""
    verify(isinstance(info, dict), "device.info is a map")
    verify(type(info.get(22)) is int and info[22] >= 0, "device.info format metadata is numeric")
    verify(type(info.get(23)) is int and info[23] > 0, "device.info reports positive passkey capacity")
    verify(24 in info and info[24] is None, "device.info reports no artificial per-type TOTP cap")
    capacity = info.get(35)
    verify(isinstance(capacity, dict) and set(capacity) == {1, 2, 3, 4, 5}, "device.info native capacity shape")
    verify(isinstance(capacity[1], str) and bool(capacity[1]), "device.info reports its storage backend")
    total = capacity[2]
    verify(type(total) is int and total > 0, "device.info reports positive storage partition size")
    for field in (3, 4, 5):
        value = capacity[field]
        verify(value is None or (type(value) is int and 0 <= value <= total),
               f"device.info native capacity field {field} is unknown or inside the partition")


PRIVATE_RECORD_BUDGET = MAX_RECORD_BYTES - MAIN_FRAGMENTS["recordHeadroomBytes"]
PRIVATE_OUTER = struct.Struct(">4sBB16sQB")
PRIVATE_FRAGMENT = struct.Struct(">IIIII")
PRIVATE_TAG_BYTES = 16


def private_nonce(base, sequence):
    return (int.from_bytes(base, "big") ^ sequence).to_bytes(12, "big")


def seal_private_records(operation, body, message_id, session=None):
    op = operation.encode("ascii")
    limit = (MAIN_OPERATION_BUDGETS.get(operation, {}).get("requestMaxBytes", MAIN_FRAGMENTS["defaultRequestBytes"])
             if session else MAIN_FRAGMENTS["maxPublicBytes"])
    verify(0 < len(op) <= 32 and 0 < len(body) <= limit and message_id, "Private message bounds")
    tag = PRIVATE_TAG_BYTES if session else 0
    capacity = min(MAX_PLAINTEXT_BYTES, PRIVATE_RECORD_BUDGET - PRIVATE_OUTER.size - len(op) -
                   2 - PRIVATE_FRAGMENT.size - tag)
    count = (len(body) + capacity - 1) // capacity
    verify(count <= MAIN_FRAGMENTS["maxFragments"] and
           (session["txSequence"] + count <= MAIN_MAX_RECORDS_PER_DIRECTION if session else count == 1),
           "Private message fragment count and record sequence")
    records = []
    for index, offset in enumerate(range(0, len(body), capacity)):
        piece = body[offset:offset + capacity]
        sid, sequence = (session["sessionId"], session["txSequence"]) if session else (bytes(16), 0)
        outer = PRIVATE_OUTER.pack(b"SKPR", MAIN_PROTOCOL_VERSION, 0 if session else 2, sid, sequence, len(op))
        header = (outer + op + struct.pack(">H", len(piece) + tag) +
                  PRIVATE_FRAGMENT.pack(message_id, index, count, len(body), offset))
        if session:
            piece = session["tx"].encrypt(private_nonce(session["txIv"], sequence), piece, header)
            session["txSequence"] += 1
        records.append(header + piece)
    return records


class PrivateResponse:
    def __init__(self, operation, message_id, session=None):
        self.operation = operation.encode("ascii")
        self.maximum = (MAIN_OPERATION_BUDGETS.get(operation, {}).get("responseMaxBytes", MAIN_FRAGMENTS["defaultResponseBytes"])
                        if session else MAIN_FRAGMENTS["maxPublicBytes"])
        self.message_id = message_id
        self.session = session
        self.body = bytearray()
        self.index = 0
        self.received = False
        self.started = self.last = None
        self.total = self.count = None

    def open(self, record):
        self.received = True
        try:
            return self.consume(record)
        except Exception:
            self.body.clear()
            raise

    def consume(self, record):
        session = self.session
        tag = PRIVATE_TAG_BYTES if session else 0
        outer_length = PRIVATE_OUTER.size + len(self.operation) + 2
        header_length = outer_length + PRIVATE_FRAGMENT.size
        verify(header_length + tag < len(record) <= PRIVATE_RECORD_BUDGET, "Private response record budget")
        magic, version, direction, sid, sequence, op_length = PRIVATE_OUTER.unpack_from(record)
        payload_length = struct.unpack_from(">H", record, outer_length - 2)[0]
        verify(magic == b"SKPR" and version == MAIN_PROTOCOL_VERSION and direction == (1 if session else 3) and
               sid == (session["sessionId"] if session else bytes(16)) and
               sequence == (session["rxSequence"] if session else 0) and sequence < MAIN_MAX_RECORDS_PER_DIRECTION and
               op_length == len(self.operation) and record[PRIVATE_OUTER.size:outer_length - 2] == self.operation and
               payload_length == len(record) - header_length and payload_length - tag <= MAX_PLAINTEXT_BYTES,
               "Private response record header")
        piece = bytes(record[header_length:])
        if session:
            piece = session["rx"].decrypt(private_nonce(session["rxIv"], sequence), piece, bytes(record[:header_length]))
            session["rxSequence"] += 1
        message_id, index, count, total, offset = PRIVATE_FRAGMENT.unpack_from(record, outer_length)
        remaining = total - offset - len(piece)
        maximum = self.maximum
        now = time.monotonic()
        verify(message_id == self.message_id and index == self.index and offset == len(self.body) and
               0 < count <= min(total, MAIN_FRAGMENTS["maxFragments"]) and (session or count == 1) and
               index < count and total <= maximum and piece and remaining >= count - index - 1 and
               ((index + 1 == count) == (remaining == 0)) and
               (self.total is None or (self.total == total and self.count == count and
                (now - self.started) * 1000 < MAIN_FRAGMENTS["messageTimeoutMs"] and
                (now - self.last) * 1000 < MAIN_FRAGMENTS["idleTimeoutMs"])), "Private response fragment order or length")
        if self.started is None:
            self.total, self.count, self.started = total, count, now
        self.body.extend(piece)
        self.index += 1
        self.last = now
        if self.index == self.count:
            completed = bytes(self.body)
            self.body.clear()
            return completed


def test_private_transport():
    path = Path(__file__).resolve().parents[2] / "protocol/steadkey-fragment-vectors.json"
    vector = json.loads(path.read_text())
    key, iv, sid = (bytes.fromhex(vector[name]) for name in ("key", "iv", "sessionId"))
    body = bytes((11 + 17 * index) & 255 for index in range(4096))

    def session():
        return {"sessionId": sid, "tx": AESGCM(key), "rx": AESGCM(key),
                "txIv": iv, "rxIv": iv, "txSequence": 0, "rxSequence": 0}

    public, = seal_private_records("device.hello", body[:2], 7)
    verify(public.hex() == vector["publicHelloRecord"], "Shared public wire vector")
    records = seal_private_records("device.info", body, 1, session())
    verify([hashlib.sha256(record).hexdigest() for record in records] == vector["maxRequestRecordSha256"],
           "Shared maximum-size request vectors")
    first, last = map(bytes.fromhex, vector["responseRecords"])
    response = PrivateResponse("device.info", 1, session())
    verify(response.open(first) is None and response.open(last) == body[:3],
           "Shared authenticated multi-record response")
    for corrupted in (bytes.fromhex(vector["responseWithWrongOffset"]), last[:-1] + bytes((last[-1] ^ 1,))):
        response = PrivateResponse("device.info", 1, session())
        verify(response.open(first) is None, "No response before all records arrive")
        try:
            response.open(corrupted)
        except (AssertionError, InvalidTag):
            verify(not response.body, "Rejected response discards pending message")
        else:
            raise AssertionError("Accepted invalid response")
    print("PASS Python transport, shared record vectors, AAD and fragmented reply")


async def expect(code, operation):
    try:
        await operation
    except StatusError as error:
        verify(error.code == code, f"Expected status 0x{code:02x}, got {error}")
    else:
        raise AssertionError(f"Expected status 0x{code:02x}")


def proof(key, data):
    return hmac.digest(key, data, "sha256")[:16]


def aes_cbc(key, data, decrypt=False):
    cipher = Cipher(algorithms.AES(key), modes.CBC(bytes(16)))
    operation = cipher.decryptor() if decrypt else cipher.encryptor()
    return operation.update(data) + operation.finalize()


class BoardButtons:
    manual = False

    def __init__(self, path, *, reset_on_open=False, quiet=False):
        verify(stat.S_ISCHR(os.stat(path).st_mode), "Expected a serial character device")
        self.port = serial.Serial(port=None, baudrate=115200, timeout=0.12, exclusive=True)
        self.port.port = path
        self.port.dtr = self.port.rts = False
        self.port.open()
        self.next_touch = 0
        self.pending_log = bytearray()
        self.quiet = quiet
        if reset_on_open:
            self._reset()

    def close(self):
        self.port.dtr = self.port.rts = False
        self.port.close()

    def read_available_log(self, limit=8192):
        waiting = getattr(self.port, "in_waiting", 0)
        return self.port.read(min(limit, waiting) if limit else waiting)

    async def press(self, duration):
        await asyncio.to_thread(self._press, duration)

    def _press(self, duration):
        self.port.dtr = True
        try:
            time.sleep(duration)
        finally:
            self.port.dtr = False

    async def wait_log(self, marker, timeout=8):
        if self.quiet:
            await asyncio.sleep(1.5)
            return
        await asyncio.to_thread(self._wait_log, marker, timeout)

    def _wait_log(self, marker, timeout):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            index = self.pending_log.find(marker)
            if index >= 0:
                del self.pending_log[:index + len(marker)]
                return
            self.pending_log.extend(self.port.read(2048))
        recent = self.pending_log[-1200:].decode(errors="replace")
        self.pending_log.clear()
        raise TimeoutError(f"Missing board signal {marker.decode()!r}. Recent UART output:\n{recent}")

    def clear_log(self):
        self.pending_log.clear()
        self.port.reset_input_buffer()

    async def pair(self):
        self.clear_log()
        await self.press(5.3)
        await self.wait_log(b"BOOT long press")

    async def open_management(self):
        await asyncio.sleep(0.45)
        self.clear_log()
        for _ in range(5):
            await self.press(0.16)
            await asyncio.sleep(0.075)
        await self.wait_log(b"Management window opened by BOOT five-click")

    async def touch(self):
        if time.monotonic() >= self.next_touch:
            await self.press(0.08)
            self.next_touch = time.monotonic() + 0.32

    async def reboot(self):
        self.clear_log()
        await asyncio.to_thread(self._reset)
        await self.wait_log(b"BLE regression identity")

    def _reset(self):
        self.port.rts = True
        try:
            time.sleep(0.12)
        finally:
            self.port.rts = False


class ManualButtons:
    """Interactive button adapter for boards without CH340 DTR/RTS or UART logs."""

    manual = True
    quiet = True

    def __init__(self, *, input_fn=input):
        self._input = input_fn

    def close(self):
        pass

    def read_available_log(self, limit=8192):
        del limit
        return b""

    def clear_log(self):
        pass

    async def wait_log(self, marker, timeout=8):
        del marker, timeout
        await asyncio.sleep(1.5)

    def _reset(self):
        pass

    async def _prompt(self, message):
        await asyncio.to_thread(self._input, f"\n[SteadKey 操作提示] {message}完成后按回车继续...")

    async def pair(self):
        await self._prompt("请长按 SteadKey 的 BOOT 键 5 秒进入蓝牙配对模式，")

    async def open_management(self):
        await self._prompt("请快速五击 SteadKey 的 BOOT 键打开管理窗口，")

    async def touch(self):
        print("\n[SteadKey 操作提示] 请短按一次 SteadKey 的 BOOT 键确认操作...", flush=True)

    async def reboot(self):
        await self._prompt("请按一次 SteadKey 的 RESET 键重启设备（若刚切出刷机模式请确认已松开 BOOT），")


def create_buttons(port=None, *, quiet=False, manual=False):
    if manual:
        return ManualButtons()
    return BoardButtons(port, quiet=quiet)


def oath_derive_key(password, oath_id):
    if isinstance(password, str):
        password = password.encode("utf-8")
    return hashlib.pbkdf2_hmac("sha1", password, oath_id, 1000, 16)


def oath_hmac_sha1(key, data):
    return hmac.digest(key, data, "sha1")


class Board:
    def __init__(self, client, buttons):
        self.client = client
        self.buttons = buttons
        self.request_id = 0
        self.relay = asyncio.Queue()
        self.fido = asyncio.Queue()
        self.relay_limit = 20
        self.fido_limit = 20
        self.management = None
        self.identity_token = None
        self.totp_view = None
        self.oath_id = None
        self.wrap_key = None
        self.pin_entry = None
        self.private_session = None

    async def connect_protocols(self):
        await self.client.start_notify(RELAY_NOTIFY, lambda _, data: self.relay.put_nowait(bytes(data)))
        ready = await self.client.read_gatt_char(RELAY_READY)
        verify(ready == b"\x01", "Authenticated relay readiness")
        await self.relay_hello()
        await self.connect_fido()

    async def connect_fido(self):
        await self.client.start_notify(FIDO_NOTIFY, lambda _, data: self.fido.put_nowait(bytes(data)))
        verify((await self.client.read_gatt_char(FIDO_VERSION))[0] & 0x20, "BLE FIDO2 revision")
        limit = int.from_bytes(await self.client.read_gatt_char(FIDO_SIZE), "big")
        self.fido_limit = min(limit, self.client.mtu_size - 3)
        verify(self.fido_limit >= 20, "Negotiated FIDO fragment size")
        await self.client.write_gatt_char(FIDO_VERSION, b"\x20", response=True)

    async def relay_hello(self):
        opened = await self.private_plain("device.hello", {})
        verify(isinstance(opened.get(1), str) and bool(opened[1]), "Relay hello supplies the macOS device name")
        verify(isinstance(opened.get(2), int) and opened[2] >= 20, "Relay hello frame size")
        verify(opened.get(3) in (0, 1, 2, 3, 4), "Relay hello Vault state")
        self.relay_limit = opened[2]
        await self.open_private_channel()

    async def private_plain(self, operation, args):
        request = {"version": MAIN_PROTOCOL_VERSION, "operation": operation, "args": args}
        raw = cbor2.dumps(request, canonical=True)
        message_id = int.from_bytes(os.urandom(4), "big") or 1
        record, = seal_private_records(operation, raw, message_id)
        receiver = PrivateResponse(operation, message_id)
        response = cbor2.loads(await asyncio.wait_for(self.exchange_relay(record, receiver), timeout=40))
        verify(response.get("version") == MAIN_PROTOCOL_VERSION and isinstance(response.get("status"), str),
               "Versioned private handshake response")
        if response["status"] != "ok":
            raise StatusError(STATUS_CODE.get(response["status"], 0x7f))
        return response.get("result")

    async def open_private_channel(self):
        import subprocess, tempfile
        private = ec.generate_private_key(ec.SECP256R1())
        client_public = private.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
        client_random = os.urandom(32)
        with tempfile.TemporaryDirectory() as td:
            priv_der, pub_der, ct_file, ss_file = (
                Path(td) / name for name in ("priv.der", "pub.der", "ct.bin", "ss.bin"))
            subprocess.check_call(["openssl", "genpkey", "-algorithm", "ML-KEM-768",
                                   "-outform", "DER", "-out", str(priv_der)], stderr=subprocess.DEVNULL)
            subprocess.check_call(["openssl", "pkey", "-in", str(priv_der), "-inform", "DER",
                                   "-pubout", "-outform", "DER", "-out", str(pub_der)], stderr=subprocess.DEVNULL)
            client_kem_public = pub_der.read_bytes()[-1184:]
            begun = await self.private_plain("handshake.begin", {
                "clientRandom": client_random, "clientPublicKey": client_public,
                "clientKemPublicKey": client_kem_public,
            })
            device_random, device_public, kem_ciphertext, session_id = (
                begun.get("deviceRandom"), begun.get("devicePublicKey"),
                begun.get("kemCiphertext"), begun.get("sessionId"))
            verify(isinstance(device_random, bytes) and len(device_random) == 32 and
                   isinstance(device_public, bytes) and len(device_public) == 65 and device_public[0] == 4 and
                   isinstance(kem_ciphertext, bytes) and len(kem_ciphertext) == 1088 and
                   isinstance(session_id, bytes) and len(session_id) == 16, "Hybrid ML-KEM-768 handshake response fields")
            ct_file.write_bytes(kem_ciphertext)
            subprocess.check_call(["openssl", "pkeyutl", "-decap", "-inkey", str(priv_der), "-keyform", "DER",
                                   "-in", str(ct_file), "-out", str(ss_file)], stderr=subprocess.DEVNULL)
            shared_kem = ss_file.read_bytes()
        peer = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), device_public)
        shared = private.exchange(ec.ECDH(), peer) + shared_kem
        prefix = b"SteadKey-Private-v2"
        transcript = (prefix + b"\0" + bytes((MAIN_PROTOCOL_VERSION, 2, 1)) + client_random + device_random +
                      client_public + device_public + hashlib.sha256(client_kem_public).digest() +
                      hashlib.sha256(kem_ciphertext).digest())
        transcript_hash = hashlib.sha256(transcript).digest()
        salt = hashlib.sha256(prefix + b"\0salt\0" + client_random + device_random).digest()

        def derive(label, length):
            info = prefix + b"\0" + label.encode("ascii") + b"\0" + transcript_hash
            return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(shared)

        sid, c2d_key, d2c_key, c2d_iv, d2c_iv = (
            derive("sid", 16), derive("key c2d", 32), derive("key d2c", 32),
            derive("iv c2d", 12), derive("iv d2c", 12))
        client_finished, device_finished = derive("finished c", 32), derive("finished d", 32)
        verify(sid == session_id, "Derived session id matches the board")
        client_proof = hmac.digest(client_finished, transcript_hash, "sha256")
        finished = await self.private_plain("handshake.finish", {"sessionId": session_id, "proof": client_proof})
        verify(finished.get("sessionId") == session_id and
               hmac.compare_digest(finished.get("proof", b""), hmac.digest(device_finished, transcript_hash, "sha256")),
               "Mutual hybrid P-256 + ML-KEM-768 handshake confirmation")
        self.private_session = {
            "sessionId": session_id, "tx": AESGCM(c2d_key), "rx": AESGCM(d2c_key),
            "txIv": c2d_iv, "rxIv": d2c_iv, "txSequence": 0, "rxSequence": 0,
        }

    async def private_command(self, operation, args):
        session = self.private_session
        if not session:
            raise RuntimeError("SteadKey private session is not established")
        request_id = int.from_bytes(os.urandom(8), "big") or 1
        plaintext = cbor2.dumps({"version": MAIN_PROTOCOL_VERSION, "requestId": request_id, "args": args}, canonical=True)
        message_id = session["txSequence"] + 1
        records = seal_private_records(operation, plaintext, message_id, session)
        receiver = PrivateResponse(operation, message_id, session)
        try:
            for record in records[:-1]:
                await self.write_relay_record(record)
            try:
                body = await asyncio.wait_for(self.exchange_relay(records[-1], receiver), timeout=40)
            except TimeoutError:
                if receiver.received:
                    raise
                body = await asyncio.wait_for(self.exchange_relay(records[-1], receiver), timeout=40)
        except Exception:
            self.private_session = None
            raise
        self.last_private_transfer = (operation, len(records), receiver.index)
        envelope = cbor2.loads(body)
        verify(envelope.get("version") == MAIN_PROTOCOL_VERSION and envelope.get("requestId") == request_id,
               "Private response request correlation")
        if envelope.get("status") != "ok":
            raise StatusError(STATUS_CODE.get(envelope["status"], 0x7f))
        return envelope.get("result")

    @staticmethod
    def private_operation(route, code, args):
        if isinstance(code, str):
            return code
        args = args or {}
        if route == "relay" and code == 0x42:
            operation = args.get(1)
            return "device.hello" if operation == 0 else MAIN_BUSINESS_OPERATION.get(operation)
        if route == "relay" and code == 0x43:
            return MAIN_PIN_SUBCOMMAND.get(args.get(2))
        if route == "relay" and code == 6 and args.get(2) == 2:
            return "pin.getAgreement"
        if route == "relay" and code == 0x40:
            return "passkey.catalog"
        if route == "relay" and code == 0x41:
            return "pin.resumeToken"
        if route == "relay" and code in (1, 2, 4, 6, 8, 0x0a):
            return "ctap.forward"
        return None

    async def write_relay_record(self, message):
        self.request_id += 1
        request_id = self.request_id
        step = self.relay_limit - MAIN_TRANSPORT_FRAME_HEADER_BYTES
        for offset in range(0, len(message), step):
            frame = struct.pack(">BIHH", 1, request_id, len(message), offset) + message[offset:offset + step]
            for retry in range(21):
                try:
                    await self.client.write_gatt_char(RELAY_WRITE, frame, response=True)
                    break
                except BleakError:
                    if retry == 20 or not self.client.is_connected:
                        raise
                    await asyncio.sleep(0.1)
        return request_id

    async def exchange_relay(self, record, receiver):
        request_id = await self.write_relay_record(record)
        result = bytearray()
        total = None
        while True:
            frame = await self.relay.get()
            verify(len(frame) >= MAIN_TRANSPORT_FRAME_HEADER_BYTES, "Relay response frame header")
            kind, ident, size, offset = struct.unpack(">BIHH", frame[:MAIN_TRANSPORT_FRAME_HEADER_BYTES])
            if ident != request_id:
                continue
            piece = frame[MAIN_TRANSPORT_FRAME_HEADER_BYTES:]
            if kind == 4:
                if piece == b"\x02":
                    await self.buttons.touch()
                continue
            verify(kind == 3 and piece and offset == len(result) and (total is None or total == size),
                   "Relay response framing")
            total = size
            result.extend(piece)
            verify(len(result) <= total <= MAX_RECORD_BYTES, "Relay response record length")
            if len(result) == total:
                message = receiver.open(result)
                if message is not None:
                    return message
                result.clear()
                total = None

    async def exchange_fido(self, message):
        initial = self.fido_limit - 3
        continuation = self.fido_limit - 1
        await self.client.write_gatt_char(FIDO_WRITE, struct.pack(">BH", 0x83, len(message)) + message[:initial], response=True)
        for index, offset in enumerate(range(initial, len(message), continuation)):
            await self.client.write_gatt_char(FIDO_WRITE, bytes([index]) + message[offset:offset + continuation], response=True)
        answer = bytearray()
        total = sequence = None
        while True:
            frame = await self.fido.get()
            if frame[0] == 0x82:
                if frame[3:] == b"\x02":
                    await self.buttons.touch()
                continue
            if frame[0] == 0xBF:
                raise RuntimeError(f"FIDO BLE transport error: {frame.hex()}")
            if total is None:
                verify(frame[0] == 0x83, "FIDO initial reply")
                total = int.from_bytes(frame[1:3], "big")
                sequence = 0
                answer.extend(frame[3:])
            else:
                verify(frame[0] == sequence, "FIDO continuation sequence")
                sequence += 1
                answer.extend(frame[1:])
            verify(len(answer) <= total <= 2048, "FIDO response length")
            if len(answer) == total:
                return bytes(answer)

    async def command(self, route, code, args=None):
        if route == "relay":
            operation = self.private_operation(route, code, args)
            if operation == "device.hello":
                return await self.private_plain(operation, {})
            if not operation:
                raise RuntimeError(f"No generated private operation for relay command {code!r}")
            if operation == "pin.getAgreement":
                args = {}
            if operation == "ctap.forward" and not isinstance(code, str):
                request = bytes([code]) + (cbor2.dumps(args, canonical=True) if args is not None else b"")
                args = {"request": request}
            result = await self.private_command(operation, args or {})
            if operation == "ctap.forward":
                verify(isinstance(result, bytes) and result, "Forwarded CTAP response bytes")
                if result[0]:
                    raise StatusError(result[0])
                if len(result) == 1:
                    return None
                payload = io.BytesIO(result[1:])
                decoded = cbor2.CBORDecoder(payload).decode()
                verify(not payload.read(1), "Forwarded CTAP response has no trailing bytes")
                return decoded
            return result
        data = bytes([code]) + (cbor2.dumps(args, canonical=True) if args is not None else b"")
        response = await asyncio.wait_for(self.exchange_fido(data), timeout=40)
        if response[0]:
            raise StatusError(response[0])
        if len(response) == 1:
            return None
        payload = io.BytesIO(response[1:])
        result = cbor2.CBORDecoder(payload).decode()
        verify(not payload.read(1), f"{route} command 0x{code:02x} has trailing CBOR data")
        return result

    async def get_info(self, route, *, cached=None):
        info = await self.command(route, 4)
        expected_keys = {1, 2, 3, 4, 5, 6, 9, 10} if route == "fido" else {1, 3, 4, 5, 6, 9, 10}
        verify(set(info) == expected_keys, f"{route} GetInfo response fields")
        options = info[4]
        expected_protocols = [2, 1] if route == "fido" else [1]
        verify(info[1] == ["FIDO_2_0", "FIDO_2_1"] and info[6] == expected_protocols, f"{route} FIDO versions")
        if route == "fido":
            verify(info[2] == ["credProtect", "hmac-secret", "hmac-secret-mc"], f"{route} GetInfo extensions")
            algs = [entry["alg"] for entry in info[10]]
            verify({-7, -8, -9, -19, -35}.issubset(algs), f"{route} GetInfo algorithms: {info[10]!r}")
        expected = {"rk": True, "up": True, "credMgmt": True}
        if route == "fido":
            if cached is None:
                cached = "clientPin" not in options
            expected["alwaysUv"] = not cached
        if not cached:
            verify(type(options.get("clientPin")) is bool, f"{route} GetInfo PIN state")
            expected["clientPin"] = options["clientPin"]
        verify(options == expected, f"{route} GetInfo preserves the legacy option set: {options!r}")
        return info

    async def agreement(self, route):
        cose = (await self.command(route, 6, {1: 1, 2: 2}))[1]
        peer = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), b"\x04" + cose[-2] + cose[-3])
        local = ec.generate_private_key(ec.SECP256R1())
        numbers = local.public_key().public_numbers()
        local_key = {1: 2, 3: -25, -1: 1, -2: numbers.x.to_bytes(32, "big"), -3: numbers.y.to_bytes(32, "big")}
        return hashlib.sha256(local.exchange(ec.ECDH(), peer)).digest(), local_key

    async def open_pin_entry(self):
        entry = await self.command("relay", 0x43, {2: 10})
        verify(isinstance(entry, dict) and set(entry) == {90, 91, 92, 93},
               "PIN entry ticket includes the session identity token")
        verify(isinstance(entry[90], bytes) and len(entry[90]) == 16 and
               isinstance(entry[93], bytes) and len(entry[93]) == 16 and
               type(entry[91]) is int and 0 < entry[91] <= 60_000 and entry[92] is False,
               "A live management window returns a fresh, unconfirmed PIN entry ticket")
        self.pin_entry, self.identity_token = entry[90], entry[93]

    async def pin(self, mode, rp=None, permissions=None, *, pin=PIN):
        if mode == 0x43 and self.pin_entry is None:
            await self.open_pin_entry()
        route = "fido" if mode == 6 else "relay"
        key, cose = await self.agreement(route)
        if mode == 0x41:
            resumed = await self.command("relay", "pin.resumeToken", {3: cose})
            return aes_cbc(key, resumed[2], decrypt=True)
        pin_hash = hashlib.sha256(pin).digest()[:16]
        args = {1: 1, 2: 9 if permissions is not None else 5, 3: cose, 6: aes_cbc(key, pin_hash)}
        if permissions is not None:
            args[9] = permissions
        if rp is not None:
            args[10] = rp
        if mode == 0x43:
            args[98] = self.pin_entry
            args[97] = self.identity_token
        result = await self.command(route, mode, args)
        if mode == 0x43:
            verify(2 not in result, "PIN alone must not issue the management token")
            await expect(0x36, self.command("relay", 0x42, {1: 1}))
            await expect(0x36, self.command("relay", 0x42, {1: 2}))
            await expect(0x30, self.command("relay", 0x43, {2: 14, 3: result[90], 97: self.identity_token}))
            self.pin_entry = None
            await self.wait_for_touch(result, None)
            result = await self.command("relay", 0x43, {2: 14, 3: result[90], 97: self.identity_token})
        if mode == 0x43:
            wrap_label = b"SteadKey management token wrap v1"
            wrap_key = hmac.digest(key, wrap_label, "sha256")
            blob = result[2]
            verify(isinstance(blob, bytes) and len(blob) == 60, "AEAD management token wire length")
            aad = wrap_label + self.private_session["sessionId"] + self.identity_token
            token = AESGCM(wrap_key).decrypt(blob[:12], blob[12:], aad)
            self.management = token
            self.totp_view = None
            self.wrap_key = hmac.digest(key, b"SteadKey backup transport v1", "sha256")
        else:
            token = aes_cbc(key, result[2], decrypt=True)
        return token

    async def set_or_change_pin(self, new_pin=PIN, *, old_pin=None, management=False):
        change = old_pin is not None
        route = "fido" if change and not management else "relay"
        key, cose = await self.agreement(route)
        encrypted = aes_cbc(key, new_pin.ljust(64, b"\x00"))
        args = {1: 1, 2: 4 if change else 3, 3: cose, 5: encrypted}
        old = aes_cbc(key, hashlib.sha256(old_pin).digest()[:16]) if change else b""
        args[4] = proof(key, encrypted + old)
        if change:
            args[6] = old
        if management:
            args[99] = self.management
            args[97] = self.identity_token
            return await self.confirm_operation(0x43, args)
        if not change:
            entry = await self.command("relay", 0x43, {2: 10})
            self.pin_entry, self.identity_token = entry[90], entry[93]
            args[98] = self.pin_entry
            args[97] = self.identity_token
        await self.command(route, 6 if route == "fido" else 0x43, args)

    async def wait_for_touch(self, challenge, token):
        args = {2: 11, 3: challenge[90]}
        if self.identity_token is not None:
            args[97] = self.identity_token
        if token is not None:
            args[99] = token
        verify(0 < challenge[91] <= 90_000 and not challenge[92], "Board starts a bounded confirmation")
        manual = getattr(self.buttons, "manual", False)
        if manual:
            await self.buttons.touch()
        attempts = 120 if manual else 5
        for _ in range(attempts):
            if not manual:
                await self.buttons.touch()
            await asyncio.sleep(0.25 if manual else 0.2)
            state = await self.command("relay", 0x43, args)
            verify(set(state) == {90, 91, 92} and state[90] == challenge[90],
                   "Confirmation polling returns only the original request ID, time and button state")
            verify(0 < state[91] <= challenge[91], "Board keeps the original deadline")
            if state[92]:
                return
        raise AssertionError("Physical short press did not confirm the request")

    async def finish_confirmation(self, operation, approved_args, challenge, *, verify_consumed=True):
        verify(set(challenge) == {90, 91, 92}, "Initial approval response contains only confirmation fields")
        proceed = {"confirmationId": challenge[90], "identityToken": self.identity_token,
                   "managementToken": self.management, "approvedOperation": operation,
                   "approvedArgs": approved_args}
        await expect(0x30, self.command("relay", "pin.confirm.continue", proceed))
        await self.wait_for_touch(challenge, self.management)
        result = await self.command("relay", "pin.confirm.continue", proceed)
        if verify_consumed:
            await expect(0xe2, self.command("relay", "pin.confirm.continue", proceed))
        return result

    async def confirm_operation(self, command, args):
        approved_args = dict(args)
        if self.identity_token is not None:
            approved_args[97] = self.identity_token
        operation = self.private_operation("relay", command, approved_args)
        challenge = await self.command("relay", operation, approved_args)
        return await self.finish_confirmation(operation, approved_args, challenge, verify_consumed=command != 0x43)

    async def open_totp_view(self, oath_password=None):
        opened = await self.command("relay", 0x42, {1: 31, 97: self.identity_token, 99: self.management})
        verify(isinstance(opened, dict) and isinstance(opened.get(2), bytes) and len(opened[2]) == 8 and
               isinstance(opened.get(3), bool), "TOTP view open returns oathId and password flag")
        self.oath_id = opened[2]
        if not opened[3]:
            verify(isinstance(opened.get(1), bytes) and len(opened[1]) == 16 and 4 not in opened,
                   "Unlocked TOTP view returns 16-byte grant")
            self.totp_view = opened[1]
            return opened
        verify(isinstance(opened.get(4), bytes) and len(opened[4]) == 8 and 1 not in opened,
               "Password-protected TOTP view returns 8-byte challenge without grant")
        if oath_password is None:
            raise RuntimeError("TOTP view is protected by an access password")
        key = oath_derive_key(oath_password, self.oath_id)
        client_challenge = os.urandom(8)
        proof_bytes = oath_hmac_sha1(key, opened[4])
        expected_server = oath_hmac_sha1(key, client_challenge)
        unlocked = await self.command("relay", 0x42, {
            1: 31, 2: proof_bytes, 3: client_challenge, 97: self.identity_token, 99: self.management,
        })
        verify(isinstance(unlocked, dict) and unlocked.get(3) is True and
               isinstance(unlocked.get(5), bytes) and len(unlocked[5]) == 20 and
               hmac.compare_digest(unlocked[5], expected_server),
               "TOTP mutual HMAC-SHA1 verification")
        verify(isinstance(unlocked.get(1), bytes) and len(unlocked[1]) == 16, "Unlocked TOTP page grant")
        self.totp_view = unlocked[1]
        return unlocked

    async def set_totp_access(self, password=None):
        if self.totp_view is None:
            await self.open_totp_view()
        if password is None:
            return await self.management_call(35, {98: self.totp_view})
        verify(isinstance(self.oath_id, bytes) and len(self.oath_id) == 8, "OATH ID required before setting password")
        key = oath_derive_key(password, self.oath_id)
        challenge = os.urandom(8)
        proof_bytes = oath_hmac_sha1(key, challenge)
        return await self.management_call(35, {98: self.totp_view, 2: key, 3: challenge, 4: proof_bytes})

    async def management_call(self, op, args=None):
        request = {1: op, 97: self.identity_token, 99: self.management, **(args or {})}
        if op in (4, 18):
            if self.totp_view is None:
                await self.open_totp_view()
            request[98] = self.totp_view
        if op in (10, 12):
            return await self.confirm_operation(0x42, request)
        result = await self.command("relay", 0x42, request)
        if op == 4 and isinstance(result, dict) and set(result) == {90, 91, 92}:
            return await self.finish_confirmation("totp.read", request, result)
        return result

    async def reset_call(self, operation, args=None):
        return await self.command("relay", f"device.reset.{operation}", {
            97: self.identity_token, 99: self.management, **(args or {}),
        })

    @asynccontextmanager
    async def clear_and_reopen(self, pin=PIN):
        challenge = await self.reset_call("challenge", {2: 1})
        verify(challenge[1] == 1 and len(challenge[2]) == 16 and
               len(challenge[3]) == 4 and challenge[3].isascii() and challenge[3].isdecimal(),
               "Clear data challenge returns four ASCII digits")
        self.buttons.clear_log()
        wait = await self.reset_call("submit", {2: 1, 3: challenge[2], 4: challenge[3]})
        verify(0 < wait[1] <= 30_000, "Physical confirmation window")
        await self.buttons.touch()
        async with asyncio.timeout(24):
            while True:
                try:
                    status = await self.reset_call("status")
                except (StatusError, BleakError, asyncio.TimeoutError) as error:
                    if isinstance(error, StatusError) and error.code != 0x36:
                        raise
                    break
                if status[1] == 2 and status[2] == challenge[2]:
                    verify(status[3] == 1 and status[4] == 100 and status[5], "Clear data committed and reboot scheduled")
                    break
                await asyncio.sleep(0.15)
        if self.client.is_connected:
            await self.client.disconnect()
        await self.buttons.wait_log(b"BLE host synchronized")
        await self.buttons.open_management()
        # CoreBluetooth stores notification callbacks on the client's
        # delegate. A fresh client attaches to the existing paired identity
        # with a fresh delegate after the device restarts.
        peer = await discover_existing_peer(getattr(self.client, "name", None) or NAME, self.client.address)
        async with BleakClient(peer, timeout=20) as client:
            board = Board(client, self.buttons)
            await board.connect_protocols()
            verify((await board.get_info("relay"))[4].get("clientPin") is False,
                   "Clear user data must remove the PIN before reprovisioning")
            await board.set_or_change_pin(pin)
            await board.pin(0x43, pin=pin)
            status = await board.reset_call("status")
            verify(status[1] == 2 and status[2] == challenge[2] and not status[5], "Reset receipt survives reboot")
            yield board

    async def expect_closed_totp_view(self):
        await expect(0xe6, self.command("relay", 0x42, {1: 18, 2: TIME, 3: 0, 97: self.identity_token, 99: self.management}))
        await expect(0xe6, self.command("relay", 0x42, {1: 4, 2: 0, 3: TIME, 97: self.identity_token, 99: self.management}))

    async def close_totp_view(self):
        if self.totp_view is None:
            return
        previous, self.totp_view = self.totp_view, None
        await self.command("relay", 0x42, {1: 32, 97: self.identity_token, 98: previous, 99: self.management})
        await expect(0xe6, self.command("relay", 0x42, {1: 18, 2: TIME, 3: 0, 97: self.identity_token, 98: previous, 99: self.management}))

    async def credential_management(self, token, op, params=None):
        args = {1: op}
        if op not in (3, 5):
            if params is not None:
                args[2] = params
            args[3] = 1
            args[4] = proof(token, bytes([op]) + (cbor2.dumps(params, canonical=True) if params is not None else b""))
        return await self.command("fido", 0x0A, args)

    async def register(self, token, rp, user, route="fido", discoverable=True, exclude=()):
        challenge = os.urandom(32)
        request = {1: challenge, 2: {"id": rp}, 3: {"id": user, "name": USER_NAME},
                   4: [{"alg": -7, "type": "public-key"}], 5: [{"id": item, "type": "public-key"} for item in exclude],
                   7: {"rk": discoverable}, 8: proof(token, challenge), 9: 1}
        response = await self.command(route, 1, request)
        data = response[2]
        verify(response[1] == "none" and data[:32] == hashlib.sha256(rp.encode()).digest(), "Registration RP binding")
        verify(data[32] & 0x5D == 0x5D and data[53:55] == b"\x00\x20", "Registration flags and credential ID length")
        return data[55:87], cbor2.loads(data[87:])

    async def assertion(self, token, rp, credential=None, route="fido"):
        challenge = os.urandom(32)
        args = {1: rp, 2: challenge, 6: proof(token, challenge), 7: 1}
        if credential is not None:
            args[3] = [{"id": credential, "type": "public-key"}]
        return await self.command(route, 2, args), challenge

    async def catalog(self, token, rp=None, revision=0):
        cursor = 0
        records = []
        while True:
            digest = hashlib.sha256(rp.encode()).digest() if rp else bytes(32)
            signed = struct.pack(">BBHI", 0x40, bool(rp), cursor, revision) + digest
            args = {2: cursor, 3: proof(token, signed), 4: revision}
            if rp:
                args[1] = rp
            page = await self.command("relay", 0x40, args)
            verify(cursor < page[2] <= page[3], "Catalog cursor progression")
            records.extend(page[1])
            cursor, revision = page[2], page[4]
            if cursor == page[3]:
                return records, revision

    async def pages(self, op, capacity=None):
        # The inventory cursor, not an estimated capacity, terminates listing.
        del capacity
        cursor = 0
        records = []
        while True:
            args = {2: cursor} if op == 17 else {2: TIME, 3: cursor}
            page = await self.management_call(op, args)
            verify(cursor <= page[2] <= page[3] and
                   (cursor < page[2] or page[2] == page[3]), "Web page cursor progression")
            records.extend(page[1])
            if op == 18:
                for item in page[1]:
                    if item.get(9):
                        verify(2 not in item and 8 not in item, "Touch-protected TOTP list entry hides code and expiry")
                    else:
                        verify(2 in item and 8 in item, "Approved TOTP page contains codes and expiry")
            cursor = page[2]
            if cursor == page[3]:
                break
        return records

    def wrap(self, operation, key, header):
        nonce = os.urandom(12)
        return nonce + AESGCM(self.wrap_key).encrypt(nonce, key, bytes([operation]) + header)

    async def start_restore(self, header, tag, key):
        await self.management_call(12, {2: self.wrap(12, key, header), 3: header, 4: tag})

    async def export_vault(self, limit):
        salt = os.urandom(16)
        key = hashlib.pbkdf2_hmac("sha256", PASSWORD, salt, 600_000)
        start = await self.management_call(10, {2: self.wrap(10, key, salt), 3: salt})
        header, tag = start[1], start[2]
        verify(len(header) == 37 and header[:9] == b"STEADKEY\x0a" and header[9:25] == salt, "Portable backup header")
        verify(backup_cipher(header, key, 0, tag, decrypt=True) == b"", "Header authentication")
        frames = []
        for index in range(1, limit + 2):
            reply = await self.management_call(11, {2: index})
            verify(1 in reply and 3 not in reply, "Fixture backup must not omit unreadable entries")
            frame = reply[1]
            if not backup_cipher(header, key, index, frame, decrypt=True):
                verify(reply.get(2) == 0, "Backup footer reports no omissions")
                backup_entries(header, key, frames)
                return header, tag, key, frames, frame
            frames.append(frame)
        raise AssertionError("Missing backup terminator")


EMPTY_LARGE_BLOB = b"\x80" + hashlib.sha256(b"\x80").digest()[:16]


def make_large_blob_array(size=96):
    body = cbor2.dumps([{1: os.urandom(size), 2: os.urandom(12), 3: size - 16}])
    return body + hashlib.sha256(body).digest()[:16]


def _read_large_blob(ctap):
    data = bytearray()
    while True:
        chunk = ctap.send_cbor(0x0C, {1: 256, 3: len(data)})[1]
        verify(isinstance(chunk, bytes) and len(chunk) <= 256 and len(data) + len(chunk) <= 1024,
               "Bounded largeBlobs read")
        data.extend(chunk)
        if len(chunk) < 256:
            return bytes(data)


def _usb_large_blob(serial_number, ble_key, data=None):
    from fido2.ctap2 import Ctap2
    from fido2.ctap2.pin import ClientPin, PinProtocolV2
    from fido2.hid import list_descriptors, open_device
    from steadkey_usb_fido_regression import STEADKEY_AAGUID

    tools_dir = str(Path(__file__).resolve().parents[1])
    if tools_dir not in sys.path:
        sys.path.insert(0, tools_dir)
    from steadkey_shared.usb_identity import load_usb_identity

    identity = load_usb_identity()
    descriptors = [d for d in list_descriptors()
                   if d.vid == identity.vid and d.pid in identity.ccid_product_ids and d.serial_number == serial_number]
    verify(len(descriptors) == 1, f"Expected one USB SteadKey with serial {serial_number}")
    dev = open_device(descriptors[0].path)
    try:
        ctap = Ctap2(dev)
        verify(bytes(ctap.info.aaguid) == STEADKEY_AAGUID, "USB fixture must be SteadKey")
        # Both transports share the current CTAP PIN agreement key. Check it
        # before attempting a PIN and keep this handle through readback.
        verify(ctap.client_pin(2, 2)[1] == ble_key, "USB and BLE must select the same SteadKey")
        current = _read_large_blob(ctap)
        if data is None:
            return current
        verify(current == EMPTY_LARGE_BLOB, "Refusing to overwrite nonempty largeBlobs array")
        protocol = PinProtocolV2()
        token = ClientPin(ctap, protocol).get_pin_token(PIN.decode(), ClientPin.PERMISSION.LARGE_BLOB_WRITE)
        chunk_size = 64
        for offset in range(0, len(data), chunk_size):
            chunk = data[offset:offset + chunk_size]
            transcript = b"\xff" * 32 + b"\x0c\x00" + struct.pack("<I", offset) + hashlib.sha256(chunk).digest()
            args = {2: chunk, 3: offset, 5: protocol.authenticate(token, transcript), 6: 2}
            if offset == 0:
                args[4] = len(data)
            ctap.send_cbor(0x0C, args)
        verify(_read_large_blob(ctap) == data, "Written largeBlobs array reads back over USB before backup")
        return data
    finally:
        dev.close()


async def usb_large_blob(board, serial_number, *, provision=False):
    if serial_number is None:
        return None
    key = (await board.command("fido", 6, {1: 2, 2: 2}))[1]
    verify(key.get(1) == 2 and key.get(3) == -25 and key.get(-1) == 1 and
           all(isinstance(key.get(i), bytes) and len(key[i]) == 32 for i in (-2, -3)),
           "Expected BLE P-256 PIN agreement key")
    return await asyncio.to_thread(_usb_large_blob, serial_number, key, make_large_blob_array() if provision else None)



def backup_entries(header, key, frames):
    """Return independently decoded logical entries as (kind, fields, last frame)."""
    active = None
    entries = []
    identities = set()
    for index, frame in enumerate(frames, 1):
        plain = backup_cipher(header, key, index, frame, decrypt=True)
        verify(len(plain) > 3, "Backup frame contains a kind, fragment flags and payload")
        kind, flags, reserved = plain[:3]
        verify(1 <= kind <= 7 and flags <= 3 and reserved == 0, "Portable entry kind and flags")
        if flags & 1:
            verify(active is None, "Previous portable entry has no end fragment")
            active, payload = kind, bytearray()
        verify(active == kind, "Portable entry continuation without a matching start")
        payload.extend(plain[3:])
        if flags & 2:
            if kind == 7:
                verify(17 < len(payload) <= 1024 and hashlib.sha256(payload[:-16]).digest()[:16] == payload[-16:],
                       "Portable large blob array has a valid integrity check")
                verify((kind, None) not in identities, "Duplicate large blob array")
                identities.add((kind, None))
                entries.append((kind, bytes(payload), index))
                active = None
                continue
            stream = io.BytesIO(payload)
            fields = cbor2.CBORDecoder(stream).decode()
            sizes = {1: 8, 2: 9, 3: 3, 4: 2, 5: 2, 6: 2}
            verify(isinstance(fields, list) and len(fields) == sizes[kind] and not stream.read(1),
                   "Portable entry is one logical record")
            original_id = fields[0]
            id_length = {1: 32, 2: 15}.get(kind, 16)
            verify(isinstance(original_id, bytes) and len(original_id) == id_length and
                   (id_length != 16 or original_id[-1] == 0),
                   "Portable entry retains the logical ID")
            identity = (kind, original_id)
            verify(identity not in identities, "Portable archive contains a duplicate logical ID")
            identities.add(identity)
            entries.append((kind, fields, index))
            active = None
    verify(active is None, "Backup terminator interrupted a logical entry")
    return entries


def backup_cipher(header, key, sequence, data, *, decrypt=False):
    index = struct.pack(">I", sequence)
    nonce = header[25:33] + bytes(a ^ b for a, b in zip(header[33:37], index))
    cipher = AESGCM(key)
    return (cipher.decrypt if decrypt else cipher.encrypt)(nonce, data, header + index)


def check_signature(rp, credential, cose, response, challenge, flags=(0x1D,)):
    verify(response[1]["id"] == credential, "Assertion credential")
    data = response[2]
    verify(data[:32] == hashlib.sha256(rp.encode()).digest(), "Assertion RP binding")
    verify((data[32] & 0x1D) in flags and data[33:37] == bytes(4), "Assertion flags and zero signature count")
    public_key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), b"\x04" + cose[-2] + cose[-3])
    public_key.verify(response[3], data + challenge, ec.ECDSA(hashes.SHA256()))


async def check_windows_preflight_and_touch(board, rp, credential, public_key, *, pin=PIN, expiry=None):
    """Exercise the standard FIDO BLE wire flow, not the Windows OS itself."""
    legacy_token = await board.pin(6, pin=pin)
    verify((await board.credential_management(legacy_token, 1))[1] >= 1,
           "Legacy getPinToken can manage credentials")
    await board.get_info("fido", cached=True)
    challenge = os.urandom(32)
    args = {1: rp, 2: challenge, 3: [{"id": credential, "type": "public-key"}]}
    probe = await board.command("fido", 2, {**args, 5: {"up": False}})
    verify(probe[1]["id"] == credential and
           probe[2] == hashlib.sha256(rp.encode()).digest() + bytes(5) and
           probe[3] == bytes.fromhex("3006020100020100"),
           "Windows preflight returns the same ID without presence, verification, count, or a valid signature")
    args[2] = os.urandom(32)
    response = await board.command("fido", 2, args)
    check_signature(rp, credential, public_key, response, args[2], flags=(0x19,))
    if expiry is not None:
        await asyncio.sleep(expiry)
        await board.get_info("fido", cached=False)
        args[2] = os.urandom(32)
        await expect(0x36, board.command("fido", 2, args))
    print("PASS Windows-style standard BLE: legacy PIN, preflight, signed UP-only assertion"
          + (" and expiry" if expiry is not None else ""), flush=True)


async def check_windows_pin_cache(board, credential, public_key):
    previous = (await board.management_call(1))[17]
    await board.management_call(23, {2: 5})
    try:
        await board.get_info("relay")
        await check_windows_preflight_and_touch(board, TEST_RP, credential, public_key, expiry=5.1)
    finally:
        await board.management_call(23, {2: previous})


async def exercise_totp_suite(board, totp_cap, *, test_access_password=True):
    await board.expect_closed_totp_view()
    await board.open_totp_view()
    run_id = os.urandom(4).hex()
    issuer = "SteadKey Regression"
    plain_label = f"SteadKey TOTP {run_id}"
    edited_label = f"SteadKey Edited {run_id}"
    touch_label = f"SteadKey Touch {run_id}"
    plain_id = touch_id = None
    temp_password = f"steadkey-oath-{run_id}"
    password_active = False

    async def records():
        return {row[1]: row for row in await board.pages(18, totp_cap) if row.get(6) == issuer}

    async def save(label, algorithm, *, seed=None, record_id=None, touch=None):
        args = {2: label, 4: algorithm, 5: 8, 6: 30, 8: issuer, 98: board.totp_view}
        args[3 if record_id is None else 7] = seed if record_id is None else record_id
        if touch is not None:
            args[9] = touch
        reply = await board.management_call(5, args)
        return reply[7]

    try:
        baseline = await records()
        verify(not {plain_label, edited_label, touch_label}.intersection(baseline),
               "The randomly named TOTP test accounts must not already exist")
        plain_id = await save(plain_label, 0, seed=b"12345678901234567890", touch=False)
        plain_row = (await records())[plain_label]
        verify(plain_row[7] == plain_id and plain_row[2] == "94287082" and plain_row.get(9) is False,
               "TOTP list returns the created account's ID and RFC 6238 code")
        shown = await board.management_call(4, {2: plain_id, 3: TIME})
        verify(shown[2] == "94287082" and shown[7] == plain_id and shown.get(9) is False, "TOTP direct read")

        plain_id = await save(edited_label, 0, record_id=plain_id)
        rows = await records()
        verify(plain_label not in rows and rows[edited_label][7] == plain_id,
               "TOTP rename removes the old name and returns the addressable ID")
        verify((await board.management_call(4, {2: plain_id, 3: TIME}))[2] == "94287082",
               "TOTP edit retains seed")

        touch_id = await save(touch_label, 1, seed=b"12345678901234567890123456789012", touch=True)
        touch_row = (await records())[touch_label]
        verify(touch_row[7] == touch_id and touch_row.get(9) is True and 2 not in touch_row and 8 not in touch_row,
               "Touch-protected TOTP list entry hides code and expiry")
        touch_read = await board.management_call(4, {2: touch_id, 3: TIME})
        verify(touch_read[2] == "46119246" and touch_read.get(9) is True,
               "Touch-protected TOTP read confirms physically and verifies SHA-256 code")

        if test_access_password:
            await board.set_totp_access(temp_password)
            password_active = True
            await board.close_totp_view()
            await board.expect_closed_totp_view()
            await expect(0x31, board.open_totp_view("wrong-oath-password"))
            await board.open_totp_view(temp_password)
            verify((await board.management_call(4, {2: plain_id, 3: TIME}))[2] == "94287082",
                   "Password-unlocked TOTP read succeeds")
            await board.set_totp_access(None)
            password_active = False
            await board.close_totp_view()
            reopened = await board.open_totp_view()
            verify(reopened[3] is False, "Cleared TOTP password must stay removed across reopen")

        for record_id in (plain_id, touch_id):
            await board.management_call(6, {2: record_id, 98: board.totp_view})
            await expect(0x2E, board.management_call(4, {2: record_id, 3: TIME}))
        plain_id = touch_id = None
        verify(not {plain_label, edited_label, touch_label}.intersection(await records()),
               "Deleted test accounts are absent from the TOTP list")
    finally:
        try:
            if password_active:
                if board.totp_view is None:
                    await board.open_totp_view(temp_password)
                await board.set_totp_access(None)
                await board.close_totp_view()
                await board.open_totp_view()
            for record_id in (plain_id, touch_id):
                if record_id is not None:
                    try:
                        await board.management_call(6, {2: record_id, 98: board.totp_view})
                    except StatusError as error:
                        if error.code != 0x2E:
                            raise
        finally:
            await board.close_totp_view()


async def exercise_passkey_management(board, passkey_cap, *, pin=PIN):
    rp = f"steadkey-mgmt-{os.urandom(6).hex()}.example"
    token = await board.pin(6, rp, 3, pin=pin)
    cred_id, _ = await board.register(token, rp, os.urandom(16))
    try:
        rows = await board.pages(17, passkey_cap)
        [ordinal] = [index for index, entry in enumerate(rows) if entry.get(1) == cred_id]
        row = rows[ordinal]
        verify(row[5] == rp, "passkey.list includes newly registered passkey")
        detail = await board.management_call(3, {2: ordinal})
        verify(detail[1] == cred_id and detail[5] == rp, "passkey.read matches credential")
    finally:
        await board.management_call(24, {2: cred_id})
        verify(not any(row.get(1) == cred_id for row in await board.pages(17, passkey_cap)),
               "Deleted full credential ID disappears from Web management")


async def exercise_shortcuts(board, full):
    slots = (0, 1, 2, 12) if full else (1, 2)
    for slot in slots:
        await board.management_call(9, {2: slot, 3: "regression shortcut"})
    await expect(2, board.management_call(9, {2: 3, 3: "out of range"}))
    return slots


async def run_matrix(board, full, resume_passkeys, usb_serial=None):
    standard = await board.get_info("fido")
    relay = await board.get_info("relay")
    if "clientPin" in standard[4]:
        verify(standard[4]["clientPin"] == relay[4]["clientPin"], "GetInfo PIN state agrees across transports")
    if not relay[4]["clientPin"]:
        await board.set_or_change_pin()
    if board.management is None:
        await board.pin(0x43)
    status = await board.management_call(20)
    passkey_cap, totp_cap, shortcut_cap = status[23], status[24], status[25]
    verify(passkey_cap > 0 and totp_cap is None and shortcut_cap == 4,
           f"Vault version and capacity: {(status.get(22), passkey_cap, totp_cap, shortcut_cap)!r}")
    verify(not any(status[key] for key in (19, 20)), "The TOTP and shortcut areas must be blank")
    print(f"BLE, encrypted management relay, CTAP GetInfo and PIN passed (limits {passkey_cap}/{totp_cap})", flush=True)

    passkey_count = min(20 if full else 6, passkey_cap)
    totp_count = 20 if full else 6
    if resume_passkeys:
        start = status[18]
        verify(2 <= start <= passkey_count, "Expected the existing passkey dataset from an interrupted run")
        cm = await board.pin(6, permissions=4)
        resume_meta = await board.credential_management(cm, 1)
        verify(resume_meta[1] == start and resume_meta[2] >= 0, "Resume metadata")
        current = await board.credential_management(cm, 4, {1: hashlib.sha256(TEST_RP.encode()).digest()})
        replacement, key = current[7]["id"], current[8]
        current_mac = await board.credential_management(cm, 4, {1: hashlib.sha256(LONG_RP.encode()).digest()})
        verify(current_mac[9] == start - 1, "Resume dataset size")
        resumed = [current_mac] + [await board.credential_management(cm, 5) for _ in range(start - 2)]
        [mac_row] = [entry for entry in resumed if entry[6]["id"] == b"mac-account"]
        mac_credential, mac_key = mac_row[7]["id"], mac_row[8]
        token = await board.pin(6, TEST_RP, 3)
        assertion, challenge = await board.assertion(token, TEST_RP, replacement)
        check_signature(TEST_RP, replacement, key, assertion, challenge, flags=(0x0D, 0x1D))
        print(f"Resuming at {start} stored passkeys after verifying the existing ES256 key", flush=True)
    else:
        verify(status[18] == 0, "Test requires a blank passkey vault unless resuming")
        start = 2
        token = await board.pin(6, TEST_RP, 3)
        first, key = await board.register(token, TEST_RP, b"first")
        await expect(0x19, board.register(token, TEST_RP, b"first", exclude=(first,)))
        assertion, challenge = await board.assertion(token, TEST_RP, first)
        check_signature(TEST_RP, first, key, assertion, challenge)
        await expect(0x33, board.assertion(token, LONG_RP, first))
        replacement, key = await board.register(token, TEST_RP, b"first")
        verify(first != replacement, "Replacement gets a new credential ID")
        await expect(0x2E, board.assertion(token, TEST_RP, first))
        assertion, challenge = await board.assertion(token, TEST_RP, replacement)
        check_signature(TEST_RP, replacement, key, assertion, challenge)
        print("WebAuthn registration, exclude list, RP scope, replacement and ES256 verification passed", flush=True)
        await check_windows_pin_cache(board, replacement, key)

        await board.pin(6)
        mac_token = await board.pin(0x41)
        mac_credential, mac_key = await board.register(mac_token, LONG_RP, b"mac-account", route="relay")
        assertion, challenge = await board.assertion(mac_token, LONG_RP, mac_credential, route="relay")
        check_signature(LONG_RP, mac_credential, mac_key, assertion, challenge)

    token_due = 0
    for index in range(start, passkey_count):
        if time.monotonic() >= token_due:
            token = await board.pin(6, LONG_RP, 3)
            token_due = time.monotonic() + 15
        try:
            await board.register(token, LONG_RP, struct.pack(">I", index))
        except StatusError as error:
            if error.code != 0x36:
                raise
            token = await board.pin(6, LONG_RP, 3)
            token_due = time.monotonic() + 15
            await board.register(token, LONG_RP, struct.pack(">I", index))
        if index % 128 == 127:
            print(f"Stored {index + 1} passkeys", flush=True)

    token = await board.pin(6, LONG_RP, 3)
    assertion, _ = await board.assertion(token, LONG_RP)
    verify(assertion[5] == passkey_count - 1, "Discoverable assertion count")
    verify(5 not in await board.command("fido", 8), "GetNextAssertion omits the total")
    cm = await board.pin(6, permissions=4)
    inventory = await board.credential_management(cm, 1)
    verify(inventory[1] == passkey_count and isinstance(inventory[2], int) and inventory[2] >= 0,
           "Credential metadata reports exact count and a nonnegative shared-space estimate")
    first_rp = await board.credential_management(cm, 2)
    second_rp = await board.credential_management(cm, 3)
    verify(first_rp[5] == 2 and {first_rp[3]["id"], second_rp[3]["id"]} == {TEST_RP, LONG_RP},
           "The RP enumeration includes both expected RPs without assuming order")
    rp_hash = hashlib.sha256(LONG_RP.encode()).digest()
    credentials = await board.credential_management(cm, 4, {1: rp_hash})
    verify(credentials[9] == passkey_count - 1, "Standard enumerateCredentialsBegin count")
    continued = [await board.credential_management(cm, 5) for _ in range(passkey_count - 2)]
    verify(all(9 not in response for response in continued), "Standard continuation omits the count")
    listed = {entry[7]["id"]: entry[8] for entry in [credentials, *continued]}
    verify(len(listed) == passkey_count - 1 and listed.get(mac_credential) == mac_key,
           "Credential Management enumeration preserves identity and public key")
    await board.credential_management(cm, 7, {2: {"id": mac_credential, "type": "public-key"}, 3: {"id": b"mac-account", "name": "Updated"}})
    mac_token = await board.pin(0x41)
    records, revision = await board.catalog(mac_token)
    verify(len(records) == passkey_count and [row[2] for row in records if row[0] == mac_credential] == ["Updated"],
           "Mac whole-board catalog shows the renamed credential by its ID")
    mac_token = await board.pin(0x41)
    verify((await board.catalog(mac_token, revision=revision))[0] == [], "Mac unchanged catalog revision")
    verify(len((await board.catalog(mac_token, rp=LONG_RP))[0]) == passkey_count - 1, "Mac RP pages")
    passkey_rows = await board.pages(17, passkey_cap)
    verify(len(passkey_rows) == passkey_count, "Web long-record pagination")
    [replacement_ordinal] = [index for index, entry in enumerate(passkey_rows) if entry.get(1) == replacement]
    passkey_detail = await board.management_call(3, {2: replacement_ordinal})
    verify(passkey_detail[1] == replacement and passkey_detail[5] == TEST_RP, "Web passkey.read detail")
    print("CTAP credential management, native discoverability, Mac catalog and Web pagination passed", flush=True)

    await exercise_totp_suite(board, totp_cap, test_access_password=True)
    algorithms_by_index = ((b"12345678901234567890", "94287082"),
                           (b"12345678901234567890123456789012", "46119246"),
                           (b"1234567890123456789012345678901234567890123456789012345678901234", "90693936"))
    totp_ids = []
    for index in range(totp_count):
        algorithm = index % 3
        seed, code = algorithms_by_index[algorithm]
        label = f"{index}:" + "界" * 18
        saved = await board.management_call(5, {2: label, 3: seed, 4: algorithm, 5: 8, 6: 30, 8: "SteadKey"})
        totp_ids.append(saved[7])
        if index < 3:
            shown = await board.management_call(4, {2: saved[7], 3: TIME})
            verify(shown[2] == code and shown[7] == saved[7], f"RFC 6238 vector {algorithm}")
    edited = await board.management_call(5, {2: "Edited", 4: 0, 5: 8, 6: 30, 7: totp_ids[0]})
    first_totp_id = edited[7]
    verify((await board.management_call(4, {2: first_totp_id, 3: TIME}))[2] == "94287082", "TOTP edit retains the seed")
    verify(len(await board.pages(18, totp_cap)) == totp_count, "Web TOTP pagination")
    await board.close_totp_view()

    slots = await exercise_shortcuts(board, full)
    before = await board.management_call(20)
    print(f"Vault at capacity under test: {before[18]} passkeys, {before[19]} TOTP, minimum heap {before[15]} KiB", flush=True)
    expected_blob = await usb_large_blob(board, usb_serial, provision=True)
    header, tag, backup_key, frames, footer = await board.export_vault(passkey_count + totp_count + 13)
    archived = backup_entries(header, backup_key, frames)
    expected_entries = passkey_count + totp_count + len(slots) + (1 if expected_blob else 0)
    verify(len(archived) == expected_entries and
           (not expected_blob or [payload for kind, payload, _ in archived if kind == 7] == [expected_blob]),
           "Complete portable backup contains every fixture record and largeBlobs array exactly once")
    actual_size = 52 + sum(len(x) + 2 for x in [*frames, footer])
    await expect(STATUS_CODE["restoreTargetNotEmpty"], board.start_restore(header, tag, backup_key))
    preserved = await board.management_call(20)
    verify(all(preserved[key] == before[key] for key in (18, 19, 20)), "Nonempty restore refusal preserves the active Vault")
    async with board.clear_and_reopen() as board:
        if usb_serial:
            verify(await usb_large_blob(board, usb_serial) == EMPTY_LARGE_BLOB,
                   "Cleared board has empty largeBlobs array")
        await expect(0x33, board.start_restore(header, tag, os.urandom(32)))
        await board.start_restore(header, tag, backup_key)
        tampered = frames[0][:-1] + bytes([frames[0][-1] ^ 1])
        await expect(0x33, board.management_call(13, {2: 1, 3: tampered}))
        verify((await board.management_call(20))[18] == 0, "Invalid first frame commits no credential")

        await board.start_restore(header, tag, backup_key)
        for sequence, frame in enumerate(frames, 1):
            await board.management_call(13, {2: sequence, 3: frame})
            if sequence % 256 == 0:
                print(f"Accepted {sequence} authenticated backup frames", flush=True)
        await board.management_call(14, {2: len(frames) + 1, 3: footer})
        if usb_serial:
            verify(await usb_large_blob(board, usb_serial) == expected_blob,
                   "Restored largeBlobs array matches backup")
        verify((await board.management_call(4, {2: first_totp_id, 3: TIME}))[2] == "94287082", "Restored original TOTP ID and seed")
        for slot in slots:
            verify((await board.management_call(8, {2: slot}))[1] == "regression shortcut",
                   f"Restored shortcut binding {slot}")
        print(f"Password backup, independent AES-GCM verification, full restore and tamper rejection passed ({actual_size:,} bytes)", flush=True)

        await board.pin(6, TEST_RP, 3)
        await board.set_or_change_pin(ROTATED_PIN, old_pin=PIN)
        await board.set_or_change_pin(PIN, old_pin=ROTATED_PIN)
        await expect(0xe2, board.command("relay", 0x43, {2: 10}))
        token = await board.pin(6, TEST_RP, 3)
        assertion, challenge = await board.assertion(token, TEST_RP, replacement)
        check_signature(TEST_RP, replacement, key, assertion, challenge)
        print("PIN 1111 rotation with the populated vault passed", flush=True)
    return replacement, key, first_totp_id, expected_blob


async def find_test_board(name, peer_id):
    device = await BleakScanner.find_device_by_filter(
        lambda device, advertisement: device.address.casefold() == peer_id.casefold()
        and (device.name == name or advertisement.local_name == name), timeout=15)
    if device is None:
        connected = await _retrieve_connected_peers(name, peer_id, MAIN_UUIDS["service"])
        if len(connected) == 1:
            device = connected[0]
    if device is None:
        raise RuntimeError(f"BLE test board {name!r} was not discovered")
    return device


def matches_existing_peer(peer, adv, name, peer_id, service):
    return ((adv.local_name == name or peer.name == name) and
            service.lower() in {uuid.lower() for uuid in adv.service_uuids or ()} and
            (not peer_id or peer.address.lower() == peer_id.lower()))


async def _retrieve_connected_peers(name, peer_id, service):
    if sys.platform != "darwin":
        return []
    import CoreBluetooth
    from bleak.backends.corebluetooth.CentralManagerDelegate import CentralManagerDelegate

    manager = CentralManagerDelegate()
    for _ in range(40):
        if manager.central_manager.state() == 5:
            break
        await asyncio.sleep(0.05)
    if manager.central_manager.state() != 5:
        return []
    cbuuid = CoreBluetooth.CBUUID.UUIDWithString_(service)
    matched = []
    for peripheral in manager.central_manager.retrieveConnectedPeripheralsWithServices_([cbuuid]):
        pname = peripheral.name()
        paddr = peripheral.identifier().UUIDString()
        if pname == name and (not peer_id or paddr.lower() == peer_id.lower()):
            matched.append(BLEDevice(paddr, pname, (peripheral, manager)))
    return matched


async def discover_existing_peer(name, peer_id=None, service=MAIN_UUIDS["service"]):
    if peer_id:
        device = await BleakScanner.find_device_by_filter(
            lambda peer, adv: matches_existing_peer(peer, adv, name, peer_id, service), timeout=8)
        if device is None:
            connected = await _retrieve_connected_peers(name, peer_id, service)
            if len(connected) == 1:
                device = connected[0]
        verify(device is not None, f"The known peer did not advertise service {service}")
        return device
    seen = await BleakScanner.discover(timeout=8, return_adv=True)
    candidates = [peer for peer, adv in seen.values() if matches_existing_peer(peer, adv, name, peer_id, service)]
    if not candidates:
        candidates = await _retrieve_connected_peers(name, peer_id, service)
    verify(len(candidates) == 1, f"Expected one existing peer for {service}; found {len(candidates)} (use --peer to disambiguate)")
    return candidates[0]


async def check_paired_standard_fido(board, pin):
    rp = f"steadkey-{os.urandom(8).hex()}.example"
    user = os.urandom(16)
    credential = None
    try:
        token = await board.pin(6, rp, 3, pin=pin)
        credential, key = await board.register(token, rp, user)
        assertion, challenge = await board.assertion(token, rp, credential)
        check_signature(rp, credential, key, assertion, challenge)
        await expect(0x19, board.register(token, rp, user, exclude=(credential,)))
        print("PASS standard FIDO BLE registration, signed assertion and exclude list on the existing bond", flush=True)
    finally:
        if credential is not None:
            token = await board.pin(6, permissions=4, pin=pin)
            await board.credential_management(token, 6, {2: {"id": credential, "type": "public-key"}})
            token = await board.pin(6, rp, 3, pin=pin)
            await expect(0x2e, board.assertion(token, rp, credential))


async def check_existing_link(buttons, name, check_pin_entry=False, peer_id=None, fido_pin=None,
                              idle_seconds=0, management_pin=None):
    service = MAIN_UUIDS["service"]
    await asyncio.sleep(1.5)
    startup = await asyncio.to_thread(buttons.read_available_log, 8192)
    for line in startup.decode(errors="replace").splitlines():
        if any(marker in line for marker in ("Loaded app from partition", "Vault format", "BLE host synchronized",
                                             "Bluetooth MAC", "Vault unavailable", "Bond storage unavailable")):
            print(line, flush=True)
    active_pin = fido_pin or management_pin
    if fido_pin:
        # Exercise the daily path before the management test touches the board.
        device = await discover_existing_peer(name, peer_id, FIDO_SERVICE)
        peer_id = device.address
        async with BleakClient(device, timeout=10) as client:
            board = Board(client, buttons)
            await board.connect_fido()
            await board.get_info("fido")
            await check_paired_standard_fido(board, fido_pin)
            if idle_seconds:
                await asyncio.sleep(idle_seconds)
                verify(client.is_connected, "The original FIDO connection survived idle time")
                for _ in range(12):
                    info = await board.command("fido", 4)
                    verify(1 in info and len(info[3]) == 16, "Native FIDO GetInfo after idle")
                print(f"PASS {idle_seconds}s idle followed by 12 FIDO exchanges on the same link", flush=True)
    for attempt in range(1, 3):
        await buttons.open_management()
        print(f"Existing bond, attempt {attempt}: board entered management window", flush=True)
        started = time.monotonic()
        device = await discover_existing_peer(name, peer_id)
        discovered = time.monotonic()
        peer_id = device.address
        print(f"Existing bond, attempt {attempt}: target advertised relay service", flush=True)
        try:
            async with BleakClient(device, timeout=10) as client:
                connected = time.monotonic()
                verify(client.services.get_service(service) is not None, "Management service missing from GATT")
                print(f"Existing bond, attempt {attempt}: link and management GATT service established", flush=True)
                board = Board(client, buttons)
                await client.start_notify(RELAY_NOTIFY, lambda _, frame: board.relay.put_nowait(bytes(frame)))
                verify(await client.read_gatt_char(RELAY_READY) == b"\x01", "Encrypted relay readiness")
                await board.relay_hello()
                await board.get_info("relay")
                ready = time.monotonic()
                print(f"Existing bond timing ms: discovery={(discovered - started) * 1000:.0f}, "
                      f"connect/GATT={(connected - discovered) * 1000:.0f}, "
                      f"encryption/handshake/GetInfo={(ready - connected) * 1000:.0f}", flush=True)
                await expect(0x36, board.command("relay", 0x42, {1: 1}))
                if check_pin_entry:
                    entry = await board.command("relay", 0x43, {2: 10})
                    board.pin_entry, board.identity_token = entry[90], entry[93]
                    verify(len(entry[90]) == 16 and len(entry[93]) == 16 and 0 < entry[91] <= 60_000 and not entry[92], "PIN entry ticket")
                    await expect(0x30, board.command("relay", 0x43, {2: 14, 3: entry[90], 97: entry[93]}))
                    await board.command("relay", 0x43, {2: 12, 3: entry[90], 97: entry[93]})
                    await expect(0xe2, board.command("relay", 0x43, {2: 11, 3: entry[90], 97: entry[93]}))
                    replacement = await board.command("relay", 0x43, {2: 10})
                    board.pin_entry, board.identity_token = replacement[90], replacement[93]
                    verify(replacement[90] != entry[90] and replacement[93] != entry[93] and 0 < replacement[91] < entry[91],
                           "Returning to the PIN page keeps the same physical-window deadline")
                    await board.command("relay", 0x43, {2: 12, 3: replacement[90], 97: replacement[93]})
                    print(f"Existing bond, attempt {attempt}: PIN-entry authorization and original deadline passed",
                          flush=True)
                print(f"Existing bond, attempt {attempt}: encrypted management handshake and token gate passed", flush=True)
                if management_pin is not None and attempt == 2:
                    await board.pin(0x43, pin=management_pin)
                    info = await board.management_call(20)
                    verify_device_info(info)
                    await board.management_call(1)
                    caps = await board.command("relay", "item.capabilities", {
                        97: board.identity_token, 99: board.management,
                    })
                    verify(isinstance(caps, dict) and isinstance(caps.get(5), list), "item.capabilities")
                    await exercise_passkey_management(board, info[23], pin=active_pin)
                    await exercise_totp_suite(board, info[24], test_access_password=True)
                    print("PASS existing-link management: device.info, settings, passkey.list/read, TOTP list/read/touch/password",
                          flush=True)
                if idle_seconds and not fido_pin and attempt == 2:
                    await asyncio.sleep(idle_seconds)
                    verify(client.is_connected, "The original connection survived idle time")
                    for _ in range(12):
                        await board.get_info("relay")
                    print(f"PASS {idle_seconds}s idle followed by 12 consecutive exchanges on the same link", flush=True)
        finally:
            recent = await asyncio.to_thread(buttons.read_available_log, 8192)
            text = recent.decode(errors="replace").strip()
            if text:
                print(text, flush=True)


async def key_design_matrix(board, usb_serial=None):
    relay = await board.get_info("relay")
    initial = await board.command("relay", 0x42, {1: 0})
    verify(initial[3] == 0, "The key design suite requires a ready Vault phase")
    if not relay[4].get("clientPin"):
        await board.set_or_change_pin()
    await board.pin(0x43)
    status = await board.management_call(20)
    passkey_cap, totp_cap, shortcut_cap = status[23], status[24], status[25]
    verify(status[31] == 0 and passkey_cap > 0 and totp_cap is None and shortcut_cap == 4 and
           not any(status[k] for k in (18, 19, 20)),
           "Empty current-format Vault after PIN setup")
    token = await board.pin(6, TEST_RP, 3)
    entries = [await board.register(token, TEST_RP, bytes((i,))) for i in (1, 2)]
    first_totp_id = (await board.management_call(5, {2: "RFC 6238", 3: b"12345678901234567890", 4: 0, 5: 8, 6: 30}))[7]
    for credential, key in entries:
        assertion, challenge = await board.assertion(token, TEST_RP, credential)
        check_signature(TEST_RP, credential, key, assertion, challenge)
    verify(len(await board.pages(17, passkey_cap)) == 2, "Passkey list before rotation")
    verify(len(await board.pages(18, totp_cap)) == 1, "TOTP list before rotation")
    verify((await board.management_call(4, {2: first_totp_id, 3: TIME}))[2] == "94287082", "TOTP before rotation")
    await board.close_totp_view()
    expected_blob = await usb_large_blob(board, usb_serial, provision=True)
    if expected_blob is not None:
        print("BLE PIN setup, two ES256 passkeys, RFC 6238 TOTP and USB largeBlobs passed", flush=True)
    else:
        print("BLE PIN setup, two ES256 passkeys and RFC 6238 TOTP passed", flush=True)
    await expect(0xe0, board.set_or_change_pin(PIN, old_pin=PIN, management=True))
    await expect(0xe2, board.command("relay", 0x43, {2: 10}))
    old_identity = board.identity_token
    await board.set_or_change_pin(ROTATED_PIN, old_pin=PIN, management=True)
    await expect(0x36, board.management_call(1))
    await expect(0x31, board.pin(6))
    entry = await board.command("relay", 0x43, {2: 10})
    board.pin_entry, board.identity_token = entry[90], entry[93]
    verify(0 < entry[91] <= 60_000 and not entry[92] and len(entry[93]) == 16 and entry[93] != old_identity,
           "An approved web PIN change immediately opens a new management window with a fresh identity")
    await board.pin(0x43, pin=ROTATED_PIN)
    header, tag, backup_key, frames, footer = await board.export_vault(5)
    archived = backup_entries(header, backup_key, frames)
    expected_count = 4 if expected_blob else 3
    verify(len(archived) == expected_count and
           (not expected_blob or [payload for kind, payload, _ in archived if kind == 7] == [expected_blob]),
           "Two Passkeys, one TOTP (and largeBlobs array when USB attached) in the authenticated backup")
    await expect(STATUS_CODE["restoreTargetNotEmpty"], board.start_restore(header, tag, backup_key))
    async with board.clear_and_reopen(ROTATED_PIN) as board:
        if usb_serial:
            verify(await usb_large_blob(board, usb_serial) == EMPTY_LARGE_BLOB,
                   "Cleared board has empty largeBlobs array")
        await board.start_restore(header, tag, backup_key)
        for seq, frame in enumerate(frames, 1):
            await board.management_call(13, {2: seq, 3: frame})
        await board.management_call(14, {2: len(frames) + 1, 3: footer})
        if usb_serial:
            verify(await usb_large_blob(board, usb_serial) == expected_blob,
                   "Restored largeBlobs array matches backup")
        verify((await board.management_call(4, {2: first_totp_id, 3: TIME}))[2] == "94287082", "TOTP ID and code after rotation and restore")
        await board.close_totp_view()
        print("BLE new PIN, same-PIN rejection and password backup/restore (with largeBlobs) passed" if expected_blob else
              "BLE new PIN, same-PIN rejection and password backup/restore passed", flush=True)
    return (*entries[0], first_totp_id, expected_blob)


async def verify_reboot_blob(board, usb_serial, expected_blob):
    if expected_blob is not None:
        verify(await usb_large_blob(board, usb_serial) == expected_blob, "largeBlobs array persists after reboot")
        print("PASS USB largeBlobs persisted after physical reset", flush=True)


async def run(buttons, full, resume_passkeys, key_design, name, peer_id, usb_serial=None):
    await buttons.reboot()
    await buttons.pair()
    device = await find_test_board(name, peer_id)
    async with BleakClient(device, timeout=30) as client:
        await Board(client, buttons).connect_protocols()
    print("Opened BLE pairing with a physical BOOT long press and verified the bond", flush=True)
    # A known peer may connect while a pairing window is still open. Resetting
    # closes that window without removing the verified bond.
    await buttons.reboot()
    await buttons.open_management()
    print("Opened management with three physical BOOT presses", flush=True)
    empty_backup = None
    async with BleakClient(device, timeout=30) as client:
        board = Board(client, buttons)
        await board.connect_protocols()
        if not key_design and not resume_passkeys:
            relay = await board.get_info("relay")
            if not relay[4]["clientPin"]:
                await board.set_or_change_pin()
            await board.pin(0x43)
            empty_backup = await board.export_vault(1)
            verify(not empty_backup[3], "Run only on an empty disposable fixture; cleanup restores this baseline")
        credential, key, first_totp_id, expected_blob = await (
            key_design_matrix(board, usb_serial) if key_design else run_matrix(board, full, resume_passkeys, usb_serial))
    await buttons.reboot()

    await buttons.open_management()
    reconnected = await discover_existing_peer(name, device.address)
    async with BleakClient(reconnected, timeout=30) as client:
        board = Board(client, buttons)
        await board.connect_protocols()
        active_pin = ROTATED_PIN if key_design else PIN
        await board.pin(0x43, pin=active_pin)
        token = await board.pin(6, TEST_RP, 3, pin=active_pin)
        assertion, challenge = await board.assertion(token, TEST_RP, credential)
        check_signature(TEST_RP, credential, key, assertion, challenge)
        verify((await board.management_call(4, {2: first_totp_id, 3: TIME}))[2] == "94287082", "TOTP persists after reboot")
        await verify_reboot_blob(board, usb_serial, expected_blob)
        if key_design:
            print("BLE persisted new PIN, ES256 key and TOTP after physical reset", flush=True)
            return
        cm = await board.pin(6, permissions=4)
        await board.credential_management(cm, 6, {2: {"id": credential, "type": "public-key"}})
        token = await board.pin(6, TEST_RP, 3)
        await expect(0x2E, board.assertion(token, TEST_RP, credential))
        await board.management_call(6, {2: first_totp_id, 98: board.totp_view})
        await expect(0x2E, board.management_call(4, {2: first_totp_id, 3: TIME}))
        await board.close_totp_view()
        if empty_backup is not None:
            async with board.clear_and_reopen() as reopened:
                verify(not (await reopened.export_vault(1))[3], "Fixture returned to the verified empty baseline")
            print("PASS test fixture cleared back to its original empty Vault", flush=True)
        else:
            print("NOT RUN full fixture cleanup: resumed run has no captured empty baseline", flush=True)
    print("PASS BLE reconnect, reboot persistence and tested record removal", flush=True)


def build_parser():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--full", action="store_true",
                        help="expand the inventory within the explicitly requested erase-data fixture")
    parser.add_argument("--only", choices=("erase-data",),
                        help="explicit legacy isolated sequence (includes clearing user data)")
    parser.add_argument("--all", action="store_true",
                        help="read-only existing-link checks; never runs the erase-data fixture")
    parser.add_argument("--port", help="explicit CH340 fixture serial port for BOOT and RST control")
    parser.add_argument("--quiet", action="store_true", help="do not wait for UART logs (for quiet/production firmware)")
    parser.add_argument("--manual", action="store_true", help="prompt for manual BOOT/RESET presses without CH340 serial control")
    parser.add_argument("--name", default=NAME, help="advertised BLE name when using --allow-new-pairing")
    parser.add_argument("--resume-passkeys", action="store_true", help="reuse passkeys from a run interrupted before TOTP setup")
    parser.add_argument("--key-design", action="store_true", help="only run the current-format PIN rotation scenario on a blank disposable board")
    parser.add_argument("--existing-link", metavar="NAME",
                        help="check reconnections and non-destructive tests using an existing bond")
    parser.add_argument("--peer", metavar="BLE_ID", help="exact BLE identifier of the fixture")
    parser.add_argument("--usb-serial", help="optional application USB serial for CTAP2 largeBlobs backup/restore verification")
    parser.add_argument("--allow-new-pairing", action="store_true",
                        help="use a separately authorized BLE fixture; opens a pairing window")
    parser.add_argument("--check-pin-entry", action="store_true",
                        help="also check the second-stage management PIN-entry handshake without submitting a PIN")
    parser.add_argument("--check-fido", action="store_true",
                        help="first check native FIDO registration and assertion on the existing bond with the management window closed")
    parser.add_argument("--check-management", action="store_true",
                        help="unlock management on an existing bond and verify device.info, settings, passkey.list/read, and TOTP suite")
    parser.add_argument("--check-link-idle", type=int, choices=range(1, 121), metavar="SECONDS",
                        help="verify consecutive exchanges on the existing link after idle time")
    parser.add_argument("--private-transport-self-test", action="store_true",
                        help="verify private transport vectors without connecting to a SteadKey")
    return parser


def validate_arguments(parser, arguments):
    if arguments.private_transport_self_test:
        return
    if not arguments.peer or bool(arguments.port) == arguments.manual:
        parser.error("live BLE tests require --peer and exactly one of --port or --manual")
    if arguments.all and (arguments.only or not arguments.existing_link):
        parser.error("--all requires --existing-link and excludes --only")
    if arguments.only == "erase-data" and (arguments.existing_link or not arguments.allow_new_pairing):
        parser.error("--only erase-data requires --allow-new-pairing on a disposable fixture")
    if arguments.allow_new_pairing and arguments.only != "erase-data":
        parser.error("the legacy new-pairing suite clears the Vault; explicitly select --only erase-data")
    if arguments.key_design and (arguments.full or arguments.resume_passkeys):
        parser.error("--key-design requires a blank board and cannot run with --full or --resume-passkeys")
    if arguments.existing_link and (arguments.key_design or arguments.full or arguments.resume_passkeys):
        parser.error("--existing-link must run on its own")
    if (arguments.check_pin_entry or arguments.check_fido or arguments.check_management or
            arguments.check_link_idle) and not arguments.existing_link:
        parser.error("--check-pin-entry, --check-fido, --check-management and --check-link-idle require --existing-link")
    if bool(arguments.existing_link) == arguments.allow_new_pairing:
        parser.error("choose --existing-link or explicitly use --allow-new-pairing for an isolated fixture")


if __name__ == "__main__":
    parser = build_parser()
    arguments = parser.parse_args()
    if arguments.private_transport_self_test:
        test_private_transport()
        raise SystemExit(0)
    validate_arguments(parser, arguments)
    authorized_pin = None
    if arguments.check_fido or arguments.check_management:
        authorized_pin = getpass.getpass("Authorized SteadKey PIN: ").encode()
        if not 4 <= len(authorized_pin) <= 63:
            parser.error("expected a 4 to 63 byte PIN")
    fido_pin = authorized_pin if arguments.check_fido else None
    management_pin = authorized_pin if arguments.check_management else None
    buttons = create_buttons(arguments.port, quiet=arguments.quiet, manual=arguments.manual)
    try:
        if arguments.existing_link:
            idle_seconds = arguments.check_link_idle or 0
            timeout = (240 if (fido_pin or management_pin) else 75) + idle_seconds
            if arguments.manual:
                timeout += 180
            asyncio.run(asyncio.wait_for(check_existing_link(buttons, arguments.existing_link,
                                                             arguments.check_pin_entry, arguments.peer, fido_pin,
                                                             idle_seconds, management_pin),
                                         timeout=timeout))
        else:
            timeout = 1800 if arguments.full else 360
            if arguments.manual:
                timeout += 240
            asyncio.run(asyncio.wait_for(run(buttons, arguments.full, arguments.resume_passkeys,
                                             arguments.key_design, arguments.name, arguments.peer,
                                             arguments.usb_serial),
                                         timeout=timeout))
    finally:
        buttons.close()
