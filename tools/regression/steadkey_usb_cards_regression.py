# /// script
# requires-python = ">=3.11"
# dependencies = ["pyscard>=2,<3", "yubikey-manager>=5,<6"]
# ///
"""Shared real-device PC/SC regression for SteadKey USB card applications."""

import argparse
import datetime
from contextlib import contextmanager
from getpass import getpass
from hashlib import sha256
import os
from pathlib import Path
from secrets import token_hex
import struct
import subprocess
import sys
import tempfile
from time import monotonic

from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa, utils, x25519
from smartcard.ExclusiveConnectCardConnection import ExclusiveConnectCardConnection
from smartcard.Exceptions import CardConnectionException, NoCardException
from smartcard.System import readers
from ykman.pcsc import ScardSmartCardConnection
from yubikit.core import ApplicationNotAvailableError, TRANSPORT, Tlv, Version
from yubikit.core.smartcard import ApduError, SmartCardProtocol
from yubikit.management import CAPABILITY, ManagementSession
from yubikit.oath import CredentialData, HASH_ALGORITHM, OATH_TYPE, OathSession
from yubikit.piv import KEY_TYPE, PIN_POLICY, SLOT, TOUCH_POLICY, PivSession


PGP_AID = bytes.fromhex("d27600012401")
PGP_ED25519_ALG = bytes.fromhex("162b06010401da470f01")
PGP_X25519_ALG = bytes.fromhex("122b060104019755010501")
PGP_P256_SIG_AUT_ALG = bytes.fromhex("132a8648ce3d030107")
PGP_P256_DEC_ALG = bytes.fromhex("122a8648ce3d030107")
PGP_P384_OID = bytes.fromhex("2b81040022")
PGP_P521_OID = bytes.fromhex("2b81040023")
TEST_ISSUER = "SteadKey Regression"
SEED = b"12345678901234567890"
APPS = {"oath": CAPABILITY.OATH, "piv": CAPABILITY.PIV, "openpgp": CAPABILITY.OPENPGP}
READ_CASES = ("ccid", *APPS)
WRITE_CASES = {
    "oath-account": "oath",
    "piv-key": "piv",
    "piv-25519": "piv",
    "piv-rsa-p384": "piv",
    "piv-touch": "piv",
    "piv-retries": "piv",
    "openpgp-init-sign": "openpgp",
    "openpgp-25519": "openpgp",
    "openpgp-nist": "openpgp",
    "openpgp-rsa": "openpgp",
    "openpgp-kdf": "openpgp",
    "openpgp-touch": "openpgp",
    "ykman-cli": "piv",
}


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def expect_status(call, expected):
    try:
        call()
    except ApduError as exc:
        require(exc.sw == expected, f"APDU returned {exc.sw:04x}; expected {expected:04x}")
    else:
        raise AssertionError(f"APDU succeeded; expected {expected:04x}")


@contextmanager
def connect(reader, *, exclusive=False):
    card = reader.createConnection()
    if exclusive:
        card = ExclusiveConnectCardConnection(card)
    connection = ScardSmartCardConnection(card)
    try:
        yield connection
    finally:
        try:
            connection.close()
        except Exception:
            pass


def usb_info(connection):
    require(connection.transport == TRANSPORT.USB, "Reader is not a USB card connection")
    return ManagementSession(connection).read_device_info()


def find_reader(serial):
    matches = []
    for reader in readers():
        try:
            with connect(reader) as connection:
                if connection.transport == TRANSPORT.USB and usb_info(connection).serial == serial:
                    matches.append(reader)
        except (ApduError, ApplicationNotAvailableError, CardConnectionException, NoCardException):
            continue
    require(len(matches) == 1, f"Expected one USB PC/SC reader with management serial {serial}; found {len(matches)}")
    return matches[0]


def check_ccid(connection, serial):
    proto = SmartCardProtocol(connection)
    # select() maps several different status words to ApplicationNotAvailableError.
    expect_status(lambda: proto.send_apdu(0, 0xA4, 4, 0, b"\xaa"), 0x6A82)
    require(usb_info(connection).serial == serial, "Management SELECT failed after unknown AID")
    print("PASS CCID: PC/SC APDU exchange, unknown AID status and subsequent management SELECT")


def oath_ids(session):
    return {item.id for item in session.list_credentials()}


def check_oath(connection, _serial):
    oath = OathSession(connection)
    require(bool(oath.device_id), "OATH SELECT did not return an application identifier")
    if oath.has_key:
        require(oath.locked, "OATH must start a fresh application session locked")
        expect_status(oath.list_credentials, 0x6982)
    else:
        oath.list_credentials()
    print("PASS OATH: YubiKit SELECT, initial access state and LIST behavior")


def check_piv(connection, serial):
    piv = PivSession(connection)
    require(piv.get_serial() == serial, "PIV serial does not match management serial")
    pin = piv.get_pin_metadata()
    require(0 <= pin.attempts_remaining <= pin.total_attempts and pin.total_attempts > 0,
            "PIV retry metadata is inconsistent")
    piv.get_management_key_metadata()
    print("PASS PIV: YubiKit SELECT, serial, PIN and management-key metadata (no PIN attempt)")


def openpgp(connection, *, extended=False):
    proto = SmartCardProtocol(connection)
    proto.select(PGP_AID)
    if extended:
        proto.configure(Version(5, 8, 0))
    aid = proto.send_apdu(0, 0xCA, 0, 0x4F)
    require(len(aid) == 16 and aid.startswith(PGP_AID), "Invalid OpenPGP application identifier")
    return proto


def check_pgp_capabilities(proto):
    caps = proto.send_apdu(0, 0xCA, 0, 0xC0)
    require(len(caps) == 10 and int.from_bytes(caps[6:8], "big") == 255, "Unexpected special DO limit")
    entries = Tlv.parse_list(Tlv.unpack(0xFA, proto.send_apdu(0, 0xCA, 0, 0xFA)))
    # OpenPGP 3.4.1 §4.4.3.11 groups entries by role, without ordering algorithms within a role.
    require([entry.tag for entry in entries] == [tag for tag in (0xC1, 0xC2, 0xC3) for _ in range(7)],
            "Missing or ungrouped OpenPGP algorithm attributes")
    for tag in (0xC1, 0xC2, 0xC3):
        prefix = b"\x12" if tag == 0xC2 else b"\x13"
        expected = {prefix + oid for oid in (bytes.fromhex("2a8648ce3d030107"), PGP_P384_OID, PGP_P521_OID)}
        expected.add(PGP_X25519_ALG if tag == 0xC2 else PGP_ED25519_ALG)
        expected.update(bytes.fromhex(attr) for attr in ("010800001100", "010c00001100", "011000001100"))
        require({e.value for e in entries if e.tag == tag} == expected, f"Wrong OpenPGP algorithms for {tag:02x}")


def signature_count(proto):
    data = proto.send_apdu(0, 0xCA, 0, 0x7A)
    require(len(data) == 7 and data[:4] == b"\x7a\x05\x93\x03", "Invalid OpenPGP signature counter object")
    return int.from_bytes(data[4:], "big")


def check_openpgp(connection, _serial):
    proto = openpgp(connection)
    require(bool(proto.send_apdu(0, 0xCA, 0, 0x6E)), "Missing OpenPGP application data")
    check_pgp_capabilities(proto)
    signature_count(proto)
    print("PASS OpenPGP: SELECT, application data and signature counter (no PIN attempt)")


def exercise_oath(connection):
    oath = OathSession(connection)
    password = getpass("OATH password (existing): ") if oath.has_key else None
    if oath.has_key:
        require(oath.locked, "New OATH selection must start locked")
        expect_status(oath.list_credentials, 0x6982)
        oath.validate(oath.derive_key(password))
    before = oath_ids(oath)
    label = "run-" + token_hex(8)
    renamed = label + "-renamed"
    original_id = f"{TEST_ISSUER}:{label}".encode()
    new_id = f"{TEST_ISSUER}:{renamed}".encode()
    require(not {original_id, new_id} & before, "Unexpected collision in test OATH account names")
    try:
        credential = oath.put_credential(CredentialData(
            label, OATH_TYPE.TOTP, HASH_ALGORITHM.SHA1, SEED, issuer=TEST_ISSUER, digits=8))
        require(credential.id == original_id, "Wrong OATH account name")
        oath = OathSession(connection)
        names = oath_ids(oath)  # Same-card reselect must retain a valid unlock.
        require(names == before | {original_id}, "Wrong OATH account list after reselect")
        require(oath.calculate_code(credential, 59).value == "94287082", "RFC 6238 code mismatch")
        require(oath.rename_credential(original_id, renamed, TEST_ISSUER) == new_id, "OATH rename ID")
        require(oath_ids(oath) == before | {new_id}, "OATH rename did not replace the original name")
        ManagementSession(connection)
        oath = OathSession(connection)
        if password is not None:
            require(oath.locked, "Switching applications must revoke OATH authorization")
            expect_status(oath.list_credentials, 0x6982)
            oath.validate(oath.derive_key(password))
    finally:
        # Reselect even after a partial failure; only our two synthetic names are eligible for removal.
        try:
            oath = OathSession(connection)
            try:
                present = oath_ids(oath)
            except ApduError as exc:
                if password is None or exc.sw != 0x6982:
                    raise
                oath.validate(oath.derive_key(password))
                present = oath_ids(oath)
            for candidate in sorted(present & {original_id, new_id}):
                oath.delete_credential(candidate)
            require(oath_ids(oath) == before, "OATH accounts did not return to their baseline")
        except Exception as exc:
            raise RuntimeError(f"OATH cleanup not verified; check test account {label} ({TEST_ISSUER})") from exc
    print("PASS OATH: add, reselect, RFC 6238, rename, application-switch lock when protected, delete")


def require_empty_piv(piv, slot):
    expect_status(lambda: piv.get_slot_metadata(slot), 0x6A88)
    expect_status(lambda: piv.get_certificate(slot), 0x6A82)


def exercise_piv(connection):
    piv = PivSession(connection)
    slot = SLOT.CARD_AUTH
    require_empty_piv(piv, slot)
    key = bytes.fromhex(getpass("PIV management key in hex (existing): "))
    piv.authenticate(key)
    public = None
    try:
        public = piv.generate_key(slot, KEY_TYPE.ECCP256, PIN_POLICY.NEVER, TOUCH_POLICY.NEVER)
        meta = piv.get_slot_metadata(slot)
        require(meta.key_type == KEY_TYPE.ECCP256 and meta.pin_policy == PIN_POLICY.NEVER and
                meta.touch_policy == TOUCH_POLICY.NEVER and
                meta.public_key.public_numbers() == public.public_numbers(), "Temporary PIV key metadata mismatch")
        message = b"SteadKey regression: temporary PIV card authentication"
        public.verify(piv.sign(slot, KEY_TYPE.ECCP256, message, hashes.SHA256()), message, ec.ECDSA(hashes.SHA256()))
        # Exercise both extended single-frame and short-chained 2560-byte PUT/GET paths.
        selector = bytes.fromhex("5c035fc101")
        obj = ber_tlv(0x53, ber_tlv(0x70, bytes(2547)) + bytes.fromhex("710100fe00"))
        oversized_obj = ber_tlv(0x53, bytes(2557))
        require(len(obj) == 2560, "Incorrect certificate object fixture size")
        for label, channel, chunk_le in (("EXTENDED", piv.protocol, 256), ("SHORT", SmartCardProtocol(connection), 255)):
            channel.send_apdu(0, 0xDB, 0x3F, 0xFF, selector + obj)
            expect_status(lambda: channel.send_apdu(0, 0xDB, 0x3F, 0xFF, selector + oversized_obj), 0x6A80)
            for le in (0, chunk_le):
                require(channel.send_apdu(0, 0xCB, 0x3F, 0xFF, selector, le=le) == obj,
                        f"PIV certificate object mismatch ({label}, Le={le})")
    finally:
        if public is not None:
            piv = PivSession(connection)
            meta = piv.get_slot_metadata(slot)
            require(meta.public_key.public_numbers() == public.public_numbers(), "9E no longer contains the test key")
            piv.authenticate(key)
            piv.delete_key(slot)
            require_empty_piv(piv, slot)
        else:
            # An uncertain response to GENERATE must never result in blind deletion.
            try:
                require_empty_piv(PivSession(connection), slot)
            except Exception as exc:
                raise RuntimeError("PIV generate outcome unknown; 9E may contain the test key. No blind cleanup was attempted.") from exc
    print("PASS PIV: generate in empty 9E, verify signature independently, remove only the test key")


def exercise_openpgp(connection):
    proto = openpgp(connection)
    signing = b"\xb6\x00"
    expect_status(lambda: proto.send_apdu(0, 0x47, 0x81, 0, signing), 0x6A88)
    admin_pin = getpass("OpenPGP admin PIN (existing): ").encode()
    pin = getpass("OpenPGP user PIN (existing): ").encode()
    proto.send_apdu(0, 0x20, 0, 0x83, admin_pin)
    proto.send_apdu(0, 0x20, 0, 0x81, pin)
    check_pgp_capabilities(proto)
    # Configure another formatter on the same selected card. SELECT would revoke PW3.
    ext_proto = SmartCardProtocol(connection)
    ext_proto.configure(Version(5, 8, 0))
    for label, channel in (("SHORT", proto), ("EXTENDED", ext_proto)):
        for p1, p2, value in ((0x5F, 0x50, b"https://example.invalid/".ljust(255, b"a")), (0, 0x5E, b"b" * 255)):
            require(not channel.send_apdu(0, 0xCA, p1, p2), "Refusing to replace existing OpenPGP card data")
            try:
                channel.send_apdu(0, 0xDA, p1, p2, value)
                expect_status(lambda ch=channel, a=p1, b=p2, v=value: ch.send_apdu(0, 0xDA, a, b, v + b"x"), 0x6700)
                require(channel.send_apdu(0, 0xCA, p1, p2) == value, f"OpenPGP special DO mismatch ({label})")
            finally:
                if channel.send_apdu(0, 0xCA, p1, p2) in (value, value + b"x"):
                    channel.send_apdu(0, 0xDA, p1, p2, b"")
                require(not channel.send_apdu(0, 0xCA, p1, p2), f"OpenPGP special DO cleanup failed ({label})")
    # The preflight verifies both PINs before committing the new key.
    print("OpenPGP: generating a key in the empty signing slot; the test key will remain on this board.", flush=True)
    template = proto.send_apdu(0, 0x47, 0x80, 0, signing)
    require(len(template) == 70 and template.startswith(bytes.fromhex("7f49438641")), "Invalid OpenPGP P-256 public key")
    public = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), template[5:])
    require(proto.send_apdu(0, 0x47, 0x81, 0, signing) == template, "OpenPGP public key read-back mismatch")
    before = signature_count(proto)
    digest = sha256(b"SteadKey regression: OpenPGP test signature").digest()
    proto.send_apdu(0, 0x20, 0, 0x81, pin)
    signature = proto.send_apdu(0, 0x2A, 0x9E, 0x9A, digest)
    require(len(signature) == 64, "Invalid OpenPGP P-256 signature")
    der = utils.encode_dss_signature(int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big"))
    public.verify(der, digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
    require(signature_count(proto) == before + 1, "OpenPGP signature counter did not increment")
    print("PASS OpenPGP: generate in empty signing slot, verify signature and counter; test key intentionally retained")


def verify_piv_attestation(piv, serial, leaf_der, expected_raw_pub, expected_type, pin_policy, touch_policy):
    issuer_der = piv.get_certificate(SLOT.ATTESTATION).public_bytes(serialization.Encoding.DER)
    issuer = x509.load_der_x509_certificate(issuer_der)
    issuer.verify_directly_issued_by(issuer)
    bc = issuer.extensions.get_extension_for_class(x509.BasicConstraints)
    require(bc.critical and bc.value.ca, "PIV attestation issuer must have critical CA basic constraints")
    ku = issuer.extensions.get_extension_for_class(x509.KeyUsage)
    require(ku.critical and ku.value.key_cert_sign, "PIV attestation issuer must have critical keyCertSign")
    leaf = x509.load_der_x509_certificate(leaf_der)
    leaf.verify_directly_issued_by(issuer)
    require(leaf.serial_number != issuer.serial_number, "PIV leaf certificate must use a distinct serial number")
    public_key = leaf.public_key()
    require(isinstance(public_key, expected_type), f"Unexpected attested key type: {type(public_key)}")
    if expected_type is rsa.RSAPublicKey:
        require(public_key.public_numbers().e == 65537, "Unexpected RSA attestation exponent")
        raw = public_key.public_numbers().n.to_bytes(public_key.key_size // 8, "big")
    elif expected_type is ec.EllipticCurvePublicKey:
        raw = public_key.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    else:
        raw = public_key.public_bytes_raw()
    require(raw == expected_raw_pub, "Attested public key mismatch")
    serial_ext = leaf.extensions.get_extension_for_oid(x509.ObjectIdentifier("1.3.6.1.4.1.41482.3.7")).value.value
    policy_ext = leaf.extensions.get_extension_for_oid(x509.ObjectIdentifier("1.3.6.1.4.1.41482.3.8")).value.value
    require(serial_ext == b"\x02\x04" + serial.to_bytes(4, "big"), "Attestation serial extension mismatch")
    require(policy_ext == bytes([pin_policy, touch_policy]), "Attestation policy extension mismatch")


def ber_header(tag, length):
    size = (bytes([length]) if length < 128 else
            bytes([0x81, length]) if length < 256 else b"\x82" + length.to_bytes(2, "big"))
    return tag.to_bytes(1 if tag < 256 else 2, "big") + size


def ber_tlv(tag, data):
    return ber_header(tag, len(data)) + data


def build_pgp_import(slot_tag, priv_bytes):
    inner = bytes([slot_tag, 0x00, 0x7F, 0x48, 0x02, 0x92, len(priv_bytes), 0x5F, 0x48, len(priv_bytes)]) + priv_bytes
    return bytes([0x4D, len(inner)]) + inner


def build_pgp_rsa_import(slot_tag, exponent, p, q):
    fields = (exponent, p, q)
    template = ber_tlv(0x7F48, b"".join(ber_header(0x91 + i, len(value)) for i, value in enumerate(fields)))
    return ber_tlv(0x4D, ber_tlv(slot_tag, b"") + template + ber_tlv(0x5F48, b"".join(fields)))


def run_ykman(serial, *args):
    # ykman otherwise replaces the card's GUID on both import and deletion.
    if args[:3] in (("piv", "certificates", "import"), ("piv", "certificates", "delete")):
        args = (*args[:3], "--no-update-chuid", *args[3:])
    result = subprocess.run(["ykman", "--device", str(serial), *args], capture_output=True, text=True, check=False)
    require(result.returncode == 0,
            f"ykman failed ({result.returncode}): {' '.join(args[:3])}")
    return result.stdout


def exercise_piv_25519(connection, serial):
    piv = PivSession(connection)
    for slot in (SLOT.CARD_AUTH, SLOT.KEY_MANAGEMENT, SLOT.RETIRED1):
        require_empty_piv(piv, slot)
    key = bytes.fromhex(getpass("PIV management key in hex (existing): "))
    piv.authenticate(key)
    try:
        pub_ed = piv.generate_key(SLOT.CARD_AUTH, KEY_TYPE.ED25519, PIN_POLICY.NEVER, TOUCH_POLICY.NEVER)
        meta = piv.get_slot_metadata(SLOT.CARD_AUTH)
        require(meta.key_type == KEY_TYPE.ED25519 and meta.generated is True and
                meta.pin_policy == PIN_POLICY.NEVER and meta.touch_policy == TOUCH_POLICY.NEVER and
                meta.public_key.public_bytes_raw() == pub_ed.public_bytes_raw(), "PIV Ed25519 metadata mismatch")
        for message in (b"", b"hello", bytes(range(130))):
            signature = piv.sign(SLOT.CARD_AUTH, KEY_TYPE.ED25519, message, None)
            require(len(signature) == 64, "Invalid PIV Ed25519 signature length")
            pub_ed.verify(signature, message)
        att_ed = piv.attest_key(SLOT.CARD_AUTH).public_bytes(serialization.Encoding.DER)
        verify_piv_attestation(piv, serial, att_ed, pub_ed.public_bytes_raw(),
                               ed25519.Ed25519PublicKey, PIN_POLICY.NEVER, TOUCH_POLICY.NEVER)
        piv.delete_key(SLOT.CARD_AUTH)

        pub_move = piv.generate_key(SLOT.KEY_MANAGEMENT, KEY_TYPE.ED25519, PIN_POLICY.NEVER, TOUCH_POLICY.NEVER)
        piv.move_key(SLOT.KEY_MANAGEMENT, SLOT.RETIRED1)
        expect_status(lambda: piv.get_slot_metadata(SLOT.KEY_MANAGEMENT), 0x6A88)
        require(piv.get_slot_metadata(SLOT.RETIRED1).public_key.public_bytes_raw() == pub_move.public_bytes_raw(),
                "PIV Ed25519 move destination mismatch")
        piv.delete_key(SLOT.RETIRED1)

        imported_ed = ed25519.Ed25519PrivateKey.generate()
        piv.put_key(SLOT.CARD_AUTH, imported_ed, PIN_POLICY.NEVER, TOUCH_POLICY.NEVER)
        meta = piv.get_slot_metadata(SLOT.CARD_AUTH)
        require(meta.key_type == KEY_TYPE.ED25519 and meta.generated is False, "PIV imported Ed25519 metadata mismatch")
        sig_imp = piv.sign(SLOT.CARD_AUTH, KEY_TYPE.ED25519, b"imported-ed25519", None)
        imported_ed.public_key().verify(sig_imp, b"imported-ed25519")
        expect_status(lambda: piv.attest_key(SLOT.CARD_AUTH), 0x6982)
        piv.delete_key(SLOT.CARD_AUTH)

        pub_x = piv.generate_key(SLOT.KEY_MANAGEMENT, KEY_TYPE.X25519, PIN_POLICY.NEVER, TOUCH_POLICY.NEVER)
        meta = piv.get_slot_metadata(SLOT.KEY_MANAGEMENT)
        require(meta.key_type == KEY_TYPE.X25519 and meta.generated is True, "PIV X25519 metadata mismatch")
        peer = x25519.X25519PrivateKey.generate()
        require(piv.calculate_secret(SLOT.KEY_MANAGEMENT, peer.public_key()) == peer.exchange(pub_x),
                "PIV X25519 ECDH mismatch")
        expect_status(lambda: piv.calculate_secret(
            SLOT.KEY_MANAGEMENT, ec.generate_private_key(ec.SECP256R1()).public_key()), 0x6A80)
        att_x = piv.attest_key(SLOT.KEY_MANAGEMENT).public_bytes(serialization.Encoding.DER)
        verify_piv_attestation(piv, serial, att_x, pub_x.public_bytes_raw(),
                               x25519.X25519PublicKey, PIN_POLICY.NEVER, TOUCH_POLICY.NEVER)
        piv.delete_key(SLOT.KEY_MANAGEMENT)

        imported_x = x25519.X25519PrivateKey.generate()
        piv.put_key(SLOT.KEY_MANAGEMENT, imported_x, PIN_POLICY.NEVER, TOUCH_POLICY.NEVER)
        meta = piv.get_slot_metadata(SLOT.KEY_MANAGEMENT)
        require(meta.key_type == KEY_TYPE.X25519 and meta.generated is False, "PIV imported X25519 metadata mismatch")
        peer2 = x25519.X25519PrivateKey.generate()
        require(piv.calculate_secret(SLOT.KEY_MANAGEMENT, peer2.public_key()) == peer2.exchange(imported_x.public_key()),
                "PIV imported X25519 ECDH mismatch")
        expect_status(lambda: piv.attest_key(SLOT.KEY_MANAGEMENT), 0x6982)
        piv.delete_key(SLOT.KEY_MANAGEMENT)

        pub_p = piv.generate_key(SLOT.CARD_AUTH, KEY_TYPE.ECCP256, PIN_POLICY.NEVER, TOUCH_POLICY.NEVER)
        msg_p = b"SteadKey PIV P-256 attestation"
        pub_p.verify(piv.sign(SLOT.CARD_AUTH, KEY_TYPE.ECCP256, msg_p, hashes.SHA256()), msg_p, ec.ECDSA(hashes.SHA256()))
        att_p = piv.attest_key(SLOT.CARD_AUTH).public_bytes(serialization.Encoding.DER)
        raw_p = pub_p.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
        verify_piv_attestation(piv, serial, att_p, raw_p, ec.EllipticCurvePublicKey, PIN_POLICY.NEVER, TOUCH_POLICY.NEVER)
        piv.delete_key(SLOT.CARD_AUTH)
    finally:
        piv = PivSession(connection)
        piv.authenticate(key)
        for slot in (SLOT.CARD_AUTH, SLOT.KEY_MANAGEMENT, SLOT.RETIRED1):
            try:
                piv.delete_key(slot)
            except ApduError as exc:
                if exc.sw != 0x6A88:
                    raise
    print("PASS PIV: Ed25519/X25519/P-256 generate, import, sign/ECDH, move, attest(0xF9), import attest rejection")


def exercise_piv_rsa_p384(connection, serial):
    piv = PivSession(connection)
    for slot in (SLOT.CARD_AUTH, SLOT.KEY_MANAGEMENT):
        require_empty_piv(piv, slot)
    key = bytes.fromhex(getpass("PIV management key in hex (existing): "))
    piv.authenticate(key)
    proto = piv.protocol
    try:
        pub_p384 = piv.generate_key(SLOT.CARD_AUTH, KEY_TYPE.ECCP384, PIN_POLICY.NEVER, TOUCH_POLICY.NEVER)
        meta = piv.get_slot_metadata(SLOT.CARD_AUTH)
        require(meta.key_type == KEY_TYPE.ECCP384 and meta.generated is True and
                meta.public_key.public_numbers() == pub_p384.public_numbers(), "PIV P-384 metadata mismatch")
        message = b"SteadKey PIV P-384 regression"
        sig_p384 = piv.sign(SLOT.CARD_AUTH, KEY_TYPE.ECCP384, message, hashes.SHA384())
        pub_p384.verify(sig_p384, message, ec.ECDSA(hashes.SHA384()))
        raw_p384 = pub_p384.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
        att_p384 = piv.attest_key(SLOT.CARD_AUTH).public_bytes(serialization.Encoding.DER)
        verify_piv_attestation(piv, serial, att_p384, raw_p384,
                               ec.EllipticCurvePublicKey, PIN_POLICY.NEVER, TOUCH_POLICY.NEVER)
        piv.delete_key(SLOT.CARD_AUTH)

        imported_p384 = ec.generate_private_key(ec.SECP384R1())
        piv.put_key(SLOT.KEY_MANAGEMENT, imported_p384, PIN_POLICY.NEVER, TOUCH_POLICY.NEVER)
        peer_p384 = ec.generate_private_key(ec.SECP384R1())
        require(piv.calculate_secret(SLOT.KEY_MANAGEMENT, peer_p384.public_key()) ==
                imported_p384.exchange(ec.ECDH(), peer_p384.public_key()), "PIV P-384 ECDH mismatch")
        expect_status(lambda: piv.attest_key(SLOT.KEY_MANAGEMENT), 0x6982)
        piv.delete_key(SLOT.KEY_MANAGEMENT)

        pub_r2 = piv.generate_key(SLOT.CARD_AUTH, KEY_TYPE.RSA2048, PIN_POLICY.NEVER, TOUCH_POLICY.NEVER)
        meta = piv.get_slot_metadata(SLOT.CARD_AUTH)
        require(meta.key_type == KEY_TYPE.RSA2048 and meta.generated is True and
                meta.public_key.public_numbers() == pub_r2.public_numbers(), "PIV RSA-2048 metadata mismatch")
        sig_r2 = piv.sign(SLOT.CARD_AUTH, KEY_TYPE.RSA2048, message, hashes.SHA256(), padding.PKCS1v15())
        pub_r2.verify(sig_r2, message, padding.PKCS1v15(), hashes.SHA256())
        raw_r2 = pub_r2.public_numbers().n.to_bytes(256, "big")
        att_r2 = piv.attest_key(SLOT.CARD_AUTH).public_bytes(serialization.Encoding.DER)
        verify_piv_attestation(piv, serial, att_r2, raw_r2, rsa.RSAPublicKey, PIN_POLICY.NEVER, TOUCH_POLICY.NEVER)
        piv.delete_key(SLOT.CARD_AUTH)

        digest_info = bytes.fromhex("3031300d060960864801650304020105000420") + sha256(message).digest()
        for bits, alg in ((2048, 0x07), (3072, 0x05), (4096, 0x16)):
            priv = rsa.generate_private_key(65537, bits)
            nums = priv.private_numbers()
            width = bits // 8
            parts = [value.to_bytes(width // 2, "big") for value in
                     (nums.p, nums.q, nums.dmp1, nums.dmq1, nums.iqmp)]
            signed_parts = b"".join(
                ber_tlv(i + 1, b"\x00" + part if part[0] & 0x80 else part) for i, part in enumerate(parts))
            proto.send_apdu(0, 0xFE, alg, 0x9D, signed_parts + bytes([0xAA, 1, PIN_POLICY.NEVER, 0xAB, 1, TOUCH_POLICY.NEVER]))
            meta = piv.get_slot_metadata(SLOT.KEY_MANAGEMENT)
            require(meta.generated is False and meta.public_key.public_numbers() == priv.public_key().public_numbers(),
                    f"PIV imported RSA-{bits} metadata mismatch")
            block = b"\x00\x01" + b"\xff" * (width - 3 - len(digest_info)) + b"\x00" + digest_info
            expected = pow(int.from_bytes(block, "big"), nums.d, nums.public_numbers.n).to_bytes(width, "big")
            reply = proto.send_apdu(0, 0x87, alg, 0x9D, ber_tlv(0x7C, ber_tlv(0x82, b"") + ber_tlv(0x81, block)))
            require(reply == ber_tlv(0x7C, ber_tlv(0x82, expected)), f"PIV RSA-{bits} raw operation mismatch")
            expect_status(lambda: piv.attest_key(SLOT.KEY_MANAGEMENT), 0x6982)
            piv.delete_key(SLOT.KEY_MANAGEMENT)
    finally:
        piv = PivSession(connection)
        piv.authenticate(key)
        for slot in (SLOT.CARD_AUTH, SLOT.KEY_MANAGEMENT):
            try:
                piv.delete_key(slot)
            except ApduError as exc:
                if exc.sw != 0x6A88:
                    raise
    print("PASS PIV: P-384 and RSA 2048/3072/4096 generate/import (signed CRT), sign/ECDH, attest(0xF9), import attest rejection")


def exercise_piv_touch(connection, _serial):
    piv = PivSession(connection)
    require_empty_piv(piv, SLOT.CARD_AUTH)
    key = bytes.fromhex(getpass("PIV management key in hex (existing): "))
    piv.authenticate(key)
    public = None
    try:
        public = piv.generate_key(SLOT.CARD_AUTH, KEY_TYPE.ED25519, PIN_POLICY.NEVER, TOUCH_POLICY.ALWAYS)
        message = b"SteadKey PIV Ed25519 touch test"
        print("Press and release BOOT to confirm PIV Ed25519 signature", flush=True)
        signature = piv.sign(SLOT.CARD_AUTH, KEY_TYPE.ED25519, message, None)
        public.verify(signature, message)
    finally:
        if public is not None:
            piv = PivSession(connection)
            piv.authenticate(key)
            piv.delete_key(SLOT.CARD_AUTH)
            require_empty_piv(piv, SLOT.CARD_AUTH)
    print("PASS PIV: Ed25519 TOUCH_POLICY.ALWAYS signature verified and 9E removed")


def exercise_piv_retries(connection, _serial):
    piv = PivSession(connection)
    original_pin = piv.get_pin_metadata().total_attempts
    original_puk = piv.get_puk_metadata().total_attempts
    pin = getpass("PIV PIN (existing; NOTE set-retries resets PIN/PUK to factory defaults): ")
    key = bytes.fromhex(getpass("PIV management key in hex (existing): "))
    piv.verify_pin(pin)
    piv.authenticate(key)
    try:
        piv.set_pin_attempts(4, 5)
        require(piv.get_pin_metadata().total_attempts == 4 and piv.get_puk_metadata().total_attempts == 5,
                "PIV SET PIN RETRIES did not update metadata to 4/5")
    finally:
        piv = PivSession(connection)
        piv.verify_pin("123456")
        piv.authenticate(key)
        piv.set_pin_attempts(original_pin, original_puk)
        require(piv.get_pin_metadata().total_attempts == original_pin and
                piv.get_puk_metadata().total_attempts == original_puk,
                "PIV retry counts were not restored")
    print(f"PASS PIV: SET PIN RETRIES (0xFA) updated to 4/5 and restored to {original_pin}/{original_puk}")


def require_empty_openpgp(proto, slot_tag):
    expect_status(lambda: proto.send_apdu(0, 0x47, 0x81, 0, bytes([slot_tag, 0x00])), 0x6A88)


def exercise_openpgp_25519(connection, _serial):
    proto = openpgp(connection)
    require_empty_openpgp(proto, 0xA4)
    require_empty_openpgp(proto, 0xB8)
    admin_pin = getpass("OpenPGP admin PIN (existing): ").encode()
    user_pin = getpass("OpenPGP user PIN (existing): ").encode()
    proto.send_apdu(0, 0x20, 0, 0x83, admin_pin)
    try:
        proto.send_apdu(0, 0xDA, 0, 0xC3, PGP_ED25519_ALG)
        tpl_ed = proto.send_apdu(0, 0x47, 0x80, 0, b"\xa4\x00")
        require(len(tpl_ed) == 37 and tpl_ed.startswith(bytes.fromhex("7f49228620")),
                "Invalid OpenPGP Ed25519 public key template")
        pub_ed = ed25519.Ed25519PublicKey.from_public_bytes(tpl_ed[5:])
        require(proto.send_apdu(0, 0x47, 0x81, 0, b"\xa4\x00") == tpl_ed, "OpenPGP Ed25519 readback mismatch")
        proto.send_apdu(0, 0x20, 0, 0x82, user_pin)
        for message in (b"short", bytes(range(128))):
            pub_ed.verify(proto.send_apdu(0, 0x88, 0, 0, message), message)

        sk_ed = ed25519.Ed25519PrivateKey.generate()
        seed = sk_ed.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
        proto.send_apdu(0, 0x20, 0, 0x83, admin_pin)
        proto.send_apdu(0, 0xDB, 0x3F, 0xFF, build_pgp_import(0xA4, seed))
        require(proto.send_apdu(0, 0x47, 0x81, 0, b"\xa4\x00")[5:] == sk_ed.public_key().public_bytes_raw(),
                "OpenPGP imported Ed25519 public key mismatch")
        proto.send_apdu(0, 0x20, 0, 0x82, user_pin)
        sig_imp = proto.send_apdu(0, 0x88, 0, 0, b"imported-pgp-ed25519")
        sk_ed.public_key().verify(sig_imp, b"imported-pgp-ed25519")

        proto.send_apdu(0, 0x20, 0, 0x83, admin_pin)
        proto.send_apdu(0, 0xDA, 0, 0xC2, PGP_X25519_ALG)
        tpl_x = proto.send_apdu(0, 0x47, 0x80, 0, b"\xb8\x00")
        require(len(tpl_x) == 37 and tpl_x.startswith(bytes.fromhex("7f49228620")),
                "Invalid OpenPGP X25519 public key template")
        pub_x = x25519.X25519PublicKey.from_public_bytes(tpl_x[5:])
        peer = x25519.X25519PrivateKey.generate()
        proto.send_apdu(0, 0x20, 0, 0x82, user_pin)
        shared = proto.send_apdu(0, 0x2A, 0x80, 0x86, bytes.fromhex("a6257f49228620") + peer.public_key().public_bytes_raw())
        require(shared == peer.exchange(pub_x), "OpenPGP X25519 ECDH mismatch")

        sk_x = x25519.X25519PrivateKey.generate()
        scalar_be = sk_x.private_bytes(
            serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())[::-1]
        proto.send_apdu(0, 0x20, 0, 0x83, admin_pin)
        proto.send_apdu(0, 0xDB, 0x3F, 0xFF, build_pgp_import(0xB8, scalar_be))
        require(proto.send_apdu(0, 0x47, 0x81, 0, b"\xb8\x00")[5:] == sk_x.public_key().public_bytes_raw(),
                "OpenPGP imported X25519 public key mismatch")
        peer2 = x25519.X25519PrivateKey.generate()
        proto.send_apdu(0, 0x20, 0, 0x82, user_pin)
        shared_imp = proto.send_apdu(0, 0x2A, 0x80, 0x86, bytes.fromhex("a6257f49228620") + peer2.public_key().public_bytes_raw())
        require(shared_imp == peer2.exchange(sk_x.public_key()), "OpenPGP imported X25519 ECDH mismatch")

        proto.send_apdu(0, 0x20, 0, 0x83, admin_pin)
        for mode in (1, 3, 0):
            proto.send_apdu(0, 0xDA, 0, 0xD8, bytes([mode, 0x20]))
            require(bytes([0xD8, 0x02, mode, 0x20]) in proto.send_apdu(0, 0xCA, 0, 0x6E),
                    f"OpenPGP UIF mode {mode} not reflected in 6E")
    finally:
        proto.select(PGP_AID)
        proto.send_apdu(0, 0x20, 0, 0x83, admin_pin)
        proto.send_apdu(0, 0xDA, 0, 0xD8, bytes([0, 0x20]))
        proto.send_apdu(0, 0xDA, 0, 0xC3, PGP_P256_SIG_AUT_ALG)
        proto.send_apdu(0, 0xDA, 0, 0xC2, PGP_P256_DEC_ALG)
    print("PASS OpenPGP: AUT Ed25519 & DEC X25519 generate/import/auth/ECDH, UIF 1/3/0, restored empty P-256")


def _pgp_ec_public_point(template, width):
    header = bytes.fromhex("7f49638661") if width == 48 else bytes.fromhex("7f498188868185")
    point_len = width * 2 + 1
    require(len(template) == len(header) + point_len and template.startswith(header),
            f"Invalid OpenPGP NIST public key template (len={len(template)})")
    return template[len(header):]


def _pgp_ec_verify(pub_key, digest, hash_alg, raw_sig, width):
    require(len(raw_sig) == width * 2, f"Unexpected ECDSA signature length {len(raw_sig)}; expected {width * 2}")
    r = int.from_bytes(raw_sig[:width], "big")
    s = int.from_bytes(raw_sig[width:], "big")
    pub_key.verify(utils.encode_dss_signature(r, s), digest, ec.ECDSA(utils.Prehashed(hash_alg)))


def exercise_openpgp_nist(connection, _serial):
    proto = openpgp(connection)
    for tag in (0xB6, 0xB8, 0xA4):
        require_empty_openpgp(proto, tag)
    admin_pin = getpass("OpenPGP admin PIN (existing): ").encode()
    user_pin = getpass("OpenPGP user PIN (existing): ").encode()
    proto.send_apdu(0, 0x20, 0, 0x83, admin_pin)
    try:
        curves = (
            ("P-384", 0x22, 48, ec.SECP384R1(), ((48, hashes.SHA384()), (64, hashes.SHA512())), (32,)),
            ("P-521", 0x23, 66, ec.SECP521R1(), ((64, hashes.SHA512()),), (32, 48)),
        )
        for name, oid_suffix, width, curve, good_hashes, bad_lengths in curves:
            sig_aut_alg = bytes([0x13, 0x2B, 0x81, 0x04, 0x00, oid_suffix])
            dec_alg = bytes([0x12, 0x2B, 0x81, 0x04, 0x00, oid_suffix])

            # SIG (0xB6 / 0xC1) and AUT (0xA4 / 0xC3): generate, readback, digest length checks, sign, import
            for slot_name, attr_tag, slot_tag, pw1_mode, cmd in (
                ("SIG", 0xC1, 0xB6, 0x81, lambda d: proto.send_apdu(0, 0x2A, 0x9E, 0x9A, d)),
                ("AUT", 0xC3, 0xA4, 0x82, lambda d: proto.send_apdu(0, 0x88, 0x00, 0x00, d)),
            ):
                proto.send_apdu(0, 0x20, 0, 0x83, admin_pin)
                proto.send_apdu(0, 0xDA, 0, attr_tag, sig_aut_alg)
                tpl = proto.send_apdu(0, 0x47, 0x80, 0, bytes([slot_tag, 0x00]))
                require(proto.send_apdu(0, 0x47, 0x81, 0, bytes([slot_tag, 0x00])) == tpl,
                        f"OpenPGP {name} {slot_name} readback mismatch")
                pub = ec.EllipticCurvePublicKey.from_encoded_point(curve, _pgp_ec_public_point(tpl, width))
                proto.send_apdu(0, 0x20, 0, pw1_mode, user_pin)
                for bad_len in bad_lengths:
                    expect_status(lambda bl=bad_len: cmd(bytes([0x5A]) * bl), 0x6700)
                for digest_len, hash_alg in good_hashes:
                    digest = bytes(((i + 0x11) & 0xFF) for i in range(digest_len))
                    _pgp_ec_verify(pub, digest, hash_alg, cmd(digest), width)

                sk = ec.generate_private_key(curve)
                scalar = sk.private_numbers().private_value.to_bytes(width, "big")
                proto.send_apdu(0, 0x20, 0, 0x83, admin_pin)
                proto.send_apdu(0, 0xDB, 0x3F, 0xFF, build_pgp_import(slot_tag, scalar))
                tpl_imp = proto.send_apdu(0, 0x47, 0x81, 0, bytes([slot_tag, 0x00]))
                expected_point = sk.public_key().public_bytes(
                    serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
                require(_pgp_ec_public_point(tpl_imp, width) == expected_point,
                        f"OpenPGP imported {name} {slot_name} public key mismatch")
                proto.send_apdu(0, 0x20, 0, pw1_mode, user_pin)
                digest_len, hash_alg = good_hashes[0]
                digest = bytes(((i + 0x33) & 0xFF) for i in range(digest_len))
                _pgp_ec_verify(sk.public_key(), digest, hash_alg, cmd(digest), width)

            # DEC (0xB8 / 0xC2): generate, readback, ECDH, import, ECDH
            proto.send_apdu(0, 0x20, 0, 0x83, admin_pin)
            proto.send_apdu(0, 0xDA, 0, 0xC2, dec_alg)
            tpl_dec = proto.send_apdu(0, 0x47, 0x80, 0, b"\xb8\x00")
            require(proto.send_apdu(0, 0x47, 0x81, 0, b"\xb8\x00") == tpl_dec,
                    f"OpenPGP {name} DEC readback mismatch")
            pub_dec = ec.EllipticCurvePublicKey.from_encoded_point(curve, _pgp_ec_public_point(tpl_dec, width))
            peer1 = ec.generate_private_key(curve)
            peer1_pt = peer1.public_key().public_bytes(
                serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
            proto.send_apdu(0, 0x20, 0, 0x82, user_pin)
            shared1 = proto.send_apdu(0, 0x2A, 0x80, 0x86, ber_tlv(0xA6, ber_tlv(0x7F49, ber_tlv(0x86, peer1_pt))))
            require(shared1 == peer1.exchange(ec.ECDH(), pub_dec), f"OpenPGP {name} DEC ECDH mismatch")

            sk_dec = ec.generate_private_key(curve)
            scalar_dec = sk_dec.private_numbers().private_value.to_bytes(width, "big")
            proto.send_apdu(0, 0x20, 0, 0x83, admin_pin)
            proto.send_apdu(0, 0xDB, 0x3F, 0xFF, build_pgp_import(0xB8, scalar_dec))
            tpl_dec_imp = proto.send_apdu(0, 0x47, 0x81, 0, b"\xb8\x00")
            expected_dec_pt = sk_dec.public_key().public_bytes(
                serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
            require(_pgp_ec_public_point(tpl_dec_imp, width) == expected_dec_pt,
                    f"OpenPGP imported {name} DEC public key mismatch")
            peer2 = ec.generate_private_key(curve)
            peer2_pt = peer2.public_key().public_bytes(
                serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
            proto.send_apdu(0, 0x20, 0, 0x82, user_pin)
            shared2 = proto.send_apdu(0, 0x2A, 0x80, 0x86, ber_tlv(0xA6, ber_tlv(0x7F49, ber_tlv(0x86, peer2_pt))))
            require(shared2 == peer2.exchange(ec.ECDH(), sk_dec.public_key()),
                    f"OpenPGP imported {name} DEC ECDH mismatch")
    finally:
        proto.select(PGP_AID)
        proto.send_apdu(0, 0x20, 0, 0x83, admin_pin)
        proto.send_apdu(0, 0xDA, 0, 0xC1, PGP_P256_SIG_AUT_ALG)
        proto.send_apdu(0, 0xDA, 0, 0xC2, PGP_P256_DEC_ALG)
        proto.send_apdu(0, 0xDA, 0, 0xC3, PGP_P256_SIG_AUT_ALG)
    print("PASS OpenPGP: P-384 & P-521 SIG/AUT/DEC generate/import/sign/ECDH & digest-length checks, restored empty P-256")


def exercise_openpgp_rsa(connection, _serial):
    proto = openpgp(connection, extended=True)
    for tag in (0xB6, 0xB8, 0xA4):
        require_empty_openpgp(proto, tag)
    admin_pin = getpass("OpenPGP admin PIN (existing): ").encode()
    user_pin = getpass("OpenPGP user PIN (existing): ").encode()
    proto.send_apdu(0, 0x20, 0, 0x83, admin_pin)
    message = b"SteadKey OpenPGP RSA regression"
    digest_info = bytes.fromhex("3031300d060960864801650304020105000420") + sha256(message).digest()
    exponent = b"\x01\x00\x01"
    try:
        for bits in (2048, 3072, 4096):
            priv = rsa.generate_private_key(65537, bits)
            nums = priv.private_numbers()
            width = bits // 8
            p_bytes = nums.p.to_bytes(width // 2, "big")
            q_bytes = nums.q.to_bytes(width // 2, "big")
            expected_pub = ber_tlv(0x7F49, ber_tlv(0x81, nums.public_numbers.n.to_bytes(width, "big")) +
                                   ber_tlv(0x82, exponent))
            expected_sig = priv.sign(message, padding.PKCS1v15(), hashes.SHA256())
            attr = struct.pack(">BHHB", 1, bits, 17, 0)
            proto.send_apdu(0, 0x20, 0, 0x83, admin_pin)
            for idx, role in enumerate((0xB6, 0xB8, 0xA4)):
                proto.send_apdu(0, 0xDA, 0, 0xC1 + idx, attr)
                require(proto.send_apdu(0, 0xCA, 0, 0xC1 + idx) == attr, f"OpenPGP RSA-{bits} attr mismatch")
                proto.send_apdu(0, 0xDB, 0x3F, 0xFF, build_pgp_rsa_import(role, exponent, p_bytes, q_bytes))
                require(proto.send_apdu(0, 0x47, 0x81, 0, bytes([role, 0])) == expected_pub,
                        f"OpenPGP RSA-{bits} public key mismatch on {role:02x}")
            proto.send_apdu(0, 0x20, 0, 0x81, user_pin)
            require(proto.send_apdu(0, 0x2A, 0x9E, 0x9A, digest_info) == expected_sig,
                    f"OpenPGP RSA-{bits} signature mismatch")
            proto.send_apdu(0, 0x20, 0, 0x82, user_pin)
            require(proto.send_apdu(0, 0x88, 0, 0, digest_info) == expected_sig,
                    f"OpenPGP RSA-{bits} auth signature mismatch")
            limit = bytes([0x5A]) * (bits // 20)
            encoded = b"\x00\x01" + b"\xff" * (width - 3 - len(limit)) + b"\x00" + limit
            expected_limit = pow(int.from_bytes(encoded, "big"), nums.d, nums.public_numbers.n).to_bytes(width, "big")
            proto.send_apdu(0, 0x20, 0, 0x81, user_pin)
            expect_status(lambda: proto.send_apdu(0, 0x2A, 0x9E, 0x9A, limit + b"\x00"), 0x6700)
            require(proto.send_apdu(0, 0x2A, 0x9E, 0x9A, limit) == expected_limit,
                    f"OpenPGP RSA-{bits} 40% limit sign mismatch")
            expect_status(lambda: proto.send_apdu(0, 0x88, 0, 0, limit + b"\x00"), 0x6700)
            require(proto.send_apdu(0, 0x88, 0, 0, limit) == expected_limit,
                    f"OpenPGP RSA-{bits} 40% limit auth mismatch")
            ciphertext = priv.public_key().encrypt(message, padding.PKCS1v15())
            require(proto.send_apdu(0, 0x2A, 0x80, 0x86, b"\x00" + ciphertext) == message,
                    f"OpenPGP RSA-{bits} decrypt mismatch")
            expect_status(lambda: proto.send_apdu(0, 0x2A, 0x80, 0x86, bytes(width + 1)), 0x6A80)

        attr2048 = struct.pack(">BHHB", 1, 2048, 17, 0)
        proto.send_apdu(0, 0x20, 0, 0x83, admin_pin)
        proto.send_apdu(0, 0xDA, 0, 0xC1, attr2048)
        tpl = proto.send_apdu(0, 0x47, 0x80, 0, b"\xb6\x00")
        require(len(tpl) == 270 and tpl.startswith(bytes.fromhex("7f4982010981820100")),
                "Invalid OpenPGP generated RSA-2048 public template")
        require(proto.send_apdu(0, 0x47, 0x81, 0, b"\xb6\x00") == tpl, "OpenPGP generated RSA-2048 readback mismatch")
        modulus = int.from_bytes(tpl[9:265], "big")
        gen_pub = rsa.RSAPublicNumbers(65537, modulus).public_key()
        proto.send_apdu(0, 0x20, 0, 0x81, user_pin)
        gen_sig = proto.send_apdu(0, 0x2A, 0x9E, 0x9A, digest_info)
        gen_pub.verify(gen_sig, message, padding.PKCS1v15(), hashes.SHA256())
    finally:
        proto.select(PGP_AID)
        proto.send_apdu(0, 0x20, 0, 0x83, admin_pin)
        proto.send_apdu(0, 0xDA, 0, 0xC1, PGP_P256_SIG_AUT_ALG)
        proto.send_apdu(0, 0xDA, 0, 0xC2, PGP_P256_DEC_ALG)
        proto.send_apdu(0, 0xDA, 0, 0xC3, PGP_P256_SIG_AUT_ALG)
    print("PASS OpenPGP: RSA 2048/3072/4096 import/sign/auth/decrypt (incl. 40% limit), RSA-2048 generate; restored empty P-256")


def exercise_openpgp_kdf(connection, _serial):
    import hashlib
    proto = openpgp(connection)
    none = bytes.fromhex("810100")
    require(proto.send_apdu(0, 0xCA, 0, 0xF9) == none, "OpenPGP KDF is already enabled; refusing to overwrite")
    admin_pin = getpass("OpenPGP admin PIN (existing; NOTE KDF toggle resets PINs to factory defaults): ").encode()
    active_admin = admin_pin
    proto.send_apdu(0, 0x20, 0, 0x83, admin_pin)
    try:
        for alg, digest_fn, salt_count in ((8, hashlib.sha256, 3), (10, hashlib.sha512, 1)):
            salts = [os.urandom(8) for _ in range(salt_count)]

            def derive(index, pin_bytes):
                data = salts[index % salt_count] + pin_bytes
                return digest_fn((data * (65536 // len(data) + 1))[:65536]).digest()

            user = derive(0, b"123456")
            admin = derive(2, b"12345678")
            changed = derive(0, b"111111a")
            reset_code = derive(1, b"111111a")
            params = ber_tlv(0x81, b"\x03") + ber_tlv(0x82, bytes([alg])) + ber_tlv(0x83, (65536).to_bytes(4, "big"))
            params += b"".join(ber_tlv(0x84 + i, value) for i, value in enumerate(salts))
            kdf_payload = params + ber_tlv(0x87, user) + ber_tlv(0x88, admin)
            proto.send_apdu(0, 0xDA, 0, 0xF9, kdf_payload)
            active_admin = admin
            require(proto.send_apdu(0, 0xCA, 0, 0xF9) ==
                    params + ber_tlv(0x87, bytes(len(user))) + ber_tlv(0x88, bytes(len(admin))),
                    f"OpenPGP KDF alg {alg} readback did not mask PIN hashes")
            expect_status(lambda: proto.send_apdu(0, 0x20, 0, 0x81, b"123456"), 0x63C2)
            proto.send_apdu(0, 0x20, 0, 0x81, user)
            proto.send_apdu(0, 0x20, 0, 0x83, admin)
            expect_status(lambda: proto.send_apdu(0, 0x24, 0, 0x81, user + changed[:-1]), 0x6700)
            proto.send_apdu(0, 0x24, 0, 0x81, user + changed)
            proto.send_apdu(0, 0x20, 0, 0x82, changed)
            proto.send_apdu(0, 0xDA, 0, 0xD3, reset_code)
            proto.send_apdu(0, 0x2C, 0, 0x81, reset_code + user)
            proto.send_apdu(0, 0x20, 0, 0x82, user)
    finally:
        proto.select(PGP_AID)
        proto.send_apdu(0, 0x20, 0, 0x83, active_admin)
        proto.send_apdu(0, 0xDA, 0, 0xF9, none)
        require(proto.send_apdu(0, 0xCA, 0, 0xF9) == none, "OpenPGP KDF was not restored to disabled")
    print("PASS OpenPGP: KDF (0xF9) SHA-256 (3 salts) and SHA-512 (1 salt), masked readback, PIN change/reset, restored disabled")


def exercise_openpgp_touch(connection, _serial):
    proto = openpgp(connection)
    require_empty_openpgp(proto, 0xA4)
    admin_pin = getpass("OpenPGP admin PIN (existing): ").encode()
    user_pin = getpass("OpenPGP user PIN (existing): ").encode()
    proto.send_apdu(0, 0x20, 0, 0x83, admin_pin)
    try:
        proto.send_apdu(0, 0xDA, 0, 0xC3, PGP_ED25519_ALG)
        tpl = proto.send_apdu(0, 0x47, 0x80, 0, b"\xa4\x00")
        pub = ed25519.Ed25519PublicKey.from_public_bytes(tpl[5:])

        proto.send_apdu(0, 0xDA, 0, 0xD8, bytes([1, 0x20]))
        proto.send_apdu(0, 0x20, 0, 0x82, user_pin)
        print("Press and release BOOT to confirm OpenPGP Ed25519 UIF=On auth", flush=True)
        msg1 = b"OpenPGP Ed25519 UIF On"
        pub.verify(proto.send_apdu(0, 0x88, 0, 0, msg1), msg1)

        proto.send_apdu(0, 0x20, 0, 0x83, admin_pin)
        proto.send_apdu(0, 0xDA, 0, 0xD8, bytes([3, 0x20]))
        proto.send_apdu(0, 0x20, 0, 0x82, user_pin)
        print("Press and release BOOT to confirm OpenPGP Ed25519 UIF=Cached auth #1", flush=True)
        msg2 = b"OpenPGP Ed25519 UIF Cached 1"
        pub.verify(proto.send_apdu(0, 0x88, 0, 0, msg2), msg2)

        start = monotonic()
        msg3 = b"OpenPGP Ed25519 UIF Cached 2"
        pub.verify(proto.send_apdu(0, 0x88, 0, 0, msg3), msg3)
        elapsed = monotonic() - start
        require(elapsed < 2.0, f"Expected cached OpenPGP touch (<2s), took {elapsed:.2f}s")
    finally:
        proto.select(PGP_AID)
        proto.send_apdu(0, 0x20, 0, 0x83, admin_pin)
        proto.send_apdu(0, 0xDA, 0, 0xD8, bytes([0, 0x20]))
        proto.send_apdu(0, 0xDA, 0, 0xC3, PGP_P256_SIG_AUT_ALG)
    print(f"PASS OpenPGP: Ed25519 UIF=On and UIF=Cached (#2 auto-passed in {elapsed * 1000:.0f} ms); restored")


def _build_large_test_cert(public_key):
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "SteadKey PIV Large Cert Test")])
    now = datetime.datetime.now(datetime.timezone.utc)
    # Pad SAN with DNS entries so DER exceeds 1600 B while TLV object stays <= 2560 B.
    sans = [x509.DNSName(f"node-{i:02d}-steadkey-regression.example.invalid") for i in range(28)]
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName(sans), critical=False)
        .sign(rsa.generate_private_key(65537, 2048), hashes.SHA256())
    )
    der = cert.public_bytes(serialization.Encoding.DER)
    require(1600 < len(der) <= 2547, f"Unexpected large test cert DER length: {len(der)}")
    return cert


def pgp_auth_touch(proto):
    app = Tlv.unpack(0x6E, proto.send_apdu(0, 0xCA, 0, 0x6E))
    value = Tlv.parse_dict(Tlv.parse_dict(app)[0x73])[0xD8]
    require(value in (b"\x00 ", b"\x01 ", b"\x03 "), "Refusing to change fixed or unknown touch policy")
    return value[0]


def exercise_ykman_cli(connection, serial):
    info = usb_info(connection)
    require(bool(info.config.enabled_capabilities.get(TRANSPORT.USB, CAPABILITY(0)) & CAPABILITY.OPENPGP),
            "openpgp is not enabled over USB")
    piv = PivSession(connection)
    require_empty_piv(piv, SLOT.CARD_AUTH)
    require_empty_piv(piv, SLOT.KEY_MANAGEMENT)
    original_touch = pgp_auth_touch(openpgp(connection))
    touch_started = False
    mgmt_hex = getpass("PIV management key in hex (existing): ")
    pgp_admin = getpass("OpenPGP admin PIN (existing): ")
    connection.close()
    try:
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            for slot, alg, pub_type in (("9e", "ED25519", ed25519.Ed25519PublicKey),
                                        ("9d", "X25519", x25519.X25519PublicKey)):
                pub_path = tmp / f"{slot}.pub"
                att_path = tmp / f"{slot}.att"
                run_ykman(serial, "piv", "keys", "generate", "-m", mgmt_hex, "-a", alg,
                          "--pin-policy", "NEVER", "--touch-policy", "NEVER", slot, str(pub_path))
                try:
                    require(alg in run_ykman(serial, "piv", "keys", "info", slot), f"ykman piv keys info missing {alg}")
                    run_ykman(serial, "piv", "keys", "attest", slot, str(att_path))
                    cert = x509.load_pem_x509_certificate(att_path.read_bytes())
                    require(isinstance(cert.public_key(), pub_type), f"ykman attested wrong key type for {alg}")
                finally:
                    run_ykman(serial, "piv", "keys", "delete", "-m", mgmt_hex, slot)

            # Verify ykman imports and exports a >1600 B X.509 certificate over extended APDU.
            cert_key = ec.generate_private_key(ec.SECP256R1())
            large_cert = _build_large_test_cert(cert_key.public_key())
            cert_in = tmp / "large-9e.pem"
            cert_out = tmp / "large-9e-out.pem"
            cert_in.write_bytes(large_cert.public_bytes(serialization.Encoding.PEM))
            with connect(find_reader(serial), exclusive=True) as fresh:
                require_empty_piv(PivSession(fresh), SLOT.CARD_AUTH)
            try:
                run_ykman(serial, "piv", "certificates", "import", "-m", mgmt_hex, "9e", str(cert_in))
                run_ykman(serial, "piv", "certificates", "export", "9e", str(cert_out))
                exported = x509.load_pem_x509_certificate(cert_out.read_bytes())
                require(exported.public_bytes(serialization.Encoding.DER) ==
                        large_cert.public_bytes(serialization.Encoding.DER),
                        "ykman exported large PIV certificate mismatch")
            finally:
                with connect(find_reader(serial), exclusive=True) as fresh:
                    try:
                        current = PivSession(fresh).get_certificate(SLOT.CARD_AUTH)
                    except ApduError as exc:
                        if exc.sw != 0x6A82:
                            raise
                        current = None
                if current is not None:
                    require(current == large_cert, "Refusing to delete an unrelated certificate in 9E")
                    run_ykman(serial, "piv", "certificates", "delete", "-m", mgmt_hex, "9e")
                with connect(find_reader(serial), exclusive=True) as fresh:
                    require_empty_piv(PivSession(fresh), SLOT.CARD_AUTH)

            for policy, expected in (("on", 1), ("cached", 3), ("off", 0)):
                run_ykman(serial, "openpgp", "keys", "set-touch", "-f", "-a", pgp_admin, "aut", policy)
                touch_started = True
                reader = find_reader(serial)
                with connect(reader, exclusive=True) as fresh:
                    proto = openpgp(fresh)
                    require(pgp_auth_touch(proto) == expected,
                            f"ykman set-touch {policy} not reflected in OpenPGP 6E")
    finally:
        if touch_started:
            with connect(find_reader(serial), exclusive=True) as fresh:
                current_touch = pgp_auth_touch(openpgp(fresh))
            if current_touch != original_touch:
                policy = {0: "off", 1: "on", 3: "cached"}[original_touch]
                run_ykman(serial, "openpgp", "keys", "set-touch", "-f", "-a", pgp_admin, "aut", policy)
                with connect(find_reader(serial), exclusive=True) as fresh:
                    require(pgp_auth_touch(openpgp(fresh)) == original_touch, "Touch policy restore failed")
    print("PASS ykman CLI: PIV ED25519/X25519 generate/info/attest/delete, large cert import/export, and OpenPGP set-touch on/cached/off")


READERS = {"ccid": check_ccid, "oath": check_oath, "piv": check_piv, "openpgp": check_openpgp}
EXERCISES = {
    "oath-account": lambda conn, _serial: exercise_oath(conn),
    "piv-key": lambda conn, _serial: exercise_piv(conn),
    "piv-25519": exercise_piv_25519,
    "piv-rsa-p384": exercise_piv_rsa_p384,
    "piv-touch": exercise_piv_touch,
    "piv-retries": exercise_piv_retries,
    "openpgp-init-sign": lambda conn, _serial: exercise_openpgp(conn),
    "openpgp-25519": exercise_openpgp_25519,
    "openpgp-nist": exercise_openpgp_nist,
    "openpgp-rsa": exercise_openpgp_rsa,
    "openpgp-kdf": exercise_openpgp_kdf,
    "openpgp-touch": exercise_openpgp_touch,
    "ykman-cli": exercise_ykman_cli,
}


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--serial", type=int, help="Exact USB application serial")
    parser.add_argument("--self-test", action="store_true", help="Test this driver offline; no device access")
    parser.add_argument("--only", choices=(*READ_CASES, *WRITE_CASES), help="By default, read-test all enabled card applications")
    parser.add_argument("--apply", action="store_true", help="Allow one explicitly selected write case on an isolated test board")
    args = parser.parse_args(argv)
    if args.self_test:
        if args.serial is not None or args.only or args.apply:
            parser.error("--self-test cannot be combined with device arguments")
        return args
    if args.serial is None or not 0 < args.serial <= 0xFFFFFFFF:
        parser.error("--serial must be a nonzero uint32 USB application serial")
    if args.apply and args.only not in WRITE_CASES:
        parser.error("--apply requires --only " + ", ".join(WRITE_CASES))
    return args


def run(args):
    if args.only in WRITE_CASES and not args.apply:
        print(f"PLAN only: USB serial {args.serial}, {args.only}; no device access. Add --apply to run.")
        return
    reader = find_reader(args.serial)
    with connect(reader, exclusive=args.only in WRITE_CASES) as connection:
        info = usb_info(connection)
        require(info.serial == args.serial, "USB reader changed after discovery")
        enabled = info.config.enabled_capabilities.get(TRANSPORT.USB, CAPABILITY(0))
        if args.only in WRITE_CASES:
            app = WRITE_CASES[args.only]
            require(enabled & APPS[app], f"{app} is not enabled over USB")
            EXERCISES[args.only](connection, args.serial)
            return
        failures = []
        for case in (args.only,) if args.only else READ_CASES:
            if case in APPS and not enabled & APPS[case]:
                if args.only:
                    raise AssertionError(f"{case} is not enabled over USB")
                print(f"NOT COVERED {case}: not enabled over USB")
                continue
            try:
                READERS[case](connection, args.serial)
            except Exception as exc:
                failures.append(case)
                print(f"FAIL {case}: {exc}", file=sys.stderr)
        require(not failures, "USB card cases failed: " + ", ".join(failures))


if __name__ == "__main__":
    options = parse_args()
    if options.self_test:
        import unittest

        result = unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromName("usb_cards_driver_test"))
        sys.exit(0 if result.wasSuccessful() else 1)
    run(options)
