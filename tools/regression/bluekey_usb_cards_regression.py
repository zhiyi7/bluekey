# /// script
# requires-python = ">=3.11"
# dependencies = ["pyscard>=2,<3", "yubikey-manager>=5,<6"]
# ///
"""Shared real-device PC/SC regression for BlueKey USB card applications."""

import argparse
from contextlib import contextmanager
from getpass import getpass
from hashlib import sha256
from secrets import token_hex
import sys

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
from smartcard.ExclusiveConnectCardConnection import ExclusiveConnectCardConnection
from smartcard.Exceptions import CardConnectionException, NoCardException
from smartcard.System import readers
from ykman.pcsc import ScardSmartCardConnection
from yubikit.core import ApplicationNotAvailableError, TRANSPORT
from yubikit.core.smartcard import ApduError, SmartCardProtocol
from yubikit.management import CAPABILITY, ManagementSession
from yubikit.oath import CredentialData, HASH_ALGORITHM, OATH_TYPE, OathSession
from yubikit.piv import KEY_TYPE, PIN_POLICY, SLOT, TOUCH_POLICY, PivSession


PGP_AID = bytes.fromhex("d27600012401")
TEST_ISSUER = "BlueKey Regression"
SEED = b"12345678901234567890"
APPS = {"oath": CAPABILITY.OATH, "piv": CAPABILITY.PIV, "openpgp": CAPABILITY.OPENPGP}
READ_CASES = ("ccid", *APPS)
WRITE_CASES = {"oath-account": "oath", "piv-key": "piv", "openpgp-init-sign": "openpgp"}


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
        connection.close()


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


def openpgp(connection):
    proto = SmartCardProtocol(connection)
    proto.select(PGP_AID)
    aid = proto.send_apdu(0, 0xCA, 0, 0x4F)
    require(len(aid) == 16 and aid.startswith(PGP_AID), "Invalid OpenPGP application identifier")
    return proto


def signature_count(proto):
    data = proto.send_apdu(0, 0xCA, 0, 0x7A)
    require(len(data) == 7 and data[:4] == b"\x7a\x05\x93\x03", "Invalid OpenPGP signature counter object")
    return int.from_bytes(data[4:], "big")


def check_openpgp(connection, _serial):
    proto = openpgp(connection)
    require(bool(proto.send_apdu(0, 0xCA, 0, 0x6E)), "Missing OpenPGP application data")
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
        message = b"BlueKey regression: temporary PIV card authentication"
        public.verify(piv.sign(slot, KEY_TYPE.ECCP256, message, hashes.SHA256()), message, ec.ECDSA(hashes.SHA256()))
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
    # The preflight verifies both PINs before committing the new key.
    print("OpenPGP: generating a key in the empty signing slot; the test key will remain on this board.", flush=True)
    template = proto.send_apdu(0, 0x47, 0x80, 0, signing)
    require(len(template) == 70 and template.startswith(bytes.fromhex("7f49438641")), "Invalid OpenPGP P-256 public key")
    public = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), template[5:])
    require(proto.send_apdu(0, 0x47, 0x81, 0, signing) == template, "OpenPGP public key read-back mismatch")
    before = signature_count(proto)
    digest = sha256(b"BlueKey regression: OpenPGP test signature").digest()
    proto.send_apdu(0, 0x20, 0, 0x81, pin)
    signature = proto.send_apdu(0, 0x2A, 0x9E, 0x9A, digest)
    require(len(signature) == 64, "Invalid OpenPGP P-256 signature")
    der = utils.encode_dss_signature(int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big"))
    public.verify(der, digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
    require(signature_count(proto) == before + 1, "OpenPGP signature counter did not increment")
    print("PASS OpenPGP: generate in empty signing slot, verify signature and counter; test key intentionally retained")


READERS = {"ccid": check_ccid, "oath": check_oath, "piv": check_piv, "openpgp": check_openpgp}
EXERCISES = {"oath-account": exercise_oath, "piv-key": exercise_piv, "openpgp-init-sign": exercise_openpgp}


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
        parser.error("--apply requires --only oath-account, piv-key or openpgp-init-sign")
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
            EXERCISES[args.only](connection)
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
