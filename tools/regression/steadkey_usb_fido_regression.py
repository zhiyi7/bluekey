#!/usr/bin/env python3
# /// script
# requires-python = ">=3.11"
# dependencies = ["fido2>=2,<3"]
# ///
"""Exercise an actual SteadKey USB FIDO2 or U2F device using python-fido2."""

import argparse
from hashlib import sha256
from getpass import getpass
from secrets import token_bytes
from threading import Event
from time import monotonic, sleep

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from fido2.cose import EdDSA
from fido2.ctap import CtapError, STATUS
from fido2.ctap1 import APDU, ApduError, Ctap1
from fido2.ctap2 import ClientPin, CredentialManagement, Ctap2
from fido2.ctap2.pin import PinProtocolV1, PinProtocolV2
from fido2.hid import list_descriptors, open_device


RP = "steadkey-usb-regression.invalid"
STEADKEY_AAGUID = bytes.fromhex("6885e12d559c49cbab952b3d37438f01")


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def check_transport(device, ctap):
    payload = token_bytes(7609)
    require(device.ping(payload) == payload, "Maximum-size CTAPHID ping mismatch")
    info = ctap.get_info()
    require(bytes(info.aaguid) == STEADKEY_AAGUID, "Unexpected AAGUID")
    require(info.transports == ["usb"] and "FIDO_2_1" in info.versions and "FIDO_2_3" in info.versions,
            "Unexpected CTAP versions/transport")
    require(info.options.get("credMgmt") is True, "Missing credential management")
    require(info.options.get("perCredMgmtRO") is True, "Missing persistent read-only credential management")
    require(isinstance(info.options.get("alwaysUv"), bool), "Missing or invalid USB alwaysUv setting")
    require(info.pin_uv_protocols == [2, 1], "Missing PIN/UV protocol negotiation")
    print("PASS native HID, maximum-size fragmented CTAPHID ping, canonical GetInfo", flush=True)


def check_selection(ctap):
    # Chromium sends authenticatorSelection before showing or collecting a PIN.
    # An invalid payload must fail without asking the user to touch.
    try:
        ctap.send_cbor(0x0B, {})
    except CtapError as error:
        require(error.code == CtapError.ERR.INVALID_LENGTH, f"Unexpected selection error: {error}")
    else:
        raise RuntimeError("Selection accepted an input payload")

    event = Event()

    def cancel_on_touch(status):
        if status == STATUS.UPNEEDED:
            event.set()

    try:
        ctap.send_cbor(0x0B, event=event, on_keepalive=cancel_on_touch)
    except CtapError as error:
        require(event.is_set() and error.code == CtapError.ERR.KEEPALIVE_CANCEL,
                f"Expected selection keepalive cancellation, received {error}")
    else:
        raise RuntimeError("Selection succeeded without user presence")
    print("PASS USB authenticator selection requests a touch before PIN and honors cancellation", flush=True)


def check_large_blob_limits(ctap):
    require(ctap.info.options.get("largeBlobs") is True and ctap.info.max_large_blob == 1024
            and ctap.info.max_msg_size == 2048, "Unexpected SteadKey largeBlobs capabilities")
    require(ctap.send_cbor(0x0C, {1: 0, 3: 0}) == {1: b""}, "Expected zero-length largeBlobs read")
    # No token is requested. All probes must fail before a write can start.
    for args, status in (({2: bytes(500), 3: 0, 4: 1025}, 0x18),
                         ({2: bytes(1025), 3: 0, 4: 1025}, 0x18),
                         ({2: bytes(1985), 3: 0, 4: 1985}, 0x03),
                         ({1: 1985, 3: 0}, 0x03)):
        try:
            ctap.send_cbor(0x0C, args)
        except CtapError as error:
            require(error.code == status, f"Unexpected largeBlobs error: {error}")
        else:
            raise AssertionError("Oversized largeBlobs request accepted")


def check_pin_agreement(ctap):
    retries_before = ctap.client_pin(1, 1)[3]
    for version in (1, 2):
        agreement = ctap.client_pin(version, 2)[1]
        require(agreement[1] == 2 and agreement[3] == -25 and agreement[-1] == 1 and
                len(agreement[-2]) == 32 and len(agreement[-3]) == 32,
                f"Unexpected PIN protocol {version} P-256 agreement key")
        require(ctap.client_pin(version, 1)[3] == retries_before, f"PIN protocol {version} retry reporting")
    try:
        ctap.client_pin(3, 2)
    except CtapError as error:
        require(error.code == CtapError.ERR.INVALID_OPTION, f"Unexpected unsupported-protocol response: {error}")
    else:
        raise RuntimeError("Unsupported PIN/UV protocol was accepted")
    require(ctap.client_pin(2, 1)[3] == retries_before, "Unknown protocol must not consume a PIN attempt")
    print("PASS ClientPIN protocols 1 and 2, retry reporting and safe rejection of an unknown version", flush=True)


def sealed_credential_data(registration):
    credential = registration.auth_data.credential_data
    require(credential is not None and credential.credential_id.startswith(b"SKNR"),
            "Expected a SteadKey non-resident credential ID")
    return credential


def make_credential(ctap, pin, callback, event=None, extensions=None, algorithm=-7, rk=True):
    protocol = PinProtocolV2()
    token = ClientPin(ctap, protocol).get_pin_token(pin, ClientPin.PERMISSION.MAKE_CREDENTIAL, RP)
    challenge = token_bytes(32)
    return ctap.make_credential(
        challenge, {"id": RP, "name": "SteadKey USB Regression"},
        {"id": token_bytes(16), "name": "usb-regression"},
        [{"type": "public-key", "alg": algorithm}], extensions=extensions, options={"rk": rk},
        pin_uv_param=protocol.authenticate(token, challenge), pin_uv_protocol=protocol.VERSION,
        event=event, on_keepalive=callback,
    )


def _large_blob_auth_mac(protocol, token, offset, chunk):
    message = b"\xff" * 32 + b"\x0c\x00" + offset.to_bytes(4, "little") + sha256(chunk).digest()
    return protocol.authenticate(token, message)


def check_large_blobs(ctap, pin):
    empty = b"\x80" + sha256(b"\x80").digest()[:16]
    def read_array():
        return ctap.send_cbor(0x0C, {1: 1984, 3: 0})[1]

    first = read_array()
    require(17 <= len(first) <= 1024 and sha256(first[:-16]).digest()[:16] == first[-16:],
            "Invalid serialized large-blob array")
    require(ctap.send_cbor(0x0C, {1: 64, 3: 0})[1] == first[:64], "largeBlobs prefix mismatch")
    require(ctap.send_cbor(0x0C, {1: 1, 3: len(first)})[1] == b"", "Expected empty read at end")
    if first != empty:
        print("SKIP largeBlobs writes: existing non-empty array", flush=True)
        return

    protocol = PinProtocolV2()
    token = ClientPin(ctap, protocol).get_pin_token(pin, ClientPin.PERMISSION.LARGE_BLOB_WRITE)
    oversized = bytes(1025)
    try:
        ctap.send_cbor(0x0C, {
            2: oversized, 3: 0, 4: 1024,
            5: _large_blob_auth_mac(protocol, token, 0, oversized), 6: protocol.VERSION,
        })
    except CtapError as error:
        require(error.code == CtapError.ERR.INVALID_PARAMETER,
                f"Expected INVALID_PARAMETER (0x02) for set>length after auth, got {error}")
    else:
        raise AssertionError("Authenticated largeBlobs set>length was accepted")

    require(read_array() == empty, "Rejected write changed largeBlobs")

    # Synthetic CTAP 2.1 serialized large-blob array: [{1: h'2a'*48, 2: h'0d'*12, 3: 32}] + sha256[:16].
    body = b"\x81\xa3\x01\x58\x30" + b"\x2a" * 48 + b"\x02\x4c" + b"\x0d" * 12 + b"\x03\x18\x20"
    blob = body + sha256(body).digest()[:16]
    total = len(blob)
    split = 37
    try:
        ctap.send_cbor(0x0C, {
            2: blob[:split], 3: 0, 4: total,
            5: _large_blob_auth_mac(protocol, token, 0, blob[:split]), 6: protocol.VERSION,
        })
        require(ctap.send_cbor(0x0C, {1: 64, 3: 0})[1] == empty,
                "Uncommitted largeBlobs chunk modified readable array")
        ctap.send_cbor(0x0C, {
            2: blob[split:], 3: split,
            5: _large_blob_auth_mac(protocol, token, split, blob[split:]), 6: protocol.VERSION,
        })
        require(read_array() == blob, "largeBlobs readback mismatch after chunked write")
    finally:
        current = read_array()
        require(current in (empty, blob), "Refusing to clear unrelated largeBlobs data")
        if current == blob:
            ctap.send_cbor(0x0C, {
                2: empty, 3: 0, 4: len(empty),
                5: _large_blob_auth_mac(protocol, token, 0, empty), 6: protocol.VERSION,
            })
            require(read_array() == empty, "largeBlobs cleanup failed")
    print("PASS largeBlobs authenticated bounds check, chunked write/commit/readback, and restore", flush=True)


def check_ed25519_negative(ctap, pin):
    raw = ctap.send_cbor(0x04)
    require("FIDO_2_3" in raw[1], f"Missing FIDO_2_3 in GetInfo versions: {raw[1]}")
    require("hmac-secret-mc" in raw[2], f"Missing hmac-secret-mc in GetInfo extensions: {raw[2]}")
    algs = [entry["alg"] for entry in raw[10]]
    require({-7, -8, -9, -19, -35}.issubset(algs),
            f"Expected -7, -8, -9, -19 and -35 in GetInfo algorithms: {raw[10]}")

    protocol = PinProtocolV2()
    token = ClientPin(ctap, protocol).get_pin_token(pin, ClientPin.PERMISSION.MAKE_CREDENTIAL, RP)
    challenge = token_bytes(32)
    try:
        ctap.make_credential(
            challenge, {"id": RP, "name": "SteadKey USB Regression"},
            {"id": token_bytes(16), "name": "neg-rs256"},
            [{"type": "public-key", "alg": -257}],
            pin_uv_param=protocol.authenticate(token, challenge), pin_uv_protocol=protocol.VERSION,
        )
    except CtapError as error:
        require(error.code == CtapError.ERR.UNSUPPORTED_ALGORITHM, f"Unexpected RS256 status: {error}")
    else:
        raise RuntimeError("Unsupported RS256 algorithm was accepted")

    key_mc, secret_mc = protocol.encapsulate(ctap.client_pin(protocol.VERSION, 2)[1])
    salt_enc = protocol.encrypt(secret_mc, token_bytes(32))
    bad_proof = bytes(byte ^ 0xFF for byte in protocol.authenticate(secret_mc, salt_enc))
    try:
        ctap.make_credential(
            challenge, {"id": RP, "name": "SteadKey USB Regression"},
            {"id": token_bytes(16), "name": "neg-hmac-mc"},
            [{"type": "public-key", "alg": -8}],
            extensions={"hmac-secret": True, "hmac-secret-mc": {1: key_mc, 2: salt_enc, 3: bad_proof, 4: 2}},
            pin_uv_param=protocol.authenticate(token, challenge), pin_uv_protocol=protocol.VERSION,
        )
    except CtapError as error:
        require(error.code == CtapError.ERR.PIN_AUTH_INVALID, f"Unexpected bad hmac-secret-mc status: {error}")
    else:
        raise RuntimeError("Invalid hmac-secret-mc proof was accepted")
    print("PASS GetInfo(-7/-8/-9/-19/-35, hmac-secret-mc, FIDO_2_3), RS256 rejection, bad hmac-secret-mc rejection", flush=True)


def check_ed25519_touch(ctap, pin):
    protocol = PinProtocolV2()
    client = ClientPin(ctap, protocol)
    salt_plain = token_bytes(32)
    key_mc, secret_mc = protocol.encapsulate(ctap.client_pin(protocol.VERSION, 2)[1])
    salt_enc_mc = protocol.encrypt(secret_mc, salt_plain)
    hmac_mc_in = {1: key_mc, 2: salt_enc_mc, 3: protocol.authenticate(secret_mc, salt_enc_mc), 4: 2}

    print("Ed25519 1/4: registering resident credential with hmac-secret-mc", flush=True)
    registered = make_credential(ctap, pin, touch_prompt, algorithm=-8, rk=True,
                                 extensions={"hmac-secret": True, "hmac-secret-mc": hmac_mc_in})
    auth = registered.auth_data
    credential = auth.credential_data
    require(credential is not None, "Missing Ed25519 resident credential data")
    cose = credential.public_key
    require(isinstance(cose, EdDSA) and cose[1] == 1 and cose[3] == -8 and cose[-1] == 6 and len(cose[-2]) == 32,
            f"Unexpected Ed25519 COSE key: {cose}")
    require(auth.extensions and auth.extensions.get("hmac-secret") is True and "hmac-secret-mc" in auth.extensions,
            f"Missing hmac-secret-mc output: {auth.extensions}")
    output_mc = protocol.decrypt(secret_mc, auth.extensions["hmac-secret-mc"])
    require(len(output_mc) == 32 and any(output_mc), "Unexpected hmac-secret-mc response")
    public_key = ed25519.Ed25519PublicKey.from_public_bytes(cose[-2])
    credential_id = credential.credential_id
    try:
        print("Ed25519 2/4: asserting resident credential with matching hmac-secret salt", flush=True)
        key_ga, secret_ga = protocol.encapsulate(ctap.client_pin(protocol.VERSION, 2)[1])
        salt_enc_ga = protocol.encrypt(secret_ga, salt_plain)
        token_ga = client.get_pin_token(pin, ClientPin.PERMISSION.GET_ASSERTION, RP)
        challenge = token_bytes(32)
        assertion = ctap.get_assertion(
            RP, challenge, [{"type": "public-key", "id": credential_id}],
            extensions={"hmac-secret": {1: key_ga, 2: salt_enc_ga, 3: protocol.authenticate(secret_ga, salt_enc_ga), 4: 2}},
            pin_uv_param=protocol.authenticate(token_ga, challenge), pin_uv_protocol=protocol.VERSION,
            on_keepalive=touch_prompt,
        )
        public_key.verify(assertion.signature, assertion.auth_data + challenge)
        output_ga = protocol.decrypt(secret_ga, assertion.auth_data.extensions["hmac-secret"])
        require(output_ga == output_mc, "GetAssertion hmac-secret did not match MakeCredential hmac-secret-mc")
    finally:
        token_cm = client.get_pin_token(pin, ClientPin.PERMISSION.CREDENTIAL_MGMT)
        CredentialManagement(ctap, protocol, token_cm).delete_cred({"type": "public-key", "id": credential_id})
        print("PASS removed only the temporary Ed25519 resident credential", flush=True)

    print("Ed25519 3/4: registering non-resident (sealed) credential", flush=True)
    registered_nr = make_credential(ctap, pin, touch_prompt, algorithm=-8, rk=False)
    credential_nr = sealed_credential_data(registered_nr)
    require(isinstance(credential_nr.public_key, EdDSA) and
            len(credential_nr.public_key[-2]) == 32, "Missing Ed25519 non-resident credential data")
    public_nr = ed25519.Ed25519PublicKey.from_public_bytes(credential_nr.public_key[-2])

    print("Ed25519 4/4: asserting non-resident (sealed) credential", flush=True)
    token_ga = client.get_pin_token(pin, ClientPin.PERMISSION.GET_ASSERTION, RP)
    challenge_nr = token_bytes(32)
    assertion_nr = ctap.get_assertion(
        RP, challenge_nr, [{"type": "public-key", "id": credential_nr.credential_id}],
        pin_uv_param=protocol.authenticate(token_ga, challenge_nr), pin_uv_protocol=protocol.VERSION,
        on_keepalive=touch_prompt,
    )
    public_nr.verify(assertion_nr.signature, assertion_nr.auth_data + challenge_nr)
    print("PASS Ed25519 resident/hmac-secret-mc match and non-resident (sealed) assertion verified", flush=True)


def check_rfc9864_touch(ctap, pin):
    protocol = PinProtocolV2()
    client = ClientPin(ctap, protocol)
    salt_plain = token_bytes(32)
    key_mc, secret_mc = protocol.encapsulate(ctap.client_pin(protocol.VERSION, 2)[1])
    salt_enc_mc = protocol.encrypt(secret_mc, salt_plain)
    hmac_mc_in = {1: key_mc, 2: salt_enc_mc, 3: protocol.authenticate(secret_mc, salt_enc_mc), 4: 2}

    print("RFC9864 1/4: registering resident ESP256 (-9) with hmac-secret-mc", flush=True)
    registered = make_credential(ctap, pin, touch_prompt, algorithm=-9, rk=True,
                                 extensions={"hmac-secret": True, "hmac-secret-mc": hmac_mc_in})
    auth = registered.auth_data
    credential = auth.credential_data
    require(credential is not None, "Missing ESP256 resident credential data")
    cose = credential.public_key
    require(cose[1] == 2 and cose[3] == -9 and cose[-1] == 1 and
            len(cose[-2]) == 32 and len(cose[-3]) == 32, f"Unexpected ESP256 COSE key: {cose}")
    require(auth.extensions and auth.extensions.get("hmac-secret") is True and "hmac-secret-mc" in auth.extensions,
            f"Missing ESP256 hmac-secret-mc output: {auth.extensions}")
    output_mc = protocol.decrypt(secret_mc, auth.extensions["hmac-secret-mc"])
    require(len(output_mc) == 32 and any(output_mc), "Unexpected ESP256 hmac-secret-mc response")
    public_key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), b"\x04" + cose[-2] + cose[-3])
    credential_id = credential.credential_id
    try:
        print("RFC9864 2/4: asserting resident ESP256 (-9) with matching hmac-secret salt", flush=True)
        key_ga, secret_ga = protocol.encapsulate(ctap.client_pin(protocol.VERSION, 2)[1])
        salt_enc_ga = protocol.encrypt(secret_ga, salt_plain)
        token_ga = client.get_pin_token(pin, ClientPin.PERMISSION.GET_ASSERTION, RP)
        challenge = token_bytes(32)
        assertion = ctap.get_assertion(
            RP, challenge, [{"type": "public-key", "id": credential_id}],
            extensions={"hmac-secret": {1: key_ga, 2: salt_enc_ga, 3: protocol.authenticate(secret_ga, salt_enc_ga), 4: 2}},
            pin_uv_param=protocol.authenticate(token_ga, challenge), pin_uv_protocol=protocol.VERSION,
            on_keepalive=touch_prompt,
        )
        public_key.verify(assertion.signature, assertion.auth_data + challenge, ec.ECDSA(hashes.SHA256()))
        output_ga = protocol.decrypt(secret_ga, assertion.auth_data.extensions["hmac-secret"])
        require(output_ga == output_mc, "ESP256 GetAssertion hmac-secret did not match MakeCredential hmac-secret-mc")
    finally:
        token_cm = client.get_pin_token(pin, ClientPin.PERMISSION.CREDENTIAL_MGMT)
        CredentialManagement(ctap, protocol, token_cm).delete_cred({"type": "public-key", "id": credential_id})
        print("PASS removed only the temporary ESP256 (-9) resident credential", flush=True)

    print("RFC9864 3/4: registering non-resident Ed25519 (-19) credential", flush=True)
    registered_nr = make_credential(ctap, pin, touch_prompt, algorithm=-19, rk=False)
    credential_nr = sealed_credential_data(registered_nr)
    require(credential_nr.public_key[1] == 1 and
            credential_nr.public_key[3] == -19 and credential_nr.public_key[-1] == 6 and
            len(credential_nr.public_key[-2]) == 32, "Missing Ed25519 (-19) non-resident credential data")
    public_nr = ed25519.Ed25519PublicKey.from_public_bytes(credential_nr.public_key[-2])

    print("RFC9864 4/4: asserting non-resident Ed25519 (-19) credential", flush=True)
    token_ga = client.get_pin_token(pin, ClientPin.PERMISSION.GET_ASSERTION, RP)
    challenge_nr = token_bytes(32)
    assertion_nr = ctap.get_assertion(
        RP, challenge_nr, [{"type": "public-key", "id": credential_nr.credential_id}],
        pin_uv_param=protocol.authenticate(token_ga, challenge_nr), pin_uv_protocol=protocol.VERSION,
        on_keepalive=touch_prompt,
    )
    public_nr.verify(assertion_nr.signature, assertion_nr.auth_data + challenge_nr)
    print("PASS RFC 9864 ESP256 (-9) resident/hmac-secret-mc and Ed25519 (-19) non-resident assertion verified",
          flush=True)


def check_es384_touch(ctap, pin):
    protocol = PinProtocolV2()
    client = ClientPin(ctap, protocol)
    salt_plain = token_bytes(32)
    key_mc, secret_mc = protocol.encapsulate(ctap.client_pin(protocol.VERSION, 2)[1])
    salt_enc_mc = protocol.encrypt(secret_mc, salt_plain)
    hmac_mc_in = {1: key_mc, 2: salt_enc_mc, 3: protocol.authenticate(secret_mc, salt_enc_mc), 4: 2}

    print("ES384 1/4: registering resident ES384 (-35) with hmac-secret-mc", flush=True)
    registered = make_credential(ctap, pin, touch_prompt, algorithm=-35, rk=True,
                                 extensions={"hmac-secret": True, "hmac-secret-mc": hmac_mc_in})
    auth = registered.auth_data
    credential = auth.credential_data
    require(credential is not None, "Missing ES384 resident credential data")
    cose = credential.public_key
    require(cose[1] == 2 and cose[3] == -35 and cose[-1] == 2 and
            len(cose[-2]) == 48 and len(cose[-3]) == 48, f"Unexpected ES384 COSE key: {cose}")
    require(auth.extensions and auth.extensions.get("hmac-secret") is True and "hmac-secret-mc" in auth.extensions,
            f"Missing ES384 hmac-secret-mc output: {auth.extensions}")
    output_mc = protocol.decrypt(secret_mc, auth.extensions["hmac-secret-mc"])
    require(len(output_mc) == 32 and any(output_mc), "Unexpected ES384 hmac-secret-mc response")
    public_key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), b"\x04" + cose[-2] + cose[-3])
    credential_id = credential.credential_id
    try:
        print("ES384 2/4: asserting resident ES384 (-35) with matching hmac-secret salt", flush=True)
        key_ga, secret_ga = protocol.encapsulate(ctap.client_pin(protocol.VERSION, 2)[1])
        salt_enc_ga = protocol.encrypt(secret_ga, salt_plain)
        token_ga = client.get_pin_token(pin, ClientPin.PERMISSION.GET_ASSERTION, RP)
        challenge = token_bytes(32)
        assertion = ctap.get_assertion(
            RP, challenge, [{"type": "public-key", "id": credential_id}],
            extensions={"hmac-secret": {1: key_ga, 2: salt_enc_ga, 3: protocol.authenticate(secret_ga, salt_enc_ga), 4: 2}},
            pin_uv_param=protocol.authenticate(token_ga, challenge), pin_uv_protocol=protocol.VERSION,
            on_keepalive=touch_prompt,
        )
        public_key.verify(assertion.signature, assertion.auth_data + challenge, ec.ECDSA(hashes.SHA384()))
        output_ga = protocol.decrypt(secret_ga, assertion.auth_data.extensions["hmac-secret"])
        require(output_ga == output_mc, "ES384 GetAssertion hmac-secret did not match MakeCredential hmac-secret-mc")
    finally:
        token_cm = client.get_pin_token(pin, ClientPin.PERMISSION.CREDENTIAL_MGMT)
        CredentialManagement(ctap, protocol, token_cm).delete_cred({"type": "public-key", "id": credential_id})
        print("PASS removed only the temporary ES384 (-35) resident credential", flush=True)

    print("ES384 3/4: registering non-resident ES384 (-35) credential", flush=True)
    registered_nr = make_credential(ctap, pin, touch_prompt, algorithm=-35, rk=False)
    credential_nr = sealed_credential_data(registered_nr)
    require(credential_nr.public_key[1] == 2 and
            credential_nr.public_key[3] == -35 and credential_nr.public_key[-1] == 2 and
            len(credential_nr.public_key[-2]) == 48 and len(credential_nr.public_key[-3]) == 48,
            "Missing ES384 (-35) non-resident credential data")
    public_nr = ec.EllipticCurvePublicKey.from_encoded_point(
        ec.SECP384R1(), b"\x04" + credential_nr.public_key[-2] + credential_nr.public_key[-3])

    print("ES384 4/4: asserting non-resident ES384 (-35) credential", flush=True)
    token_ga = client.get_pin_token(pin, ClientPin.PERMISSION.GET_ASSERTION, RP)
    challenge_nr = token_bytes(32)
    assertion_nr = ctap.get_assertion(
        RP, challenge_nr, [{"type": "public-key", "id": credential_nr.credential_id}],
        pin_uv_param=protocol.authenticate(token_ga, challenge_nr), pin_uv_protocol=protocol.VERSION,
        on_keepalive=touch_prompt,
    )
    public_nr.verify(assertion_nr.signature, assertion_nr.auth_data + challenge_nr, ec.ECDSA(hashes.SHA384()))
    print("PASS ES384 (-35) resident/hmac-secret-mc and non-resident assertion verified", flush=True)


def check_cancel(ctap, pin):
    event = Event()

    def cancel_on_touch(status):
        if status == STATUS.UPNEEDED:
            event.set()

    try:
        make_credential(ctap, pin, cancel_on_touch, event)
    except CtapError as error:
        require(event.is_set() and error.code == CtapError.ERR.KEEPALIVE_CANCEL,
                f"Expected keepalive cancellation, received {error}")
    else:
        raise RuntimeError("Registration succeeded without user presence")
    print("PASS registration waits for physical presence and honors CTAPHID_CANCEL", flush=True)


def check_pin_protocols(ctap, pin):
    for protocol in (PinProtocolV1(), PinProtocolV2()):
        client = ClientPin(ctap, protocol)
        token = client.get_pin_token(pin, ClientPin.PERMISSION.CREDENTIAL_MGMT)
        metadata = CredentialManagement(ctap, protocol, token).get_metadata()
        require(1 in metadata and 2 in metadata, f"Protocol {protocol.VERSION} metadata was incomplete")
        if protocol.VERSION == 2:
            mac = protocol.authenticate(token, b"\x01")
            try:
                ctap.credential_mgmt(1, pin_uv_protocol=1, pin_uv_param=mac[:16])
            except CtapError as error:
                require(error.code == CtapError.ERR.PIN_AUTH_INVALID, f"Unexpected downgrade response: {error}")
            else:
                raise RuntimeError("Protocol Two token was accepted as Protocol One")
    print("PASS both PIN/UV protocols, credential management, and protocol binding", flush=True)


def check_ppuat(ctap, pin):
    protocol = PinProtocolV2()
    client = ClientPin(ctap, protocol)
    pcmr = getattr(ClientPin.PERMISSION, "PERSISTENT_CREDENTIAL_MGMT", 0x40)
    ppuat = client.get_pin_token(pin, pcmr)
    require(len(ppuat) == 32, "Unexpected PPUAT length")
    info1 = ctap.send_cbor(0x04)
    info2 = ctap.send_cbor(0x04)
    require(25 in info1 and len(info1[25]) == 32 and 30 in info1 and len(info1[30]) == 32,
            "Missing encIdentifier or encCredStoreState in GetInfo")
    require(info1[25] != info2[25] and info1[30] != info2[30],
            "encIdentifier and encCredStoreState must use fresh IVs")
    metadata = CredentialManagement(ctap, protocol, ppuat).get_metadata()
    require(1 in metadata and 2 in metadata, "PPUAT read-only metadata failed")
    print("PASS CTAP 2.3 PPUAT issuance, rotating encIdentifier/encCredStoreState, and read-only CM", flush=True)


def touch_prompt(status):
    if status == STATUS.UPNEEDED:
        print("Press and release BOOT to confirm", flush=True)


def check_signature(ctap, pin):
    print("Registering a resident credential", flush=True)
    registered = make_credential(ctap, pin, touch_prompt, extensions={"credProtect": 3, "hmac-secret": True})
    auth = registered.auth_data
    require(auth.credential_data is not None, "Missing registration credential")
    credential_id = auth.credential_data.credential_id
    try:
        check_registered_assertion(ctap, pin, registered, credential_id)
    finally:
        protocol = PinProtocolV2()
        token = ClientPin(ctap, protocol).get_pin_token(pin, ClientPin.PERMISSION.CREDENTIAL_MGMT)
        CredentialManagement(ctap, protocol, token).delete_cred({"type": "public-key", "id": credential_id})
        print("PASS removed only the regression credential", flush=True)


def check_registered_assertion(ctap, pin, registered, credential_id):
    auth = registered.auth_data
    require(registered.fmt == "none" and auth.is_user_present() and auth.is_user_verified(),
            "Registration flags or attestation format are incorrect")
    require(auth.rp_id_hash == sha256(RP.encode()).digest(), "Registration RP ID hash mismatch")
    require(auth.extensions == {"credProtect": 3, "hmac-secret": True}, "Registration extension output mismatch")
    allow = [{"type": "public-key", "id": credential_id}]
    try:
        ctap.get_assertion(RP, token_bytes(32), allow, options={"up": False, "uv": False})
    except CtapError as error:
        require(error.code == CtapError.ERR.NO_CREDENTIALS, f"Protected credential leaked through preflight: {error}")
    else:
        raise RuntimeError("credProtect level 3 credential found without verification")

    print("Requesting an assertion for the registered credential", flush=True)
    protocol = PinProtocolV2()
    token = ClientPin(ctap, protocol).get_pin_token(pin, ClientPin.PERMISSION.GET_ASSERTION, RP)
    challenge = token_bytes(32)
    key, secret = protocol.encapsulate(ctap.client_pin(protocol.VERSION, 2)[1])
    salt = protocol.encrypt(secret, token_bytes(32))
    assertion = ctap.get_assertion(
        RP, challenge, allow, extensions={"hmac-secret": {1: key, 2: salt, 3: protocol.authenticate(secret, salt), 4: 2}},
        pin_uv_param=protocol.authenticate(token, challenge), pin_uv_protocol=protocol.VERSION,
        on_keepalive=touch_prompt,
    )
    require(assertion.auth_data.is_user_present() and assertion.auth_data.is_user_verified(),
            "Assertion did not verify both presence and PIN")
    require(assertion.auth_data.rp_id_hash == auth.rp_id_hash, "Assertion RP ID hash mismatch")
    require(assertion.auth_data.counter == auth.counter == 0, "FIDO2 signature count must be zero")
    auth.credential_data.public_key.verify(assertion.auth_data + challenge, assertion.signature)
    output = protocol.decrypt(secret, assertion.auth_data.extensions["hmac-secret"])
    require(len(output) == 32 and any(output), "Unexpected hmac-secret response")
    print("PASS registration, ES256 assertion, credProtect preflight and encrypted hmac-secret", flush=True)


def check_pin_cache(ctap, pin):
    require(ctap.get_info().options.get("alwaysUv") is False,
            "PIN cache test requires alwaysUv disabled and a nonzero PIN cache duration")
    print("PIN cache 1/4: registering a test credential", flush=True)
    registered = make_credential(ctap, pin, touch_prompt)
    auth = registered.auth_data
    require(auth.credential_data is not None, "Missing registration credential")
    credential_id = auth.credential_data.credential_id
    allow = [{"type": "public-key", "id": credential_id}]
    protocol = PinProtocolV2()
    client = ClientPin(ctap, protocol)
    try:
        for index, require_uv in enumerate((False, True, False), 2):
            print(f"PIN cache {index}/4: {'PIN and touch' if require_uv else 'touch without PIN'}", flush=True)
            challenge = token_bytes(32)
            arguments = {"options": {"uv": False}}
            if require_uv:
                token = client.get_pin_token(pin, ClientPin.PERMISSION.GET_ASSERTION, RP)
                arguments = {"pin_uv_param": protocol.authenticate(token, challenge), "pin_uv_protocol": protocol.VERSION}
            assertion = ctap.get_assertion(RP, challenge, allow, on_keepalive=touch_prompt, **arguments)
            require(assertion.auth_data.is_user_present() and assertion.auth_data.is_user_verified() == require_uv,
                    f"Wrong signed UP/UV flags on assertion {index - 1}")
            auth.credential_data.public_key.verify(assertion.auth_data + challenge, assertion.signature)
        print("PASS same USB connection produced three valid assertions with UP=1 and UV=0,1,0", flush=True)
    finally:
        token = client.get_pin_token(pin, ClientPin.PERMISSION.CREDENTIAL_MGMT)
        CredentialManagement(ctap, protocol, token).delete_cred({"type": "public-key", "id": credential_id})
        print("PASS removed only the regression credential", flush=True)


def check_u2f(device):
    """Run genuine CTAPHID MSG exchanges on the selected fixture only.

    U2F credentials are non-resident; no credential reset is used for cleanup.
    Signing necessarily advances the U2F application counter on this fixture.
    """
    ctap = Ctap1(device)
    require(ctap.get_version() == "U2F_V2", "U2F VERSION did not advertise U2F_V2")
    application = sha256(b"https://steadkey-u2f-regression.invalid").digest()

    def expect_status(operation, status):
        try:
            operation()
        except ApduError as error:
            require(error.code == status and not error.data, f"Unexpected U2F response: {error!r}")
        else:
            raise RuntimeError(f"U2F operation unexpectedly succeeded; expected 0x{status:04x}")

    def with_touch(operation, purpose):
        expect_status(operation, APDU.USE_NOT_SATISFIED)
        print(f"Press and release BOOT to confirm U2F {purpose}", flush=True)
        deadline = monotonic() + 30
        while monotonic() < deadline:
            try:
                return operation()
            except ApduError as error:
                require(error.code == APDU.USE_NOT_SATISFIED and not error.data,
                        f"Unexpected U2F response while awaiting physical confirmation: {error!r}")
            sleep(0.15)
        raise TimeoutError(f"No physical confirmation for U2F {purpose}")

    challenge = token_bytes(32)
    reg = with_touch(lambda: ctap.register(challenge, application), "registration")
    reg.verify(application, challenge)

    def sign():
        challenge = token_bytes(32)
        result = with_touch(lambda: ctap.authenticate(challenge, application, reg.key_handle), "authentication")
        require(result.user_presence == 1, "U2F assertion did not report physical presence")
        result.verify(application, challenge, reg.public_key)
        return result.counter

    first = sign()
    expect_status(lambda: ctap.authenticate(token_bytes(32), application, reg.key_handle, check_only=True),
                  APDU.USE_NOT_SATISFIED)
    other_application = sha256(b"https://other-u2f-regression.invalid").digest()
    expect_status(lambda: ctap.authenticate(token_bytes(32), other_application, reg.key_handle, check_only=True),
                  APDU.WRONG_DATA)
    require(sign() == first + 1, "U2F check-only must not advance the signature counter")
    print("PASS USB U2F registration signature, application binding, check-only, physical presence and assertion signature",
          flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--serial", required=True)
    parser.add_argument("--pin", help="Only for an isolated test board with a temporary PIN")
    parser.add_argument("--large-blobs-write", action="store_true",
                        help="Exercise authenticated writes on an isolated board with an empty large-blob array")
    parser.add_argument("--selection-only", action="store_true", help="Run USB checks that do not require a PIN")
    parser.add_argument("--touch", action="store_true", help="Also register and authenticate with two BOOT presses")
    parser.add_argument("--pin-cache-touch", action="store_true", help="Check signed UV=0,1,0 on one USB session with four BOOT presses")
    parser.add_argument("--ed25519-touch", action="store_true", help="Check Ed25519 (-8) resident/hmac-secret-mc and non-resident credentials with four BOOT presses")
    parser.add_argument("--rfc9864-touch", action="store_true", help="Check ESP256 (-9) resident/hmac-secret-mc and Ed25519 (-19) non-resident credentials with four BOOT presses")
    parser.add_argument("--es384-touch", action="store_true", help="Check ES384 (-35) resident/hmac-secret-mc and non-resident credentials with four BOOT presses")
    parser.add_argument("--full-touch", action="store_true",
                        help="Run all touch checks first (ES256, PIN cache, Ed25519, RFC 9864, ES384, U2F), then all non-touch checks")
    parser.add_argument("--u2f-touch", action="store_true",
                        help="Run only the U2F lifecycle; isolated board, three BOOT presses and counter changes")
    args = parser.parse_args()
    if args.large_blobs_write and (args.selection_only or args.u2f_touch):
        parser.error("--large-blobs-write requires CTAP2 PIN checks")
    if args.u2f_touch and (args.selection_only or args.touch or args.pin_cache_touch or args.ed25519_touch or
                           args.rfc9864_touch or args.es384_touch or args.full_touch or args.pin is not None):
        parser.error("--u2f-touch runs independently of CTAP2 tests")
    if args.selection_only and (args.touch or args.pin_cache_touch or args.ed25519_touch or
                                args.rfc9864_touch or args.es384_touch or args.full_touch):
        parser.error("--selection-only cannot be combined with touch tests")
    from steadkey_shared.usb_identity import load_usb_identity
    identity = load_usb_identity()
    targets = [device for device in list_descriptors() if
               device.vid == identity.vid and device.serial_number == args.serial and
               (device.pid, device.product_name) in identity.product_pairs]
    require(len(targets) == 1, "Exactly one SteadKey USB FIDO2 device must match the serial")
    device = open_device(targets[0].path)
    try:
        ctap = Ctap2(device)
        require(bytes(ctap.info.aaguid).hex() == "6885e12d559c49cbab952b3d37438f01", "Not a SteadKey AAGUID")
        if args.u2f_touch:
            check_u2f(device)
            return
        if args.selection_only:
            check_transport(device, ctap)
            check_selection(ctap)
            check_large_blob_limits(ctap)
            check_pin_agreement(ctap)
            return
        pin = args.pin if args.pin is not None else getpass("Test PIN: ")
        # Run all touch-required checks first so the operator finishes every press upfront.
        if args.touch or args.full_touch:
            check_signature(ctap, pin)
        if args.pin_cache_touch or args.full_touch:
            check_pin_cache(ctap, pin)
        if args.ed25519_touch or args.full_touch:
            check_ed25519_touch(ctap, pin)
        if args.rfc9864_touch or args.full_touch:
            check_rfc9864_touch(ctap, pin)
        if args.es384_touch or args.full_touch:
            check_es384_touch(ctap, pin)
        if args.full_touch:
            check_u2f(device)
        check_transport(device, ctap)
        check_selection(ctap)
        check_large_blob_limits(ctap)
        check_pin_agreement(ctap)
        check_pin_protocols(ctap, pin)
        check_ppuat(ctap, pin)
        if args.large_blobs_write:
            check_large_blobs(ctap, pin)
        check_cancel(ctap, pin)
        check_ed25519_negative(ctap, pin)
    finally:
        device.close()


if __name__ == "__main__":
    main()
