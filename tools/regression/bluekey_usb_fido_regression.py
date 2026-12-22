#!/usr/bin/env python3
# /// script
# requires-python = ">=3.11"
# dependencies = ["fido2>=2,<3"]
# ///
"""Exercise an actual BlueKey USB FIDO2 or U2F device using python-fido2."""

import argparse
from hashlib import sha256
from getpass import getpass
from secrets import token_bytes
from threading import Event
from time import monotonic, sleep

from fido2.ctap import CtapError, STATUS
from fido2.ctap1 import APDU, ApduError, Ctap1
from fido2.ctap2 import ClientPin, CredentialManagement, Ctap2
from fido2.ctap2.pin import PinProtocolV1, PinProtocolV2
from fido2.hid import list_descriptors, open_device


RP = "bluekey-usb-regression.invalid"
BLUEKEY_AAGUID = bytes.fromhex("6885e12d559c49cbab952b3d37438f01")


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def check_transport(device, ctap):
    payload = token_bytes(7609)
    require(device.ping(payload) == payload, "Maximum-size CTAPHID ping mismatch")
    info = ctap.get_info()
    require(bytes(info.aaguid) == BLUEKEY_AAGUID, "Unexpected AAGUID")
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


def make_credential(ctap, pin, callback, event=None, extensions=None):
    protocol = PinProtocolV2()
    token = ClientPin(ctap, protocol).get_pin_token(pin, ClientPin.PERMISSION.MAKE_CREDENTIAL, RP)
    challenge = token_bytes(32)
    return ctap.make_credential(
        challenge, {"id": RP, "name": "BlueKey USB Regression"},
        {"id": token_bytes(16), "name": "usb-regression"},
        [{"type": "public-key", "alg": -7}], extensions=extensions, options={"rk": True},
        pin_uv_param=protocol.authenticate(token, challenge), pin_uv_protocol=protocol.VERSION,
        event=event, on_keepalive=callback,
    )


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
    application = sha256(b"https://bluekey-u2f-regression.invalid").digest()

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
    parser.add_argument("--selection-only", action="store_true", help="Run USB checks that do not require a PIN")
    parser.add_argument("--touch", action="store_true", help="Also register and authenticate with two BOOT presses")
    parser.add_argument("--pin-cache-touch", action="store_true", help="Check signed UV=0,1,0 on one USB session with four BOOT presses")
    parser.add_argument("--u2f-touch", action="store_true",
                        help="Run only the U2F lifecycle; isolated board, three BOOT presses and counter changes")
    args = parser.parse_args()
    if args.u2f_touch and (args.selection_only or args.touch or args.pin_cache_touch or args.pin is not None):
        parser.error("--u2f-touch runs independently of CTAP2 tests")
    from bluekey_shared.usb_identity import load_usb_identity
    identity = load_usb_identity()
    targets = [device for device in list_descriptors() if
               device.vid == identity.vid and device.serial_number == args.serial and
               (device.pid, device.product_name) in identity.product_pairs]
    require(len(targets) == 1, "Exactly one BlueKey USB FIDO2 device must match the serial")
    device = open_device(targets[0].path)
    try:
        ctap = Ctap2(device)
        require(bytes(ctap.info.aaguid).hex() == "6885e12d559c49cbab952b3d37438f01", "Not a BlueKey AAGUID")
        if args.u2f_touch:
            check_u2f(device)
            return
        check_transport(device, ctap)
        check_selection(ctap)
        check_pin_agreement(ctap)
        if args.selection_only:
            return
        pin = args.pin if args.pin is not None else getpass("Test PIN: ")
        check_pin_protocols(ctap, pin)
        check_ppuat(ctap, pin)
        check_cancel(ctap, pin)
        if args.touch:
            check_signature(ctap, pin)
        if args.pin_cache_touch:
            check_pin_cache(ctap, pin)
    finally:
        device.close()


if __name__ == "__main__":
    main()
