# /// script
# requires-python = ">=3.11"
# dependencies = ["bleak>=1,<3", "cbor2>=5,<7", "cryptography>=44,<49", "pyserial>=3.5,<4", "fido2>=2,<3"]
# ///
"""One S3, existing BLE bond, temporary credentials only; no reset or pairing."""
import argparse
import asyncio
import getpass
import os
import sys
from hashlib import sha256

from fido2.ctap2 import ClientPin, CredentialManagement, Ctap2, PinProtocolV2
from fido2.hid import list_descriptors, open_device

import steadkey_ble_regression as ble
from steadkey_usb_fido_regression import STEADKEY_AAGUID


def usb_ctap(serial):
    from steadkey_shared.usb_identity import load_usb_identity
    identity = load_usb_identity()
    matches = [dev for dev in list_descriptors()
               if (dev.vid, dev.pid, dev.serial_number) == (identity.vid, identity.pid_otp_fido_ccid, serial)]
    if len(matches) != 1:
        raise RuntimeError("Expected exactly one S3 OTP+FIDO+CCID USB descriptor at the requested serial")
    return open_device(matches[0].path)


def usb_registration(ctap, pin, rp, keepalive):
    protocol = PinProtocolV2()
    token = ClientPin(ctap, protocol).get_pin_token(pin, ClientPin.PERMISSION.MAKE_CREDENTIAL, rp)
    challenge = os.urandom(32)
    attestation = ctap.make_credential(
        challenge, {"id": rp, "name": "SteadKey dual transport regression"},
        {"id": os.urandom(16), "name": "temporary USB account"}, [{"type": "public-key", "alg": -7}],
        options={"rk": True}, pin_uv_param=protocol.authenticate(token, challenge),
        pin_uv_protocol=2, on_keepalive=keepalive,
    )
    return attestation.auth_data.credential_data


def prompt_usb(status):
    if int(status) == 2:  # CTAPHID keepalive UPNEEDED
        print("USB 等待确认：短按一次 BOOT", flush=True)


def usb_assertion(ctap, pin, rp, credential, public_key, keepalive):
    protocol = PinProtocolV2()
    token = ClientPin(ctap, protocol).get_pin_token(pin, ClientPin.PERMISSION.GET_ASSERTION, rp)
    challenge = os.urandom(32)
    assertion = ctap.get_assertion(
        rp, challenge, [{"id": credential, "type": "public-key"}],
        pin_uv_param=protocol.authenticate(token, challenge), pin_uv_protocol=2,
        on_keepalive=keepalive,
    )
    auth = assertion.auth_data
    ble.verify(auth.rp_id_hash == sha256(rp.encode()).digest() and
               auth.is_user_present() and auth.is_user_verified(), "USB signed the requested RP with UP and UV")
    ble.check_signature(rp, credential, public_key,
                        {1: assertion.credential, 2: auth, 3: assertion.signature}, challenge,
                        flags=(0x05, 0x0D, 0x15, 0x1D))


def usb_delete(ctap, pin, credential):
    protocol = PinProtocolV2()
    token = ClientPin(ctap, protocol).get_pin_token(pin, ClientPin.PERMISSION.CREDENTIAL_MGMT)
    CredentialManagement(ctap, protocol, token).delete_cred({"id": credential, "type": "public-key"})


async def existing_board(peer, name, buttons):
    device = await ble.discover_existing_peer(name, peer, ble.FIDO_SERVICE)
    return ble.BleakClient(device, timeout=20)


async def run(args, pin):
    if args.fixture_port:
        from steadkey_fixture_buttons import RelayButtons
        buttons = RelayButtons(args.fixture_port, args.fixture_id)
        def keepalive(status):
            if int(status) == 2:
                buttons.touch_once()
    else:
        buttons = ble.ManualButtons()
        keepalive = prompt_usb
    try:
        device = usb_ctap(args.serial)
    except BaseException:
        buttons.close()
        raise
    made_usb, made_ble = None, None
    rp = f"steadkey-dual-{os.urandom(6).hex()}.invalid"
    try:
        ctap = await asyncio.to_thread(Ctap2, device)
        ble.verify(bytes(ctap.info.aaguid) == STEADKEY_AAGUID, "USB fixture must be SteadKey")
        created = await asyncio.to_thread(usb_registration, ctap, pin, rp, keepalive)
        ble.verify(created is not None, "USB registration returned a resident credential")
        made_usb = created.credential_id
        async with await existing_board(args.peer, args.name, buttons) as client:
            board = ble.Board(client, buttons)
            await board.connect_fido()
            token = await board.pin(6, rp, 3, pin=pin.encode())
            response, challenge = await board.assertion(token, rp, made_usb)
            ble.check_signature(rp, made_usb, created.public_key, response, challenge,
                                flags=(0x05, 0x0D, 0x15, 0x1D))
            print("PASS USB 注册 → 标准 BLE 同一凭据签名", flush=True)
            token = await board.pin(6, rp, 3, pin=pin.encode())
            made_ble, key = await board.register(token, rp, os.urandom(16))
            await ble.check_windows_preflight_and_touch(board, rp, made_ble, key, pin=pin.encode())

        await asyncio.to_thread(usb_assertion, ctap, pin, rp, made_ble, key, keepalive)
        print("PASS 标准 BLE 注册 → USB 同一凭据签名", flush=True)
        print("DONE BOOT 确认；后续只检查链路和清理临时凭据", flush=True)
        if sys.platform != "darwin":
            raise RuntimeError("NOT COVERED: this harness cannot verify host-level BLE disconnect on this platform")
        deadline = asyncio.get_running_loop().time() + 8
        while await ble._retrieve_connected_peers(args.name, args.peer, ble.FIDO_SERVICE):
            if asyncio.get_running_loop().time() >= deadline:
                raise RuntimeError("NOT COVERED: macOS still holds the BLE link after the test client closes")
            await asyncio.sleep(0.4)
        async with await existing_board(args.peer, args.name, buttons) as client:
            board = ble.Board(client, buttons)
            await board.connect_fido()
            await board.get_info("fido", cached=False)
            assertion_request = {1: rp, 2: os.urandom(32), 3: [{"id": made_ble, "type": "public-key"}]}
            await ble.expect(0x36, board.command("fido", 2, assertion_request))
            print("PASS BLE 重连保留配对，但旧连接的 PIN 缓存不沿用", flush=True)
    finally:
        try:
            failures = []
            for credential in (made_usb, made_ble):
                if credential is not None:
                    try:
                        await asyncio.to_thread(usb_delete, ctap, pin, credential)
                    except Exception as exc:
                        failures.append(exc)
            if failures:
                raise ExceptionGroup("临时凭据清理失败", failures)
        finally:
            device.close()
            buttons.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--serial", required=True, help="指定 S3 USB 序列号")
    parser.add_argument("--peer", required=True, help="同一 S3 已配对的 BLE 标识")
    parser.add_argument("--name", default="SteadKey")
    parser.add_argument("--fixture-port", help="独立干接点夹具串口，不是 S3 的 USB 口")
    parser.add_argument("--fixture-id", help="干接点夹具预先登记的 8 字符 ID")
    args = parser.parse_args()
    if bool(args.fixture_port) != bool(args.fixture_id):
        parser.error("--fixture-port 和 --fixture-id 必须成对提供")
    pin = getpass.getpass("S3 PIN: ")
    if not pin.isascii() or not 4 <= len(pin) <= 63:
        parser.error("PIN 必须为 4 至 63 个 ASCII 字节")
    asyncio.run(run(args, pin))


if __name__ == "__main__":
    main()
