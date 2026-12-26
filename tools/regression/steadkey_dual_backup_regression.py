#!/usr/bin/env python3
# /// script
# requires-python = ">=3.11"
# dependencies = ["bleak>=1,<3", "cbor2>=5,<7", "cryptography>=44,<49", "fido2>=2,<3", "pyserial>=3.5,<4"]
# ///
"""Restore a synthetic six-record archive across two previously paired boards.

Prepare the source with one synthetic record of each supported kind (including
password-free OATH) and the
destination with a configured PIN and no user records. Leaves the restored
test records on the destination. Does not pair, clear either board or flash.
"""

import argparse
import asyncio
from getpass import getpass
import os

from fido2.ctap2 import Ctap2
from fido2.ctap2.pin import ClientPin, PinProtocolV2
from fido2.hid import list_descriptors, open_device

import steadkey_ble_regression as ble
from steadkey_items_ble_regression import management_session
from steadkey_usb_fido_regression import touch_prompt

FRAME_LIMIT = 128
STEADKEY_AAGUID = bytes.fromhex("6885e12d559c49cbab952b3d37438f01")


def entries(archive):
    header, _, key, frames, _ = archive
    return ble.backup_entries(header, key, frames)


def source_public_key(passkey):
    return ble.ec.derive_private_key(int.from_bytes(passkey[4], "big"), ble.ec.SECP256R1()).public_key()


def verify_usb_assertion(serial, pin, args):
    from steadkey_shared.usb_identity import load_usb_identity
    identity = load_usb_identity()
    cid, rp, *_ = args
    rp = rp.decode("utf-8")
    descriptors = [d for d in list_descriptors()
                   if d.vid == identity.vid and d.pid in identity.ccid_product_ids and d.serial_number == serial]
    ble.verify(len(descriptors) == 1, "Exactly one requested dual-stack target USB serial")
    device = open_device(descriptors[0].path)
    try:
        ctap = Ctap2(device)
        ble.verify(bytes(ctap.info.aaguid) == STEADKEY_AAGUID, "Target is not a SteadKey authenticator")
        protocol = PinProtocolV2()
        token = ClientPin(ctap, protocol).get_pin_token(pin, ClientPin.PERMISSION.GET_ASSERTION, rp)
        challenge = os.urandom(32)
        reply = ctap.get_assertion(rp, challenge, [{"type": "public-key", "id": cid}],
                                   pin_uv_param=protocol.authenticate(token, challenge),
                                   pin_uv_protocol=protocol.VERSION, on_keepalive=touch_prompt)
        auth = reply.auth_data
        ble.verify(reply.credential["id"] == cid and auth.rp_id_hash == ble.hashlib.sha256(rp.encode()).digest() and
                   auth.is_user_present() and auth.is_user_verified() and auth.counter == 0,
                   "Restored credential ID, RP, PIN/touch and zero signature count")
        pub = source_public_key(args)
        pub.verify(reply.signature, auth + challenge, ble.ec.ECDSA(ble.hashes.SHA256()))
    finally:
        device.close()


async def run(source_peer, source_pin, target_peer, target_pin, target_usb_serial):
    source_buttons = ble.ManualButtons()
    print("Use the SOURCE board for the next management and export confirmations.", flush=True)
    async with management_session(source_buttons, source_pin, source_peer) as (source, actual_source):
        source_radio_id = (await source.management_call(20))[9]
        source_archive = await source.export_vault(FRAME_LIMIT)
        records = entries(source_archive)
        ble.verify(sorted(kind for kind, _, _ in records) == list(range(1, 7)),
                   "Source must contain exactly one synthetic entry in each of the six categories")
        _, passkey, _ = next(row for row in records if row[0] == 1)
        _, totp, _ = next(row for row in records if row[0] == 2)
        source_code = (await source.management_call(4, {2: totp[0], 3: ble.TIME}))[2]
        # Authenticate on the actual source before accepting that the scalar
        # carried by the archive corresponds to its original credential.
        rp = passkey[1].decode("utf-8")
        token = await source.pin(6, rp, 2, pin=source_pin)
        assertion, challenge = await source.assertion(token, rp, passkey[0])
        pub = source_public_key(passkey).public_numbers()
        cose = {-2: pub.x.to_bytes(32, "big"), -3: pub.y.to_bytes(32, "big")}
        ble.check_signature(rp, passkey[0], cose, assertion, challenge,
                            flags=(0x05, 0x0D, 0x1D))
    header, tag, key, frames, footer = source_archive

    print("Use the DESTINATION S3 board for every remaining confirmation.", flush=True)
    async with management_session(ble.ManualButtons(), target_pin, target_peer) as (target, actual_target):
        target_radio_id = (await target.management_call(20))[9]
        ble.verify(actual_source.casefold() != actual_target.casefold() and source_radio_id != target_radio_id and
                   len(source_radio_id) == len(target_radio_id) == 6,
                   "Source and destination must report different physical radio identities")
        ble.verify(not entries(await target.export_vault(FRAME_LIMIT)), "Target must start with zero user entries")
        settings = await target.management_call(1)
        # Construct a deliberate interrupted import containing one valid entry.
        # Fresh header nonce avoids reusing an AES-GCM nonce for different plaintext.
        short_header = header[:25] + os.urandom(12)
        short_tag = ble.backup_cipher(short_header, key, 0, b"")
        payload = ble.cbor2.dumps(passkey, canonical=True)
        short_frame = ble.backup_cipher(short_header, key, 1, b"\x01\x03\x00" + payload)
        await target.start_restore(short_header, short_tag, key)
        await target.management_call(13, {2: 1, 3: short_frame})
        await target.management_call(15)
        surviving = [(kind, record) for kind, record, _ in entries(await target.export_vault(FRAME_LIMIT))]
        ble.verify(surviving == [(1, passkey)], "Abort retains the complete committed passkey, not an empty Vault")
        await ble.expect(ble.STATUS_CODE["restoreTargetNotEmpty"], target.start_restore(header, tag, key))
        await target.management_call(24, {2: passkey[0]})
        ble.verify(not entries(await target.export_vault(FRAME_LIMIT)), "Removed only the committed fixture passkey")
        await target.start_restore(header, tag, key)
        for seq, frame in enumerate(frames, 1):
            await target.management_call(13, {2: seq, 3: frame})
        await target.management_call(14, {2: len(frames) + 1, 3: footer})
        restored = entries(await target.export_vault(FRAME_LIMIT))
        normalized = lambda rows: sorted((kind, record) for kind, record, _ in rows)
        ble.verify(normalized(restored) == normalized(records), "All six original IDs and portable data match after restore")
        ble.verify((await target.management_call(4, {2: totp[0], 3: ble.TIME}))[2] == source_code,
                   "The original TOTP ID yields the same independently read code on the destination")
        ble.verify(await target.management_call(1) == settings, "The destination settings were not imported")
    await asyncio.to_thread(verify_usb_assertion, target_usb_serial, target_pin.decode("ascii"), passkey)
    print("PASS separate device identities, nonempty restore refusal, abort retention, six cross-board records, "
          "destination settings and restored original passkey signature over USB", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-peer", required=True)
    parser.add_argument("--target-peer", required=True)
    parser.add_argument("--target-usb-serial", required=True)
    parser.add_argument("--disposable-fixtures", action="store_true",
                        help="Both boards are synthetic fixtures; the target may retain six restored records")
    args = parser.parse_args()
    if not args.disposable_fixtures or args.source_peer.casefold() == args.target_peer.casefold():
        parser.error("Select two different pre-paired synthetic fixtures and pass --disposable-fixtures")
    pins = [getpass(f"{which} test PIN: ") for which in ("Source", "Target")]
    if not all(pin.isascii() and 4 <= len(pin) <= 63 for pin in pins):
        parser.error("Expected 4–63 ASCII bytes per fixture PIN")
    asyncio.run(run(args.source_peer, pins[0].encode(), args.target_peer, pins[1].encode(), args.target_usb_serial))


if __name__ == "__main__":
    main()
