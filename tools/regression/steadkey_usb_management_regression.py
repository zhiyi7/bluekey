#!/usr/bin/env python3
# /// script
# requires-python = ">=3.11"
# dependencies = ["fido2>=2,<3", "pyscard>=2,<3", "yubikey-manager>=5,<6"]
# ///
"""Verify S3 YubiKit USB management and OTP updates without erasing an app."""
import argparse
from contextlib import contextmanager
from hashlib import sha1
import hmac
import os
import time

from fido2.ctap2 import Ctap2
from fido2.hid import list_descriptors, open_device
from smartcard.System import readers
from ykman.hid import list_otp_devices
from ykman.pcsc import ScardSmartCardConnection
from yubikit.core import ApplicationNotAvailableError, TRANSPORT
from yubikit.core.otp import CommandRejectedError, OtpConnection
from yubikit.management import CAPABILITY, DeviceConfig, ManagementSession
from yubikit.oath import OathSession
from yubikit.yubiotp import (
    HmacSha1SlotConfiguration,
    SLOT,
    StaticPasswordSlotConfiguration,
    UpdateConfiguration,
    YubiOtpSession,
)

from steadkey_shared.usb_identity import load_usb_identity
from steadkey_usb_fido_regression import STEADKEY_AAGUID, require

_USB_IDENTITY = load_usb_identity()
USB_PRODUCT = (_USB_IDENTITY.vid, _USB_IDENTITY.pid_otp_fido_ccid)


def verify_usb_identity(serial):
    targets = [d for d in list_descriptors() if (d.vid, d.pid) == USB_PRODUCT and d.serial_number == str(serial)]
    require(len(targets) == 1, "Expected one composite USB FIDO device at the exact serial")
    device = open_device(targets[0].path)
    try:
        require(bytes(Ctap2(device).info.aaguid) == STEADKEY_AAGUID, "Not a SteadKey S3 fixture")
    finally:
        device.close()


@contextmanager
def fixture_ccid(serial):
    matching = []
    expected_reader = _USB_IDENTITY.product_otp_fido_ccid.lower()
    for reader in readers():
        if expected_reader not in str(reader).lower():
            continue
        conn = ScardSmartCardConnection(reader.createConnection())
        try:
            if ManagementSession(conn).read_device_info().serial == serial:
                matching.append(reader)
        finally:
            conn.close()
    require(len(matching) == 1, "Expected one matching SteadKey PC/SC reader")
    conn = ScardSmartCardConnection(matching[0].createConnection())
    try:
        control = ManagementSession(conn)
        require(control.read_device_info().serial == serial, "USB reader changed during discovery")
        yield conn, control
    finally:
        conn.close()


def check_usb_config(serial):
    with fixture_ccid(serial) as (connection, control):
        baseline = control.read_device_info()
        old = baseline.config.enabled_capabilities[TRANSPORT.USB]
        require(bool(old & CAPABILITY.OATH) and bool(old & CAPABILITY.PIV) and bool(old & CAPABILITY.FIDO2),
                "Fixture must have OATH and other USB apps enabled")
        changed = old & ~CAPABILITY.OATH
        try:
            control.write_device_config(DeviceConfig(enabled_capabilities={TRANSPORT.USB: changed}))
            observed = control.read_device_info()
            require(observed.config.enabled_capabilities[TRANSPORT.USB] == changed and
                    observed.supported_capabilities == baseline.supported_capabilities,
                    "Disabling OATH must not change other application states or advertised support")
            try:
                OathSession(connection)
            except ApplicationNotAvailableError:
                pass
            else:
                raise RuntimeError("Disabled OATH was still selectable on CCID")
        finally:
            # SELECT changes the active CCID applet. Reselect management before restoring.
            control = ManagementSession(connection)
            control.write_device_config(DeviceConfig(enabled_capabilities={TRANSPORT.USB: old}))
            require(control.read_device_info().config.enabled_capabilities[TRANSPORT.USB] == old,
                    "Original USB application mask was not restored")
        OathSession(connection)
    print("PASS YubiKit USB application enable/disable and CCID selection; original mask restored", flush=True)


def check_otp_update(serial):
    slots = (SLOT.ONE, SLOT.TWO)
    targets = []
    for descriptor in list_otp_devices():
        if descriptor.pid.value != USB_PRODUCT[1]:
            continue
        with descriptor.open_connection(OtpConnection) as conn:
            if YubiOtpSession(conn).get_serial() == serial:
                targets.append(descriptor)
    require(len(targets) == 1, "Expected one USB OTP device at the exact serial")
    with targets[0].open_connection(OtpConnection) as connection:
        def ready_status():
            # YubiOtpSession caches status, including after an ambiguous write failure.
            for _ in range(20):
                report = connection.receive()
                require(len(report) == 8, "Invalid OTP Feature report")
                if report[7] == 0:
                    return report
                require(report[7] == 0x80, "Unexpected OTP response while reading slot state")
                time.sleep(0.05)
            raise TimeoutError("OTP worker did not finish processing")

        baseline = ready_status()
        otp = YubiOtpSession(connection)
        require(otp.get_serial() == serial, "OTP device changed during discovery")
        # Match YubiKit's first GET after its end-of-response SET, without waiting.
        sampled = connection.receive()
        require(len(sampled) == 8 and sampled[7] in (0, 0x80) and sampled[4:7] == baseline[4:7],
                "OTP programming sequence or flags lost immediately after serial response")
        require(not (baseline[5] & 3), "Both fixture slots must be empty")
        key = os.urandom(20)
        replaced_key = os.urandom(20)
        challenge = b"SteadKey update check"
        digest = hmac.new(key, challenge, sha1).digest()
        replaced_digest = hmac.new(replaced_key, challenge, sha1).digest()
        code = b"111111"
        rotated = b"222222"

        def rejected(operation, *args, **kwargs):
            try:
                operation(*args, **kwargs)
            except CommandRejectedError:
                return
            raise AssertionError(f"Protected slot accepted {operation.__name__}")

        def cleanup_slot(slot):
            for current in (None, code, rotated):
                try:
                    otp.delete_slot(slot, cur_acc_code=current)
                    return
                except CommandRejectedError:
                    continue
            raise AssertionError(f"Could not delete protected slot {slot}")

        require(otp.get_serial() == serial, "OTP device changed before programming")
        try:
            otp.put_configuration(SLOT.TWO, HmacSha1SlotConfiguration(key))
            require(hmac.compare_digest(otp.calculate_hmac_sha1(SLOT.TWO, challenge), digest),
                    "HMAC must match the independent witness before update")
            otp.swap_slots()
            state = otp.get_config_state()
            require(state.is_configured(SLOT.ONE) and not state.is_configured(SLOT.TWO),
                    "The populated slot must move on swap")
            require(hmac.compare_digest(otp.calculate_hmac_sha1(SLOT.ONE, challenge), digest),
                    "Swap must preserve the HMAC")
            otp.update_configuration(SLOT.ONE, UpdateConfiguration())
            require(hmac.compare_digest(otp.calculate_hmac_sha1(SLOT.ONE, challenge), digest),
                    "Property-only update must preserve the HMAC")
            otp.update_configuration(SLOT.ONE, UpdateConfiguration(), acc_code=code)
            rejected(otp.swap_slots)
            for current in (None, b"111110"):
                rejected(otp.put_configuration, SLOT.ONE, HmacSha1SlotConfiguration(os.urandom(20)),
                         cur_acc_code=current)
                rejected(otp.update_configuration, SLOT.ONE, UpdateConfiguration(), cur_acc_code=current)
                rejected(otp.delete_slot, SLOT.ONE, cur_acc_code=current)
            require(hmac.compare_digest(otp.calculate_hmac_sha1(SLOT.ONE, challenge), digest),
                    "Protected credential must still work after rejected changes")
            otp.update_configuration(SLOT.ONE, UpdateConfiguration(), acc_code=rotated, cur_acc_code=code)
            rejected(otp.put_configuration, SLOT.ONE, HmacSha1SlotConfiguration(os.urandom(20)),
                     cur_acc_code=code)
            rejected(otp.update_configuration, SLOT.ONE, UpdateConfiguration(), cur_acc_code=code)
            rejected(otp.delete_slot, SLOT.ONE, cur_acc_code=code)
            require(hmac.compare_digest(otp.calculate_hmac_sha1(SLOT.ONE, challenge), digest),
                    "Rotating access code must preserve the HMAC")
            otp.put_configuration(SLOT.ONE, HmacSha1SlotConfiguration(replaced_key),
                                  acc_code=code, cur_acc_code=rotated)
            rejected(otp.delete_slot, SLOT.ONE, cur_acc_code=rotated)
            require(hmac.compare_digest(otp.calculate_hmac_sha1(SLOT.ONE, challenge), replaced_digest),
                    "Replacing protected slot must install the new HMAC")
            otp.update_configuration(SLOT.ONE, UpdateConfiguration(), cur_acc_code=code)
            otp.swap_slots()
            otp.put_configuration(SLOT.TWO, HmacSha1SlotConfiguration(replaced_key), acc_code=code)
            rejected(otp.swap_slots)
            otp.delete_slot(SLOT.TWO, cur_acc_code=code)
            otp.put_configuration(SLOT.TWO, StaticPasswordSlotConfiguration(b"\x04\x05\x06\x07"),
                                  acc_code=code)
            rejected(otp.swap_slots)
            for current in (None, b"111110"):
                rejected(otp.put_configuration, SLOT.TWO, StaticPasswordSlotConfiguration(b"\x08\x09"),
                         cur_acc_code=current)
                rejected(otp.update_configuration, SLOT.TWO, UpdateConfiguration(), cur_acc_code=current)
                rejected(otp.delete_slot, SLOT.TWO, cur_acc_code=current)
            otp.delete_slot(SLOT.TWO, cur_acc_code=code)
        finally:
            for index, slot in enumerate(slots):
                if ready_status()[5] & (1 << index):
                    cleanup_slot(slot)
            require(not (ready_status()[5] & 3), "Temporary OTP configuration was not cleaned")
    print("PASS YubiKit OTP configure/swap/update and Access Code; HMAC preserved and both slots empty", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--serial", type=int, required=True)
    parser.add_argument("--disposable-fixture", required=True, action="store_true")
    parser.add_argument("--only", choices=("config", "otp"))
    args = parser.parse_args()
    verify_usb_identity(args.serial)
    failed = False
    for name, case in (("config", check_usb_config), ("otp", check_otp_update)):
        if args.only and name != args.only:
            continue
        try:
            case(args.serial)
        except Exception as exc:
            print(f"FAIL {name}: {exc}", flush=True)
            failed = True
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())
