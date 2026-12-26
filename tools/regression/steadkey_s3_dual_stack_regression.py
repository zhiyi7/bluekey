#!/usr/bin/env python3
# /// script
# requires-python = ">=3.11"
# dependencies = [
#   "bleak>=1,<3", "cbor2>=5,<7", "cryptography>=44,<49", "pyserial>=3.5,<4",
#   "fido2>=2,<3", "yubikey-manager>=5,<6", "evdev>=1.9,<2; sys_platform == 'linux'",
# ]
# ///
"""Exercise a paired S3 over public BLE/USB with physical BOOT/RESET.

Settings/radio can run on macOS or Linux. Keyboard checks require a Linux
fixture with exclusive access to this board's /dev/input/event* keyboard.
Never pair, erase, flash, or use firmware test commands here.
"""
import argparse
import asyncio
import getpass
import re
import sys
from contextlib import contextmanager
from pathlib import Path
from secrets import token_bytes

import steadkey_ble_regression as ble
from steadkey_items_ble_regression import management_session
from steadkey_usb_fido_regression import STEADKEY_AAGUID
from fido2.ctap2 import Ctap2
from fido2.hid import list_descriptors, open_device


from steadkey_shared.usb_identity import load_usb_identity

_USB_IDENTITY = load_usb_identity()
USB_PRODUCT = (_USB_IDENTITY.vid, _USB_IDENTITY.pid_otp_fido_ccid)
MANAGEMENT = {name: selector for selector, name in ble.MAIN_BUSINESS_OPERATION.items()}
BOUNDS = (8, 60)  # Keyboard timing, ms, from the settings.write protocol contract.


def require(ok, explanation):
    if not ok:
        raise AssertionError(explanation)


def setting_write_args(settings, key_ms):
    # settings.read uses 1/6/7 while settings.write uses 2/7/8.
    return {2: settings[1], 7: settings[6], 8: key_ms, 9: settings[9],
            16: settings[16], 17: settings[17]}


class S3Buttons(ble.ManualButtons):
    async def hold_boot(self, seconds):
        await self._prompt(f"长按 S3 BOOT 满 {seconds:g} 秒，然后松开。")

    async def open_management(self):
        await self._prompt("请用这块 S3 的正常手势打开管理窗口；不要进入配对模式。")


def usb_descriptor(serial):
    targets = [d for d in list_descriptors()
               if (d.vid, d.pid) == USB_PRODUCT and d.serial_number == serial]
    require(len(targets) == 1, "Exactly one composite USB FIDO device must match the fixture serial")
    return targets[0]


@contextmanager
def usb_fido(serial):
    device = open_device(usb_descriptor(serial).path)
    try:
        ctap = Ctap2(device)
        require(bytes(ctap.info.aaguid) == STEADKEY_AAGUID, "The USB fixture is not SteadKey")
        yield device
    finally:
        device.close()


def usb_ping(device):
    challenge = token_bytes(32)
    require(device.ping(challenge) == challenge, "Existing USB HID session failed CTAPHID ping")


async def named_call(board, operation, fields=None):
    return await board.command("relay", operation, {
        1: MANAGEMENT[operation], 97: board.identity_token, 99: board.management, **(fields or {}),
    })


async def test_settings(buttons, pin, peer):
    baseline = None
    write_started = False
    try:
        async with management_session(buttons, pin, peer) as (board, _):
            baseline = await named_call(board, "settings.read")
            value = baseline[7]
            require(type(value) is int and BOUNDS[0] <= value <= BOUNDS[1], "Valid original typing interval")
            candidate = value + 1 if value < BOUNDS[1] else value - 1
            expected = {**baseline, 7: candidate}
            write_started = True
            await named_call(board, "settings.write", setting_write_args(baseline, candidate))
            require(await named_call(board, "settings.read") == expected, "Only the requested setting changes")
        await buttons.reboot()
        async with management_session(buttons, pin, peer) as (board, _):
            require(await named_call(board, "settings.read") == expected, "Setting survives physical RESET")
    finally:
        if write_started:
            async with management_session(buttons, pin, peer) as (board, _):
                await named_call(board, "settings.write", setting_write_args(baseline, baseline[7]))
                require(await named_call(board, "settings.read") == baseline, "Original settings restored")
    print("PASS settings write, immediate readback, physical reboot, and restoration", flush=True)


async def ble_fido(peer):
    return await ble.discover_existing_peer(ble.NAME, peer, ble.FIDO_SERVICE)


async def test_radio(buttons, pin, peer, serial):
    attempted_off = False
    async with management_session(buttons, pin, peer) as (board, _):
        original_bonds = set((await named_call(board, "device.bonds.list"))[1])
        require(original_bonds, "Radio fixture must already be paired")
        with usb_fido(serial) as usb:
            await asyncio.to_thread(usb_ping, usb)
            attempted_off = True
            try:
                await buttons.hold_boot(10.5)
                for _ in range(30):
                    if not board.client.is_connected:
                        break
                    await asyncio.sleep(0.25)
                require(not board.client.is_connected, "The currently active BLE link did not disconnect")
                missing = await ble.BleakScanner.find_device_by_filter(
                    lambda device, adv: device.address.casefold() == peer.casefold() and
                    ble.FIDO_SERVICE.lower() in {u.lower() for u in adv.service_uuids or []},
                    timeout=5,
                )
                require(missing is None, "Fixture still advertises FIDO BLE with wireless off")
                await asyncio.to_thread(usb_ping, usb)
                await buttons.hold_boot(10.5)
                attempted_off = False
                await asyncio.to_thread(usb_ping, usb)
            finally:
                if attempted_off:
                    print("无线测试未完成。若板子仍关闭无线，请长按 BOOT 满 10 秒恢复；不要重新配对。",
                          flush=True)
    device = await ble_fido(peer)
    async with ble.BleakClient(device, timeout=20) as client:
        link = ble.Board(client, buttons)
        await link.connect_fido()
        require(1 in await link.command("fido", 4), "Reconnected existing BLE peer must respond to GetInfo")
    async with management_session(buttons, pin, peer) as (board, _):
        require(set((await named_call(board, "device.bonds.list"))[1]) == original_bonds,
                "Wireless switch altered the paired devices")
    print("PASS wireless off/on, same open USB HID session, and same BLE bond after reconnect", flush=True)


def linux_usb_event_identity(path):
    # Require ancestry through the kernel USB device, not just a friendly name
    # or VID/PID (which SteadKey deliberately shares with other authenticators).
    path = Path(path).resolve(strict=True)
    require(path.parent == Path("/dev/input") and re.fullmatch(r"event\d+", path.name),
            "Keyboard witness must be a local /dev/input/event* device")
    node = (Path("/sys/class/input") / path.name / "device").resolve(strict=True)
    for ancestor in (node, *node.parents):
        if (ancestor / "idVendor").is_file():
            return (int((ancestor / "idVendor").read_text().strip(), 16),
                    int((ancestor / "idProduct").read_text().strip(), 16),
                    (ancestor / "serial").read_text().strip())
    raise RuntimeError("Keyboard input device is not on USB")


@contextmanager
def capture_keyboard(path, serial):
    from evdev import InputDevice, ecodes
    require(linux_usb_event_identity(path) == (*USB_PRODUCT, serial), "Keyboard does not match USB fixture")
    device = InputDevice(path)
    try:
        require(device.info.bustype == 3 and ecodes.KEY_A in device.capabilities().get(ecodes.EV_KEY, []),
                "Fixture input is not a USB keyboard")
        device.grab()  # Exclusive kernel delivery, not a focused application/text field.
        try:
            require(not device.active_keys(), "Start capture with no active keys")
            yield device
        finally:
            device.ungrab()
    finally:
        device.close()


def expected_key_events(text, ecodes):
    return [(getattr(ecodes, "KEY_" + char.upper()), edge) for char in text for edge in (1, 0)]


async def capture_gesture(keyboard, text, instructions, buttons):
    from evdev import ecodes

    try:
        list(keyboard.read())  # Remove stale events, not any of the gesture about to be requested.
    except BlockingIOError:
        pass
    expected = expected_key_events(text, ecodes)
    observed = []
    if buttons.manual:
        print(instructions, flush=True)
    else:
        await buttons.touch()
    events = keyboard.async_read_loop()
    try:
        async with asyncio.timeout(25):
            async for event in events:
                if event.type != ecodes.EV_KEY:
                    continue
                observed.append((event.code, event.value))
                require(observed == expected[:len(observed)], f"Unexpected USB key event {observed[-1]}")
                if observed == expected:
                    break
        async with asyncio.timeout(0.75):
            async for event in events:
                require(event.type != ecodes.EV_KEY, "Unexpected trailing USB keystroke")
    except TimeoutError:
        require(observed == expected, f"Timed out before all {len(expected)} press/release events")
    finally:
        await events.aclose()


@contextmanager
def otp_session(serial):
    from ykman.hid import list_otp_devices
    from yubikit.core.otp import OtpConnection
    from yubikit.yubiotp import YubiOtpSession

    # Only open OTP after canonical FIDO identity and exclusive keyboard capture
    # have been verified. No mutating APDU/Feature command is sent until the
    # OTP application's serial matches the same board.
    matches = []
    for candidate in list_otp_devices():
        if candidate.pid.value != USB_PRODUCT[1]:
            continue
        with candidate.open_connection(OtpConnection) as connection:
            if YubiOtpSession(connection).get_serial() == int(serial):
                matches.append(candidate)
    require(len(matches) == 1, "Expected one matching native USB OTP device")
    with matches[0].open_connection(OtpConnection) as connection:
        session = YubiOtpSession(connection)
        require(session.get_serial() == int(serial), "OTP USB device changed")
        yield session


async def test_keyboard(buttons, pin, peer, serial, event_path):
    from ykman.scancodes import KEYBOARD_LAYOUT, encode
    from yubikit.yubiotp import SLOT, StaticPasswordSlotConfiguration

    with usb_fido(serial) as usb, capture_keyboard(event_path, serial) as keyboard, otp_session(serial) as otp:
        await asyncio.to_thread(usb_ping, usb)
        require(not otp.get_config_state().is_configured(SLOT.ONE),
                "Refusing to overwrite configured USB OTP slot 1")
        async with management_session(buttons, pin, peer) as (board, _):
            await ble.expect(ble.STATUS_CODE["notFound"], named_call(board, "shortcut.read", {2: 0}))
            try:
                await named_call(board, "shortcut.write", {2: 0, 3: "skrshort"})
                require((await named_call(board, "shortcut.read", {2: 0}))[1] == "skrshort", "Shortcut readback")
                await capture_gesture(keyboard, "skrshort", "请短按 BOOT 一次，验证实体快捷输入。", buttons)
                try:
                    config = StaticPasswordSlotConfiguration(encode("skrotp", KEYBOARD_LAYOUT.US)).append_cr(False)
                    otp.put_configuration(SLOT.ONE, config)
                    require(otp.get_config_state().is_configured(SLOT.ONE), "OTP slot 1 must be configured")
                    await capture_gesture(keyboard, "skrotp", "请短按 BOOT 一次，验证 USB 静态 OTP 优先。", buttons)
                finally:
                    if otp.get_config_state().is_configured(SLOT.ONE):
                        otp.delete_slot(SLOT.ONE)
                    require(not otp.get_config_state().is_configured(SLOT.ONE), "Temporary OTP slot cleared")
            finally:
                await named_call(board, "shortcut.write", {2: 0, 3: ""})
                await ble.expect(ble.STATUS_CODE["notFound"], named_call(board, "shortcut.read", {2: 0}))
    print("PASS physical BOOT shortcut and USB OTP precedence; captured exact press/release events exclusively",
          flush=True)


async def run(args, pin):
    if args.fixture_port:
        from steadkey_fixture_buttons import RelayButtons
        buttons = RelayButtons(args.fixture_port, args.fixture_id)
    else:
        buttons = S3Buttons()
    try:
        if "settings" in args.only:
            await test_settings(buttons, pin, args.peer)
        if "radio" in args.only:
            await test_radio(buttons, pin, args.peer, args.serial)
        if "keyboard" in args.only:
            await test_keyboard(buttons, pin, args.peer, args.serial, args.input_event)
    finally:
        buttons.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--peer", required=True, help="Already-paired BLE peer identifier of the designated S3")
    parser.add_argument("--serial", required=True, help="USB application serial number of that same board")
    parser.add_argument("--fixture", action="store_true", required=True,
                        help="Confirm both identifiers designate the same disposable S3 test fixture")
    parser.add_argument("--only", action="append", required=True, choices=("settings", "radio", "keyboard"))
    parser.add_argument("--input-event", help="Isolated Linux USB keyboard /dev/input/event* for keyboard checks")
    parser.add_argument("--fixture-port", help="Separate dry-contact fixture serial port")
    parser.add_argument("--fixture-id", help="Eight-character registered fixture ID")
    args = parser.parse_args()
    if bool(args.fixture_port) != bool(args.fixture_id):
        parser.error("--fixture-port and --fixture-id must be specified together")
    if "keyboard" in args.only and (not args.input_event or sys.platform != "linux"):
        parser.error("keyboard requires an exclusively grabbable --input-event on a Linux fixture")
    pin = getpass.getpass("Existing S3 fixture PIN: ")
    if not pin.isascii() or not 4 <= len(pin) <= 63:
        parser.error("expected a 4 to 63 byte ASCII PIN")
    # Verify serial and public AAGUID even for the BLE-only settings stage.
    with usb_fido(args.serial) as usb:
        usb_ping(usb)
    asyncio.run(run(args, pin.encode()))


if __name__ == "__main__":
    main()
