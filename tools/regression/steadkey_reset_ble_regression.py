#!/usr/bin/env python3
# /// script
# requires-python = ">=3.11"
# dependencies = ["bleak>=1,<3", "cbor2>=5,<7", "cryptography>=44,<49", "pyserial>=3.5,<4"]
# ///
"""Exercise the SteadKey reset protocol using an existing authenticated BLE pairing."""

import argparse
import asyncio
import getpass
import re

import steadkey_ble_regression as ble
from steadkey_items_ble_regression import (
    BoardButtons, close_view, list_items, management_session, open_view, reset_main, upload, verify,
)


async def reset_call(board, operation, arguments=None):
    return await board.command("relay", f"device.reset.{operation}", {
        97: board.identity_token, 99: board.management, **(arguments or {}),
    })


async def issue(board, operation):
    result = await reset_call(board, "challenge", {2: operation})
    verify(result[1] == operation and len(result[2]) == 16 and
           re.fullmatch(r"[0-9]{4}", result[3]) and
           0 < result[4] <= 90_000, "Reset challenge returns only the four-digit code")
    return result


async def assert_cancel(board, buttons):
    before = await reset_call(board, "status")
    first = await issue(board, 1)
    second = await issue(board, 2)
    await ble.expect(0xe2, reset_call(board, "submit", {2: 1, 3: first[2], 4: first[3]}))
    wrong_digits = f"{(int(second[3]) + 1) % 10000:04d}"
    await ble.expect(0x02, reset_call(board, "submit", {2: 2, 3: second[2], 4: wrong_digits}))
    await ble.expect(0x02, reset_call(board, "submit", {2: 2, 3: second[2], 4: f"重置设置 {second[3]}"}))
    await ble.expect(0x02, reset_call(board, "submit", {2: 1, 3: second[2], 4: second[3]}))
    await buttons.touch()
    verify(await reset_call(board, "status") == before, "Premature short press cannot execute reset")
    wait = await reset_call(board, "submit", {2: 2, 3: second[2], 4: second[3]})
    verify(0 < wait[1] <= 30_000, "The board starts its own 30-second confirmation window")
    await reset_call(board, "cancel", {3: second[2]})
    await asyncio.sleep(0.35)
    await buttons.touch()
    await ble.expect(0xe2, reset_call(board, "submit", {2: 2, 3: second[2], 4: second[3]}))
    verify(await reset_call(board, "status") == before, "Cancelled reset does not execute or reboot")
    print("PASS replaced challenge, wrong operation/code, premature press, and cancel", flush=True)


async def require_pin_unset(buttons, pin, peer):
    try:
        async with management_session(buttons, pin, peer):
            raise AssertionError("The old PIN still opens the board after clearing user data")
    except ble.StatusError as error:
        verify(error.code == ble.STATUS_CODE["pinNotSet"], "Cleared data returns to first PIN setup")


async def settings_and_bonds(board):
    args = {97: board.identity_token, 99: board.management}
    return (await board.command("relay", "settings.read", args),
            await board.command("relay", "device.bonds.list", args))


async def assert_no_items(board):
    counts = await board.management_call(20)
    verify(not any(counts[k] for k in (18, 19, 20)), "Passkeys, TOTP and shortcuts were erased")
    for kind in (1, 2, 3):
        view = await open_view(board, kind)
        try:
            rows, _ = await list_items(board, kind, view)
            verify(not rows, "Login, Card and SecureNote were erased")
        finally:
            await close_view(board, kind, view)


async def assert_execute(buttons, pin, peer, operation):
    async with management_session(buttons, pin, peer) as (board, peer):
        before = await reset_call(board, "status")
        verify(before[6] is True and before[1] != 1,
               "Destructive execution requires an idle bond-preserving reset fixture")
        before_settings, before_bonds = await settings_and_bonds(board)
        before_counts = await board.management_call(20)
        challenge = await issue(board, operation)
        await reset_call(board, "submit", {2: operation, 3: challenge[2], 4: challenge[3]})
        await buttons.touch()
        async with asyncio.timeout(22):
            while True:
                result = await reset_call(board, "status")
                if result[1] == 2 and result[2] == challenge[2]:
                    verify(result[3] == operation and result[4] == 100 and result[5] and result[8] == 2,
                           "Completion certifies the exact operation and announced reboot")
                    break
                await asyncio.sleep(0.12)
    await buttons.wait_log(b"BLE host synchronized")
    clears_pin = operation in (1, 3)
    if clears_pin:
        await require_pin_unset(buttons, pin, peer)
    async with management_session(buttons, pin, peer, initialize_pin=clears_pin) as (board, actual_peer):
        verify(actual_peer == peer, "Same peer on the explicitly bond-preserving fixture")
        result = await reset_call(board, "status")
        verify(result[1] == 2 and result[2] == challenge[2] and result[4] == 100 and not result[5],
               "Same completed operation after reboot and successful PIN admission")
        if clears_pin:
            await assert_no_items(board)
        if operation == 1:
            verify(await settings_and_bonds(board) == (before_settings, before_bonds),
                   "Clear user data preserves settings and BLE bonds")
        elif operation == 2:
            observed_counts = await board.management_call(20)
            verify(all(observed_counts[k] == before_counts[k] for k in (18, 19, 20)),
                   "Reset settings preserves active items and the original PIN")
    pin_result = "first PIN setup" if clears_pin else "original PIN"
    print(f"PASS fixture reset operation {operation}, restart and {pin_result}", flush=True)
    if operation in (2, 3):
        print("NOT COVERED on the bond-preserving fixture: production bond removal", flush=True)


async def assert_disconnect_clear(buttons, pin, peer):
    if not peer:
        raise ValueError("disconnect-clear requires the existing paired board identifier")
    async with management_session(buttons, pin, peer) as (board, _):
        before = await reset_call(board, "status")
        abandoned = await issue(board, 1)
        wait = await reset_call(board, "submit", {2: 1, 3: abandoned[2], 4: abandoned[3]})
    await asyncio.sleep(wait[1] / 1000 + 0.5)
    async with management_session(buttons, pin, peer) as (board, _):
        verify(await reset_call(board, "status") == before, "Disconnect before short press does not start clear")
        await ble.expect(0xe2, reset_call(board, "submit", {2: 1, 3: abandoned[2], 4: abandoned[3]}))
        await upload(board, 1, "SteadKey disconnect-clear fixture", "disconnect-clear")
        challenge = await issue(board, 1)
        await reset_call(board, "submit", {2: 1, 3: challenge[2], 4: challenge[3]})
        buttons.clear_log()
        await buttons.touch()
        await buttons.wait_log(b"Vault reset checkpoint")
    await buttons.wait_log(b"BLE host synchronized", timeout=25)
    await asyncio.sleep(1.0)
    await require_pin_unset(buttons, pin, peer)
    async with management_session(buttons, pin, peer, initialize_pin=True) as (board, _):
        after = await reset_call(board, "status")
        verify(after[1] == 2 and after[2] == challenge[2] and after[3] == 1 and after[4] == 100,
               "The original clear completes despite the lost connection")
        view = await open_view(board, 1)
        try:
            rows, _ = await list_items(board, 1, view)
            verify(not rows, "Confirmed clear removes Login data and preserves management access")
        finally:
            await close_view(board, 1, view)
    print("PASS interrupted client before press leaves state unchanged; confirmed clear finishes after disconnect",
          flush=True)


async def run(args, pin):
    buttons = BoardButtons(args.port)
    try:
        await reset_main(buttons)
        if args.only in (None, "cancel"):
            async with management_session(buttons, pin, args.peer) as (board, _):
                await assert_cancel(board, buttons)
        elif args.only == "disconnect-erase-data":
            await assert_disconnect_clear(buttons, pin, args.peer)
        else:
            await assert_execute(buttons, pin, args.peer,
                                 {"erase-data": 1, "clear-bonds": 2, "erase-device": 3}[args.only])
    finally:
        buttons.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", required=True, help="explicit fixture serial port")
    parser.add_argument("--peer", required=True, help="previously paired board identifier")
    execution = parser.add_mutually_exclusive_group()
    execution.add_argument("--all", action="store_true", help="safe cancellation cases only")
    execution.add_argument("--only", choices=("cancel", "erase-data", "clear-bonds", "erase-device",
                                               "disconnect-erase-data"),
                           help="explicit fixture reset case; clear-bonds uses the reset-settings flow")
    parser.add_argument("--disposable-fixture", action="store_true",
                        help="confirm the named test-board fixture may be erased")
    args = parser.parse_args()
    if args.only not in (None, "cancel") and not args.disposable_fixture:
        parser.error("destructive cases require --disposable-fixture")
    pin = getpass.getpass("Authorized SteadKey PIN: ")
    if not pin.isascii() or not 4 <= len(pin) <= 63:
        parser.error("expected a 4 to 63 byte ASCII PIN")
    asyncio.run(asyncio.wait_for(run(args, pin.encode()), timeout=180))


if __name__ == "__main__":
    main()
