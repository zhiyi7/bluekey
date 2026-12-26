#!/usr/bin/env python3
# /// script
# requires-python = ">=3.11"
# dependencies = ["bleak>=1,<3", "cbor2>=5,<7", "cryptography>=44,<49", "pyserial>=3.5,<4"]
# ///
"""Run grouped tests against an already installed SteadKey and an existing bond."""

import argparse
import asyncio
import getpass
import os


GROUPS = {
    "device": ("read-only", True),
    "fido": ("creates and removes one generated passkey", False),
    "passkey": ("creates, lists, reads, and removes one passkey via BLE management", False),
    "private": ("device info, settings, capabilities, and reset status", False),
    "login": ("creates and removes one generated Login", False),
    "credit-card": ("creates and removes one generated payment card", False),
    "note": ("creates and removes one generated note", False),
    "totp": ("creates, lists, reads (plain + touch), edits, and tests TOTP password lock/clear", False),
    "reconnect": ("read-only, includes idle time", True),
    "backup-restore": ("isolated fixture required; not executed by this entry", False),
    "pin-migration": ("isolated fixture required; not executed by this entry", False),
    "shortcut": ("creates and deletes one unoccupied BOOT shortcut; no HID output", False),
}
UNAVAILABLE = {"backup-restore", "pin-migration"}
ITEM_KINDS = {"login": 1, "credit-card": 2, "note": 3}
# Run physical-confirmation cases before read-only discovery and reconnect checks.
MANAGEMENT_ORDER = ("passkey", "totp", *ITEM_KINDS, "shortcut", "private")


def select_groups(parser, only, skip, *, run_all=False):
    if run_all:
        requested = set(GROUPS) - UNAVAILABLE
    elif only:
        requested = set(only)
    else:
        requested = {name for name, (_, default) in GROUPS.items() if default}
    groups = [name for name in GROUPS if name in requested and name not in skip]
    if not groups:
        parser.error("no test groups selected")
    return groups


class ExistingBoard:
    def __init__(self, args, pin):
        self.args = args
        self.pin = pin

    def buttons(self):
        import steadkey_ble_regression as ble

        return ble.create_buttons(self.args.port, quiet=self.args.quiet, manual=self.args.manual)

    async def run(self, group):
        import steadkey_ble_regression as ble

        buttons = self.buttons()
        try:
            await ble.check_existing_link(
                buttons, self.args.name, peer_id=self.args.peer,
                fido_pin=self.pin if group == "fido" else None,
                idle_seconds=30 if group == "reconnect" else 0,
            )
        finally:
            buttons.close()

    async def run_management(self, groups):
        import steadkey_items_ble_regression as items

        buttons = self.buttons()
        try:
            if not getattr(buttons, "manual", False):
                # Opening the CH340 port can reset the attached board.
                await asyncio.sleep(1.5)
            async with asyncio.timeout(180 + 90 * len(groups)):
                async with items.management_session(buttons, self.pin, self.args.peer) as (board, _):
                    failures = 0
                    for group in groups:
                        failures += await run_group(self.run_management_group, group, board, timeout=90)
                    if self.args.manual:
                        print("管理批次已结束，不再需要按键。", flush=True)
                    return failures
        except Exception as error:
            for group in groups:
                print(f"FAIL {group}: management session: {type(error).__name__}: {error}", flush=True)
            return len(groups)
        finally:
            buttons.close()

    async def run_management_group(self, group, board):
        import steadkey_ble_regression as ble
        import steadkey_items_ble_regression as items

        if group == "private":
            from steadkey_reset_ble_regression import reset_call

            await board.get_info("relay")
            info = await board.management_call(20)
            ble.verify_device_info(info)
            await board.management_call(1)
            await board.management_call(21)
            await items.item_command(board, "item.capabilities", {
                97: board.identity_token, 99: board.management,
            })
            await reset_call(board, "status")
        elif group == "passkey":
            info = await board.management_call(20)
            await ble.exercise_passkey_management(board, info[23], pin=self.pin)
        elif group == "totp":
            await self.check_totp(board, ble)
        elif group == "shortcut":
            await check_shortcut(board, ble)
        else:
            caps = await items.item_command(board, "item.capabilities", {
                97: board.identity_token, 99: board.management,
            })
            kind = ITEM_KINDS[group]
            if not any(row[1] == kind for row in caps[5]):
                raise RuntimeError(f"{group} is unavailable on this board")
            run_id = os.urandom(6).hex()
            await items.exercise_kind(board, kind, group, run_id)
            if group == "note":
                await items.exercise_note_boundary(board, run_id)

    @staticmethod
    async def check_totp(board, ble):
        info = await board.management_call(20)
        await ble.exercise_totp_suite(board, info[24], test_access_password=False)


async def check_shortcut(board, ble):
    slot = 0  # BOOT single click; the run never presses it while text is present.
    not_found = ble.STATUS_CODE["notFound"]
    before = await board.management_call(20)
    await ble.expect(not_found, board.management_call(8, {2: slot}))
    await board.management_call(9, {2: slot, 3: "SteadKey regression"})
    try:
        result = await board.management_call(8, {2: slot})
        ble.verify(result.get(1) == "SteadKey regression", "Shortcut readback")
    finally:
        await board.management_call(9, {2: slot, 3: ""})
    await ble.expect(not_found, board.management_call(8, {2: slot}))
    after = await board.management_call(20)
    ble.verify(before[20] == after[20], "Deleting the shortcut restores the original record count")


async def run_group(run, group, *args, timeout):
    try:
        async with asyncio.timeout(timeout):
            await run(group, *args)
    except Exception as error:
        print(f"FAIL {group}: {type(error).__name__}: {error}", flush=True)
        return 1
    print(f"PASS {group}", flush=True)
    return 0


async def run_groups(adapter, groups):
    failures = 0
    if isinstance(adapter, ExistingBoard):
        management_groups = [group for group in MANAGEMENT_ORDER if group in groups]
        # Standard FIDO has its own confirmation and precedes the management session.
        if "fido" in groups:
            failures += await run_group(adapter.run, "fido", timeout=300)
            groups = [group for group in groups if group != "fido"]
        if management_groups:
            failures += await adapter.run_management(management_groups)
            groups = [group for group in groups if group not in management_groups]
    for group in groups:
        if group in UNAVAILABLE:
            print(f"SKIP {group}: {GROUPS[group][0]}", flush=True)
            failures += 1
            continue
        failures += await run_group(adapter.run, group, timeout=180)
    return int(failures != 0)


def main(argv=None, *, adapter_factory=ExistingBoard):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--list", action="store_true", help="list groups without accessing hardware")
    parser.add_argument("--all", action="store_true", help="run all safe existing-bond groups")
    parser.add_argument("--only", action="append", choices=GROUPS, default=[])
    parser.add_argument("--skip", action="append", choices=GROUPS, default=[])
    parser.add_argument("--port", help="explicitly authorized board serial port")
    parser.add_argument("--peer", help="previously paired BLE identifier of the same board")
    parser.add_argument("--name", default="SteadKey")
    parser.add_argument("--quiet", action="store_true", help="do not wait for UART logs (for quiet/production firmware)")
    parser.add_argument("--manual", action="store_true", help="prompt for manual BOOT/RESET presses without CH340 serial control")
    args = parser.parse_args(argv)
    if args.list:
        for group, (description, default) in GROUPS.items():
            print(f"{group}{' (default)' if default else ''}: {description}")
        return 0
    if args.all and args.only:
        parser.error("--all cannot be combined with --only")
    groups = select_groups(parser, args.only, args.skip, run_all=args.all)
    runnable = set(groups) - UNAVAILABLE
    if runnable and (not args.peer or (not args.port and not args.manual)):
        parser.error("--peer and either --port or --manual are required to access the designated board")
    pin = None
    if runnable - {"device", "reconnect"}:
        value = getpass.getpass("SteadKey PIN: ")
        if not value.isascii() or not 4 <= len(value) <= 63:
            parser.error("PIN must be 4 to 63 ASCII bytes")
        pin = value.encode()
    return asyncio.run(run_groups(adapter_factory(args, pin) if runnable else None, groups))


if __name__ == "__main__":
    raise SystemExit(main())
