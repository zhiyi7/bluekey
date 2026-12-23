#!/usr/bin/env python3
# /// script
# requires-python = ">=3.11"
# dependencies = ["bleak>=1,<3", "cbor2>=5,<7", "cryptography>=44,<49", "pyserial>=3.5,<4"]
# ///
"""Host-only checks for current BlueKey test entry points; no device access."""

import asyncio
import contextlib
import io
import hashlib
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import bluekey_ble_regression as ble
import bluekey_items_ble_regression as items


class LiveSafetyCliTests(unittest.TestCase):
    def test_legacy_ble_requires_target_and_all_never_enters_the_erase_fixture(self):
        parser = ble.build_parser()
        target = ["--peer", "test", "--manual"]
        ble.validate_arguments(parser, parser.parse_args([*target, "--all", "--existing-link", "BlueKey"]))
        for args in ([], ["--all", "--existing-link", "BlueKey"],
                     [*target, "--allow-new-pairing"], [*target, "--all", "--allow-new-pairing"],
                     [*target, "--all", "--only", "erase-data", "--existing-link", "BlueKey"]):
            with self.subTest(args=args), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                ble.validate_arguments(parser, parser.parse_args(args))

    def test_items_requires_target_and_gates_stress_and_setup(self):
        target = ["--peer", "test", "--manual"]
        invalid = [[], ["--all"], ["--manual"], ["--peer", "test"],
                   [*target, "--pair"], [*target, "--initialize-pin"]]
        for group in ("capacity", "note-count", "note-performance", "endurance"):
            invalid.extend(([*target, "--only", group], [*target, "--all", "--only", group]))
        for args in invalid:
            with self.subTest(args=args), patch.object(sys, "argv", ["items", *args]), \
                 contextlib.redirect_stderr(io.StringIO()), patch.object(items, "run") as run, \
                 self.assertRaises(SystemExit):
                items.main()
            run.assert_not_called()
        cases = []

        async def fixture(*run_args, **_):
            cases.append(run_args[4])

        with patch.object(items, "run", fixture):
            for args in (target, [*target, "--all"]):
                with patch.object(sys, "argv", ["items", *args]):
                    items.main()
        self.assertEqual(cases, [None, None])

    def test_reset_requires_target_and_destructive_reset_is_single_case(self):
        import bluekey_reset_ble_regression as reset
        target = ["--port", "/fixture", "--peer", "test"]
        for args in ([], ["--all"], [*target, "--only", "clear-bonds"],
                     [*target, "--only", "erase-data"], [*target, "--all", "--only", "erase-device"]):
            with self.subTest(args=args), patch.object(sys, "argv", ["reset", *args]), \
                 contextlib.redirect_stderr(io.StringIO()), patch.object(reset, "run") as run, \
                 self.assertRaises(SystemExit):
                reset.main()
            run.assert_not_called()
        cases = []

        async def capture(args, pin):
            cases.append(args.only)

        with patch.object(sys, "argv", ["reset", *target, "--all"]), patch.object(reset, "run", capture), \
             patch.object(reset.getpass, "getpass", return_value="1111"):
            reset.main()
        self.assertEqual(cases, [None])


class DiscoveryTests(unittest.TestCase):
    def test_matches_only_current_service_and_selected_peer(self):
        peer = SimpleNamespace(name="BlueKey", address="peer-1")
        adv = SimpleNamespace(local_name="BlueKey", service_uuids=[ble.MAIN_UUIDS["service"].upper()])
        service = ble.MAIN_UUIDS["service"]
        self.assertTrue(ble.matches_existing_peer(peer, adv, "BlueKey", "PEER-1", service))
        self.assertFalse(ble.matches_existing_peer(peer, adv, "BlueKey", "peer-2", service))
        adv.service_uuids = ["b58d3000-31c8-4127-a55b-da2e93e86d7a"]
        self.assertFalse(ble.matches_existing_peer(peer, adv, "BlueKey", None, service))

    def test_new_pairing_only_matches_the_explicit_ble_fixture(self):
        peers = [SimpleNamespace(name="BlueKey", address=address) for address in ("other", "fixture")]
        adv = SimpleNamespace(local_name="BlueKey")

        async def find(predicate, **_):
            return next((peer for peer in peers if predicate(peer, adv)), None)

        with patch.object(ble.BleakScanner, "find_device_by_filter", side_effect=find):
            self.assertEqual(asyncio.run(ble.find_test_board("BlueKey", "FIXTURE")).address, "fixture")
            with self.assertRaisesRegex(RuntimeError, "was not discovered"):
                asyncio.run(ble.find_test_board("BlueKey", "absent"))

    def test_items_does_not_switch_to_a_legacy_service(self):
        services = SimpleNamespace(get_service=lambda uuid: None)
        with self.assertRaisesRegex(AssertionError, "no legacy fallback"):
            items.verify_relay_uuids(SimpleNamespace(services=services))

    def test_ambiguous_names_are_not_selected(self):
        peers = {name: (SimpleNamespace(name="BlueKey", address=name),
                        SimpleNamespace(local_name="BlueKey", service_uuids=[ble.MAIN_UUIDS["service"]]))
                 for name in ("a", "b")}
        async def select_peer(predicate, **_):
            return next((peer for peer, adv in peers.values() if predicate(peer, adv)), None)

        with patch.object(ble.BleakScanner, "discover", return_value=peers), \
                patch.object(ble.BleakScanner, "find_device_by_filter", side_effect=select_peer):
            with self.assertRaisesRegex(AssertionError, "found 2"):
                asyncio.run(ble.discover_existing_peer("BlueKey"))
            self.assertEqual(asyncio.run(ble.discover_existing_peer("BlueKey", "b")).address, "b")

    def test_discover_existing_peer_falls_back_to_connected_darwin_peers(self):
        connected_peer = SimpleNamespace(name="BlueKey", address="connected-1")
        with patch.object(ble.BleakScanner, "discover", return_value={}), \
                patch.object(ble, "_retrieve_connected_peers", return_value=[connected_peer]):
            self.assertEqual(asyncio.run(ble.discover_existing_peer("BlueKey")).address, "connected-1")


class BleContractTests(unittest.TestCase):
    def test_totp_view_open_without_and_with_password(self):
        board = ble.Board(SimpleNamespace(), ble.ManualButtons(input_fn=lambda _: ""))
        board.identity_token = b"i" * 16
        board.management = b"m" * 32
        grant = b"g" * 16
        oath_id = b"12345678"

        async def fake_open(route, code, args=None):
            self.assertEqual((route, code), ("relay", 0x42))
            self.assertEqual(args[1], 31)
            return {1: grant, 2: oath_id, 3: False}

        board.command = fake_open
        result = asyncio.run(board.open_totp_view())
        self.assertEqual(result[3], False)
        self.assertEqual(board.totp_view, grant)
        self.assertEqual(board.oath_id, oath_id)

        challenge = b"c" * 8
        password = "test-oath-password"
        key = ble.oath_derive_key(password, oath_id)

        async def fake_pw(route, code, args=None):
            if 2 not in args:
                return {2: oath_id, 3: True, 4: challenge}
            self.assertEqual(args[2], ble.oath_hmac_sha1(key, challenge))
            return {1: grant, 2: oath_id, 3: True, 5: ble.oath_hmac_sha1(key, args[3])}

        board.command = fake_pw
        board.totp_view = None
        with self.assertRaisesRegex(RuntimeError, "access password"):
            asyncio.run(board.open_totp_view())
        unlocked = asyncio.run(board.open_totp_view(password))
        self.assertEqual(unlocked[1], grant)
        self.assertEqual(board.totp_view, grant)

        async def bad_server(route, code, args=None):
            if 2 not in args:
                return {2: oath_id, 3: True, 4: challenge}
            return {1: grant, 2: oath_id, 3: True, 5: b"\x00" * 20}

        board.command = bad_server
        with self.assertRaisesRegex(AssertionError, "mutual HMAC-SHA1"):
            asyncio.run(board.open_totp_view(password))

    def test_totp_pages_and_touch_read_confirmation(self):
        board = ble.Board(SimpleNamespace(), ble.ManualButtons(input_fn=lambda _: ""))
        board.identity_token = b"i" * 16
        board.management = b"m" * 32
        board.totp_view = b"g" * 16

        async def fake_pages(op, args=None):
            self.assertEqual(op, 18)
            return {
                1: [
                    {1: "plain", 2: "94287082", 7: 0, 8: 60, 9: False},
                    {1: "touch", 7: 1, 9: True},
                ],
                2: 96,
                3: 96,
            }

        board.management_call = fake_pages
        rows = asyncio.run(board.pages(18, 96))
        self.assertEqual(len(rows), 2)

        async def leaking_touch(op, args=None):
            return {1: [{1: "touch", 2: "94287082", 7: 1, 9: True}], 2: 96, 3: 96}

        board.management_call = leaking_touch
        with self.assertRaisesRegex(AssertionError, "hides code"):
            asyncio.run(board.pages(18, 96))

        confirm_id = b"x" * 16
        calls = []

        async def fake_touch_read(route, code, args=None):
            calls.append((code, args))
            if code == 0x42 and args[1] == 4:
                return {90: confirm_id, 91: 30_000, 92: False}
            if code == "pin.confirm.continue":
                if len(calls) == 2:
                    raise ble.StatusError(0x30)
                if len(calls) == 3:
                    return {2: "46119246", 7: 1, 9: True}
                raise ble.StatusError(0xE2)
            raise AssertionError(f"unexpected call {code}")

        async def fake_wait(challenge, token):
            self.assertEqual(challenge[90], confirm_id)

        board = ble.Board(SimpleNamespace(), ble.ManualButtons(input_fn=lambda _: ""))
        board.identity_token = b"i" * 16
        board.management = b"m" * 32
        board.totp_view = b"g" * 16
        board.command = fake_touch_read
        board.wait_for_touch = fake_wait
        result = asyncio.run(board.management_call(4, {2: 1, 3: ble.TIME}))
        self.assertEqual(result[2], "46119246")
        self.assertTrue(result[9])

    def test_ble_cli_validation_accepts_quiet_manual_and_check_management(self):
        parser = ble.build_parser()
        args = parser.parse_args(["--existing-link", "BlueKey", "--peer", "test", "--check-management", "--quiet", "--manual"])
        ble.validate_arguments(parser, args)
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as bad:
            ble.validate_arguments(parser, parser.parse_args(["--allow-new-pairing", "--only", "erase-data", "--peer", "test", "--manual",
                                                               "--check-management"]))
        self.assertEqual(bad.exception.code, 2)

    def test_ble_get_info_distinguishes_fido_and_relay_shapes(self):
        board = ble.Board(SimpleNamespace(), ble.ManualButtons(input_fn=lambda _: ""))
        responses = {
            "fido": {
                1: ["FIDO_2_0", "FIDO_2_1"], 2: ["credProtect", "hmac-secret", "hmac-secret-mc"], 3: b"a" * 16,
                4: {"rk": True, "up": True, "alwaysUv": True, "credMgmt": True, "clientPin": True},
                5: 2048, 6: [2, 1], 9: ["ble"],
                10: [{"alg": alg, "type": "public-key"} for alg in (-7, -8, -9, -19)],
            },
            "relay": {
                1: ["FIDO_2_0", "FIDO_2_1"], 3: b"a" * 16,
                4: {"rk": True, "up": True, "credMgmt": True, "clientPin": True},
                5: 2048, 6: [1], 9: ["ble"], 10: [{"alg": -7, "type": "public-key"}],
            },
        }

        async def fake_command(route, code):
            self.assertEqual(code, 4)
            return responses[route]

        board.command = fake_command
        asyncio.run(board.get_info("fido"))
        asyncio.run(board.get_info("relay"))
        responses["fido"][10] = [{"alg": -7, "type": "public-key"}, {"alg": -8, "type": "public-key"}]
        with self.assertRaisesRegex(AssertionError, "fido GetInfo algorithms"):
            asyncio.run(board.get_info("fido"))
        responses["fido"][10] = [{"alg": alg, "type": "public-key"} for alg in (-7, -8, -9, -19)]
        responses["fido"][6] = [1]
        with self.assertRaisesRegex(AssertionError, "fido FIDO versions"):
            asyncio.run(board.get_info("fido"))

    def test_ble_restore_start_needs_no_result_lookup_id(self):
        board = ble.Board(SimpleNamespace(), ble.ManualButtons(input_fn=lambda _: ""))
        header, tag, key = b"h" * 36, b"t" * 16, b"k" * 32
        board.wrap = lambda op, material, aad: b"w" * 60

        async def fake_management_call(op, args):
            self.assertEqual(op, 12)
            self.assertEqual(args, {2: b"w" * 60, 3: header, 4: tag})

        board.management_call = fake_management_call
        asyncio.run(board.start_restore(header, tag, key))

    def test_ble_export_vault_portable_fragments_and_empty_archive(self):
        board = ble.Board(SimpleNamespace(), ble.ManualButtons(input_fn=lambda _: ""))
        board.wrap_key = b"k" * 32
        shortcut_id = b"1" * 15 + b"\x00"
        logical = ble.cbor2.dumps([shortcut_id, 0, "fixture"])
        payloads = [b"\x03\x01\x00" + logical[:5], b"\x03\x02\x00" + logical[5:]]

        async def fake_management_call(op, args=None):
            if op == 10:
                header = b"BLUEKEY" + state.get("version", b"\x0a") + args[3] + b"n" * 12
                key = hashlib.pbkdf2_hmac("sha256", ble.PASSWORD, args[3], 600_000)
                state.update(header=header, key=key)
                return {1: header, 2: ble.backup_cipher(header, key, 0, b"")}
            self.assertEqual(op, 11)
            idx = args[2]
            payload = payloads[idx - 1] if idx <= len(payloads) else b""
            reply = {1: ble.backup_cipher(state["header"], state["key"], idx, payload)}
            if not payload:
                reply[2] = 0
            return reply

        state = {}
        board.management_call = fake_management_call
        header, _, key, frames, _ = asyncio.run(board.export_vault(4))
        self.assertEqual(ble.backup_entries(header, key, frames), [(3, [shortcut_id, 0, "fixture"], 2)])
        payloads.pop()
        with self.assertRaisesRegex(AssertionError, "interrupted a logical entry"):
            asyncio.run(board.export_vault(4))
        full = b"\x03\x03\x00" + logical
        payloads[:] = [full, full]
        with self.assertRaisesRegex(AssertionError, "duplicate logical ID"):
            asyncio.run(board.export_vault(4))
        payloads.clear()
        self.assertEqual(asyncio.run(board.export_vault(4))[3], [])
        state["version"] = b"\x07"
        with self.assertRaisesRegex(AssertionError, "Portable backup header"):
            asyncio.run(board.export_vault(4))


if __name__ == "__main__":
    unittest.main()
