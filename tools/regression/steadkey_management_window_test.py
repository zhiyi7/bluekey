#!/usr/bin/env python3
"""Deterministic regression-driver tests. No Bluetooth or board access."""

import unittest
from contextlib import asynccontextmanager
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import steadkey_ble_regression as ble
import steadkey_items_ble_regression as items


class ScriptedBoard:
    def __init__(self, statuses):
        self.statuses = iter(statuses)
        self.entries = 0

    async def open_pin_entry(self):
        self.entries += 1
        status = next(self.statuses)
        if status is not None:
            raise ble.StatusError(status)


class ManualFixture:
    manual = True

    def __init__(self):
        self.gestures = 0
        self.now = 0

    async def open_management(self):
        self.gestures += 1

    async def sleep(self, seconds):
        self.now += seconds


class ManagementWindowHarnessTest(unittest.IsolatedAsyncioTestCase):
    async def run_fixture(self, board, buttons):
        with patch.object(items, "time", SimpleNamespace(monotonic=lambda: buttons.now)), \
             patch.object(items, "asyncio", SimpleNamespace(sleep=buttons.sleep)):
            await items.open_physical_pin_entry(board, buttons)

    async def test_only_physical_gesture_reopens_then_waits_for_ticket(self):
        board = ScriptedBoard([0xe2, 0xe2, None])
        buttons = ManualFixture()
        await self.run_fixture(board, buttons)
        self.assertEqual((buttons.gestures, board.entries, buttons.now), (1, 3, 1.5))

    async def test_operator_can_complete_after_27_seconds_without_reprompt(self):
        board = ScriptedBoard([0xe2] * 36 + [None])
        buttons = ManualFixture()
        await self.run_fixture(board, buttons)
        self.assertEqual((buttons.gestures, board.entries, buttons.now), (1, 37, 27))

    async def test_window_still_expired_fails_at_deadline(self):
        board = ScriptedBoard([0xe2] * 82)
        buttons = ManualFixture()
        with self.assertRaisesRegex(ble.StatusError, "0xe2"):
            await self.run_fixture(board, buttons)
        self.assertEqual((buttons.gestures, board.entries, buttons.now), (1, 81, 60))

    async def test_session_connects_known_manual_peer_before_one_gesture(self):
        events = []
        buttons = ManualFixture()

        async def open_management():
            events.append("gesture")

        async def discover(*args):
            self.assertEqual(args, (items.NAME, "test-peer", ble.FIDO_SERVICE))
            events.append("discover")
            return SimpleNamespace(address="test-peer")

        @asynccontextmanager
        async def connect(device, timeout):
            events.append("connect")
            yield SimpleNamespace()

        async def handshake():
            events.append("handshake")

        async def ticket():
            events.append("ticket")

        async def pin(mode, *, pin):
            self.assertEqual((mode, pin), (0x43, b"test"))
            events.append("PIN")

        buttons.open_management = open_management
        board = SimpleNamespace(connect_protocols=handshake, open_pin_entry=ticket, pin=pin)
        with patch.object(items.ble, "discover_existing_peer", discover), \
             patch.object(items, "BleakClient", connect), \
             patch.object(items, "verify_relay_uuids"), \
             patch.object(items, "Board", return_value=board):
            async with items.management_session(buttons, b"test", "test-peer") as result:
                self.assertEqual(result, (board, "test-peer"))
        self.assertEqual(events, ["discover", "connect", "handshake", "gesture", "ticket", "PIN"])

    async def test_automatic_adapter_preserves_gesture_first_and_no_ticket_retry(self):
        events = []

        async def open_management():
            events.append("gesture")

        async def discover(peer):
            events.append("discover")
            return SimpleNamespace(address=peer)

        @asynccontextmanager
        async def connect(device, timeout):
            yield SimpleNamespace()

        buttons = SimpleNamespace(manual=False, open_management=open_management)
        board = SimpleNamespace(connect_protocols=AsyncMock(), open_pin_entry=AsyncMock(),
                                pin=AsyncMock(side_effect=ble.StatusError(0xe2)))
        with patch.object(items, "find_board", discover), \
             patch.object(items, "BleakClient", connect), \
             patch.object(items, "verify_relay_uuids"), \
             patch.object(items, "Board", return_value=board):
            with self.assertRaisesRegex(ble.StatusError, "0xe2"):
                async with items.management_session(buttons, b"test", "test-peer"):
                    self.fail("Expired admission must not become a passing test")
        self.assertEqual(events, ["gesture", "discover"])
        board.open_pin_entry.assert_not_called()
        board.pin.assert_awaited_once()

    async def test_other_status_is_not_relaxed(self):
        board = ScriptedBoard([0xe2, 0x36, None])
        buttons = ManualFixture()
        with self.assertRaisesRegex(ble.StatusError, "0x36"):
            await self.run_fixture(board, buttons)
        self.assertEqual((buttons.gestures, board.entries), (1, 2))

    async def test_ready_window_uses_one_gesture(self):
        board = ScriptedBoard([None])
        buttons = ManualFixture()
        await self.run_fixture(board, buttons)
        self.assertEqual((buttons.gestures, board.entries), (1, 1))


class DeviceInfoContractTest(unittest.TestCase):
    def test_version_metadata_is_not_a_fixed_value(self):
        info = {22: 6, 23: 16, 24: None, 35: {1: "NVS", 2: 256, 3: 32, 4: None, 5: 224}}
        for version in (6, 7):
            ble.verify_device_info({**info, 22: version})
        with self.assertRaisesRegex(AssertionError, "TOTP cap"):
            ble.verify_device_info({**info, 24: 4})


if __name__ == "__main__":
    unittest.main()
