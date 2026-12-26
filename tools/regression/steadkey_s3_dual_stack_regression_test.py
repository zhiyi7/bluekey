#!/usr/bin/env python3
"""Offline tests for fixture sequencing; no USB, BLE, or board mutations."""

import unittest
from contextlib import asynccontextmanager
from types import SimpleNamespace
from unittest.mock import patch

import steadkey_s3_dual_stack_regression as suite


class FakeBoard:
    identity_token = b"i" * 16
    management = b"m" * 32

    def __init__(self):
        self.settings = {1: "S3 fixture", 6: 310, 7: 60, 8: False,
                         9: bytes(420), 16: 255, 17: -1}
        self.writes = []
        self.reboots = 0
        self.drop_at_reset = False

    async def command(self, route, operation, args):
        assert route == "relay"
        assert args[97] == self.identity_token and args[99] == self.management
        assert args[1] == suite.MANAGEMENT[operation]
        if operation == "settings.read":
            return dict(self.settings)
        assert operation == "settings.write"
        self.writes.append(args[8])
        self.settings.update({1: args[2], 6: args[7], 7: args[8],
                              9: args[9], 16: args[16], 17: args[17]})

    async def reboot(self):
        self.reboots += 1
        if self.drop_at_reset:
            self.settings[7] = 60


class SettingsRegressionTest(unittest.IsolatedAsyncioTestCase):
    async def run_fake(self, board):
        @asynccontextmanager
        async def session(buttons, pin, peer):
            self.assertEqual((buttons, pin, peer), (board, b"fixture", "fixture-peer"))
            yield board, peer

        with patch.object(suite, "management_session", session):
            await suite.test_settings(board, b"fixture", "fixture-peer")

    async def test_settings_write_and_restore(self):
        board = FakeBoard()
        original = dict(board.settings)
        await self.run_fake(board)
        self.assertEqual(board.settings, original)
        self.assertEqual((board.writes, board.reboots), ([59, 60], 1))

    async def test_reset_losing_setting_is_failure_not_green(self):
        board = FakeBoard()
        board.drop_at_reset = True
        with self.assertRaisesRegex(AssertionError, "survives"):
            await self.run_fake(board)
        self.assertEqual(board.writes, [59, 60])

    def test_capture_expects_exact_key_down_and_up_per_character(self):
        codes = SimpleNamespace(KEY_S=31, KEY_K=37, KEY_R=19)
        self.assertEqual(suite.expected_key_events("skr", codes),
                         [(31, 1), (31, 0), (37, 1), (37, 0), (19, 1), (19, 0)])


if __name__ == "__main__":
    unittest.main()
