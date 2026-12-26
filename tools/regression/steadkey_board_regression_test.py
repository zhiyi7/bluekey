import contextlib
import io
import unittest
from unittest.mock import patch

import steadkey_board_regression as runner


class CLI(unittest.TestCase):
    def test_list_never_constructs_adapter(self):
        def forbidden(*_):
            self.fail("list constructed an adapter")

        with contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(runner.main(["--list"], adapter_factory=forbidden), 0)
        self.assertIn("device (default)", output.getvalue())

    def test_stable_order_duplicate_groups_and_exclusions(self):
        calls = []

        class Adapter:
            def __init__(self, args, pin):
                self.port = args.port

            async def run(self, group):
                calls.append((self.port, group))

        with contextlib.redirect_stdout(io.StringIO()):
            result = runner.main(["--only", "reconnect", "--only", "device", "--only", "reconnect",
                                  "--only", "backup-restore", "--skip", "backup-restore",
                                  "--port", "/dev/fake", "--peer", "fake-peer"], adapter_factory=Adapter)
        self.assertEqual(result, 0)
        self.assertEqual(calls, [("/dev/fake", "device"), ("/dev/fake", "reconnect")])

    def test_invalid_groups_and_missing_target_fall_through_to_no_hardware(self):
        for arguments in (["--only", "bad"], ["--only", "device", "--skip", "device"], []):
            with self.subTest(arguments=arguments), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as failure:
                    runner.main(arguments, adapter_factory=lambda *_: self.fail("constructed an adapter"))
                self.assertEqual(failure.exception.code, 2)

    def test_unavailable_groups_do_not_construct_adapter_or_report_success(self):
        for group in ("backup-restore", "pin-migration"):
            with self.subTest(group=group), contextlib.redirect_stdout(io.StringIO()) as output:
                self.assertEqual(runner.main(["--only", group],
                                  adapter_factory=lambda *_: self.fail("constructed an adapter")), 1)
                self.assertIn("SKIP " + group, output.getvalue())

    def test_failed_group_still_runs_later_independent_group(self):
        calls = []

        class Adapter:
            async def run(self, group):
                calls.append(group)
                if group == "device":
                    raise RuntimeError("fixture failure")

        with contextlib.redirect_stdout(io.StringIO()) as output:
            result = runner.main(["--only", "device", "--only", "reconnect",
                                  "--port", "/dev/fake", "--peer", "fake-peer"],
                                 adapter_factory=lambda *_: Adapter())
        self.assertEqual(result, 1)
        self.assertEqual(calls, ["device", "reconnect"])
        self.assertIn("FAIL device", output.getvalue())
        self.assertIn("PASS reconnect", output.getvalue())


    def test_all_flag_selects_safe_groups_including_passkey_and_totp(self):
        calls = []

        class Adapter:
            def __init__(self, args, pin):
                self.args = args
                self.pin = pin

            async def run(self, group):
                calls.append(group)

        with contextlib.redirect_stdout(io.StringIO()), patch("getpass.getpass", return_value="1111"):
            result = runner.main(["--all", "--manual", "--peer", "fake-peer"], adapter_factory=Adapter)
        self.assertEqual(result, 0)
        self.assertEqual(calls, ["device", "fido", "passkey", "private", "login", "credit-card", "note", "totp", "reconnect", "shortcut"])

        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as bad:
            runner.main(["--all", "--only", "totp", "--manual", "--peer", "fake-peer"],
                        adapter_factory=lambda *_: self.fail("constructed an adapter"))
        self.assertEqual(bad.exception.code, 2)

    def test_actual_adapter_runs_confirmation_groups_before_readonly_in_one_batch(self):
        calls = []

        class Adapter(runner.ExistingBoard):
            async def run(self, group):
                calls.append(group)

            async def run_management(self, groups):
                calls.append(tuple(groups))
                return 0

        with contextlib.redirect_stdout(io.StringIO()), patch("getpass.getpass", return_value="1111"):
            self.assertEqual(runner.main(["--all", "--manual", "--peer", "fake-peer"],
                                         adapter_factory=Adapter), 0)
        self.assertEqual(calls, ["fido", ("passkey", "totp", "login", "credit-card", "note",
                                          "shortcut", "private"), "device", "reconnect"])

    def test_manual_mode_does_not_require_serial_port(self):
        seen = []

        class Adapter:
            def __init__(self, args, pin):
                seen.append((args.port, args.manual, args.quiet, pin))
                self.args = args

            async def run(self, group):
                seen.append(group)

        with contextlib.redirect_stdout(io.StringIO()), patch("getpass.getpass", return_value="1111"):
            result = runner.main(["--only", "totp", "--manual", "--quiet", "--peer", "fake-peer"],
                                 adapter_factory=Adapter)
        self.assertEqual(result, 0)
        self.assertEqual(seen, [(None, True, True, b"1111"), "totp"])


if __name__ == "__main__":
    unittest.main()
