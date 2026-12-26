"""Offline tests for the PC/SC USB card regression (no hardware)."""
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from io import StringIO
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import steadkey_usb_cards_regression as cards


class CardDriverTest(unittest.TestCase):
    def test_cli_pins_serial_and_does_not_log_secrets(self):
        with patch.object(cards.subprocess, "run", return_value=SimpleNamespace(returncode=1)) as run:
            with self.assertRaises(AssertionError) as failed:
                cards.run_ykman(44, "piv", "certificates", "delete", "-m", "test-secret", "9e")
            self.assertEqual(run.call_args.args[0][:3], ["ykman", "--device", "44"])
            self.assertIn("--no-update-chuid", run.call_args.args[0])
            self.assertNotIn("test-secret", str(failed.exception))

    def test_cli_preserves_chuid_on_import(self):
        with patch.object(cards.subprocess, "run", return_value=SimpleNamespace(returncode=0, stdout="")) as run:
            cards.run_ykman(44, "piv", "certificates", "import", "9e", "test.pem")
            self.assertEqual(run.call_args.args[0][3:],
                             ["piv", "certificates", "import", "--no-update-chuid", "9e", "test.pem"])

    def test_large_certificate_fits_piv_object(self):
        key = cards.ec.generate_private_key(cards.ec.SECP256R1())
        cert = cards._build_large_test_cert(key.public_key())
        der = cert.public_bytes(cards.serialization.Encoding.DER)
        self.assertGreater(len(der), 1600)
        self.assertLessEqual(len(cards.ber_tlv(0x53, cards.ber_tlv(0x70, der) + bytes.fromhex("710100fe00"))), 2560)

    def test_unknown_aid_requires_exact_status_before_reselect(self):
        with (patch.object(cards, "SmartCardProtocol") as protocol,
              patch.object(cards, "usb_info", return_value=SimpleNamespace(serial=44)) as info):
            send = protocol.return_value.send_apdu
            send.side_effect = cards.ApduError(b"", 0x6A82)
            cards.check_ccid(None, 44)
            send.assert_called_once_with(0, 0xA4, 4, 0, b"\xaa")
            send.side_effect = cards.ApduError(b"", 0x6A86)
            with self.assertRaisesRegex(AssertionError, "6a86"):
                cards.check_ccid(None, 44)
            info.assert_called_once_with(None)

    def test_signature_counter_requires_complete_template(self):
        proto = Mock()
        proto.send_apdu.return_value = bytes.fromhex("7a 05 93 03 01 02 03")
        self.assertEqual(cards.signature_count(proto), 0x010203)
        for invalid in ("93 03 01 02 03", "7a 04 93 03 01 02 03", "7a 05 93 03 01 02"):
            proto.send_apdu.return_value = bytes.fromhex(invalid)
            with self.assertRaises(AssertionError):
                cards.signature_count(proto)

    def test_requires_target_and_explicit_write_case(self):
        for argv in ([], ["--serial", "0"], ["--serial", "44", "--apply"],
                     ["--serial", "44", "--only", "piv", "--apply"], ["--self-test", "--serial", "44"]):
            with self.subTest(argv=argv), redirect_stderr(StringIO()), self.assertRaises(SystemExit):
                cards.parse_args(argv)

    def test_each_write_case_is_plan_only_without_apply(self):
        with patch.object(cards, "find_reader") as find, redirect_stdout(StringIO()):
            for case in cards.WRITE_CASES:
                cards.run(cards.parse_args(["--serial", "44", "--only", case]))
            find.assert_not_called()

    def test_reader_is_selected_by_exact_usb_serial_not_name(self):
        @contextmanager
        def bind(reader):
            serial, transport = reader
            yield SimpleNamespace(serial=serial, transport=transport)
        usb, nfc = cards.TRANSPORT.USB, cards.TRANSPORT.NFC
        with patch.object(cards, "connect", bind), patch.object(cards, "usb_info", lambda c: c):
            with patch.object(cards, "readers", return_value=[(44, nfc), (43, usb), (44, usb)]):
                self.assertEqual(cards.find_reader(44), (44, usb))
            with patch.object(cards, "readers", return_value=[(44, usb), (44, usb)]):
                with self.assertRaisesRegex(AssertionError, "found 2"):
                    cards.find_reader(44)

    def test_read_mode_reports_absent_apps_and_continues_on_failure(self):
        @contextmanager
        def bind(reader, *, exclusive=False):
            self.assertFalse(exclusive)
            yield reader
        readers = {case: Mock() for case in cards.READ_CASES}
        readers["oath"].side_effect = AssertionError("case failed")
        enabled = cards.CAPABILITY.OATH | cards.CAPABILITY.PIV
        info = SimpleNamespace(serial=44, config=SimpleNamespace(
            enabled_capabilities={cards.TRANSPORT.USB: enabled}))
        with (patch.object(cards, "find_reader"), patch.object(cards, "connect", bind),
              patch.object(cards, "usb_info", return_value=info), patch.object(cards, "READERS", readers),
              redirect_stderr(StringIO()), redirect_stdout(StringIO()) as output):
            with self.assertRaisesRegex(AssertionError, "oath"):
                cards.run(cards.parse_args(["--serial", "44"]))
            self.assertIn("NOT COVERED openpgp", output.getvalue())
            readers["ccid"].assert_called_once()
            readers["piv"].assert_called_once()
            readers["openpgp"].assert_not_called()
            with self.assertRaisesRegex(AssertionError, "openpgp is not enabled"):
                cards.run(cards.parse_args(["--serial", "44", "--only", "openpgp"]))

    def test_apply_requires_unchanged_serial_enabled_app_and_exclusive_open(self):
        @contextmanager
        def bind(reader, *, exclusive=False):
            self.assertTrue(exclusive)
            yield reader
        exercise = Mock()
        caps = {cards.TRANSPORT.USB: cards.CAPABILITY(0)}
        info = SimpleNamespace(serial=43, config=SimpleNamespace(enabled_capabilities=caps))
        argv = ["--serial", "44", "--only", "piv-key", "--apply"]
        with (patch.object(cards, "find_reader"), patch.object(cards, "connect", bind),
              patch.object(cards, "usb_info", return_value=info),
              patch.dict(cards.EXERCISES, {"piv-key": exercise})):
            with self.assertRaisesRegex(AssertionError, "reader changed"):
                cards.run(cards.parse_args(argv))
            info.serial = 44
            with self.assertRaisesRegex(AssertionError, "piv is not enabled"):
                cards.run(cards.parse_args(argv))
            exercise.assert_not_called()
            caps[cards.TRANSPORT.USB] = cards.CAPABILITY.PIV
            cards.run(cards.parse_args(argv))
            exercise.assert_called_once()

    def test_occupied_piv_slot_does_not_authenticate_or_write(self):
        piv = Mock()
        with patch.object(cards, "PivSession", return_value=piv):
            with self.assertRaisesRegex(AssertionError, "APDU succeeded"):
                cards.exercise_piv(None)
        piv.authenticate.assert_not_called()
        piv.generate_key.assert_not_called()
        piv.delete_key.assert_not_called()

    def test_occupied_openpgp_slot_does_not_prompt_for_pin(self):
        proto = Mock()
        with (patch.object(cards, "openpgp", return_value=proto), patch.object(cards, "getpass") as password,
              self.assertRaisesRegex(AssertionError, "APDU succeeded")):
            cards.exercise_openpgp(None)
        password.assert_not_called()
        proto.send_apdu.assert_called_once_with(0, 0x47, 0x81, 0, b"\xb6\x00")

    def test_occupied_new_piv_and_openpgp_slots_do_not_prompt_or_write(self):
        piv = Mock()
        with (patch.object(cards, "PivSession", return_value=piv), patch.object(cards, "getpass") as secret):
            for fn in (cards.exercise_piv_25519, cards.exercise_piv_rsa_p384, cards.exercise_piv_touch):
                with self.subTest(fn=fn.__name__), self.assertRaisesRegex(AssertionError, "APDU succeeded"):
                    fn(None, 44)
            secret.assert_not_called()
            piv.authenticate.assert_not_called()
            piv.generate_key.assert_not_called()

        proto = Mock()
        with (patch.object(cards, "openpgp", return_value=proto), patch.object(cards, "getpass") as secret):
            for fn in (cards.exercise_openpgp_25519, cards.exercise_openpgp_rsa, cards.exercise_openpgp_touch):
                with self.subTest(fn=fn.__name__), self.assertRaisesRegex(AssertionError, "APDU succeeded"):
                    fn(None, 44)
            secret.assert_not_called()

    def test_openpgp_kdf_refuses_already_enabled_state_without_prompt(self):
        proto = Mock()
        proto.send_apdu.return_value = bytes.fromhex("810103")
        with (patch.object(cards, "openpgp", return_value=proto), patch.object(cards, "getpass") as secret,
              self.assertRaisesRegex(AssertionError, "already enabled")):
            cards.exercise_openpgp_kdf(None, 44)
        secret.assert_not_called()

    def test_ykman_cli_requires_openpgp_enabled(self):
        info = SimpleNamespace(config=SimpleNamespace(
            enabled_capabilities={cards.TRANSPORT.USB: cards.CAPABILITY.PIV}))
        with (patch.object(cards, "usb_info", return_value=info),
              patch.object(cards, "getpass") as secret,
              self.assertRaisesRegex(AssertionError, "openpgp is not enabled")):
            cards.exercise_ykman_cli(None, 44)
        secret.assert_not_called()


if __name__ == "__main__":
    unittest.main()
