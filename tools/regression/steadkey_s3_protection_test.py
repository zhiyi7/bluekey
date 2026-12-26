"""Offline S3 protection checks against Espressif's virtual eFuse implementation."""
import contextlib
import io
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import espefuse
import espsecure

import steadkey_protection as protection


class S3ProtectionTests(unittest.TestCase):
    # Only the digest reaches virtual eFuse. Keep the SDK's burn and lock logic.
    BOOT_DIGEST = bytes(range(32))

    def setUp(self):
        public_key = self.enterContext(patch.object(protection, "S3_PUB"))
        public_key.open.side_effect = lambda mode: io.BytesIO()
        self.enterContext(patch.object(espsecure, "_digest_sbv2_public_key", return_value=self.BOOT_DIGEST))

    def virtual(self):
        cmd = espefuse.init_commands(chip="esp32s3", virt=True, do_not_confirm=True)
        esp = SimpleNamespace(CHIP_NAME="ESP32-S3", secure_download_mode=False, IS_STUB=False)
        return esp, cmd, ({0: b"fixture"}, self.BOOT_DIGEST, (0x19C000, 4096))

    def _all_blocks_raw(self, cmd):
        return [bytes(block.get_raw()) for block in cmd.efuses.blocks]

    def _diff_bits(self, before, after):
        diffs = []
        for block_idx, (old, new) in enumerate(zip(before, after)):
            self.assertEqual(len(old), len(new))
            for byte_idx, (a, b) in enumerate(zip(old, new)):
                delta = a ^ b
                for bit in range(8):
                    if delta & (1 << bit):
                        diffs.append((block_idx, byte_idx, bit))
        return diffs

    def test_virtual_full_policy_preserves_other_slots_and_global_lock(self):
        with contextlib.redirect_stdout(io.StringIO()):
            esp, cmd, inputs = self.virtual()
            burn = cmd.burn_efuse
            observed = []

            def observe(values):
                observed.extend(values)
                burn(values)

            core = ("hmac-root", "secure-boot", "secure-download")
            with patch.object(protection, "_s3_readback", return_value=esp), patch.object(cmd, "burn_efuse", observe):
                protection.burn_s3(esp, lambda **_: cmd, "000000000000", core,
                                   flash_mib=4, flash_inputs=lambda: inputs, keep_jtag=True)
        efuses = cmd.efuses
        self.assertEqual(observed, ["SECURE_BOOT_EN", "ENABLE_SECURITY_DOWNLOAD"])
        self.assertFalse(efuses["DIS_PAD_JTAG"].get_raw())
        self.assertFalse(efuses["DIS_USB_JTAG"].get_raw())
        self.assertFalse(efuses["SOFT_DIS_JTAG"].get_raw())
        self.assertTrue(efuses["RD_DIS"].is_writeable())
        self.assertFalse(efuses["BLOCK_KEY0"].is_readable())
        self.assertTrue(efuses["BLOCK_KEY1"].is_readable())
        self.assertEqual(efuses["SPI_BOOT_CRYPT_CNT"].get_raw(), 0)
        for i in range(2, 6):
            self.assertTrue(efuses[f"BLOCK_KEY{i}"].is_writeable())
            self.assertFalse(any(efuses[f"BLOCK_KEY{i}"].get_raw()))
        for i in range(3):
            self.assertFalse(efuses[f"SECURE_BOOT_KEY_REVOKE{i}"].get_raw())

    def test_virtual_combined_policy_with_disable_jtag_orders_before_secure_download(self):
        with contextlib.redirect_stdout(io.StringIO()):
            esp, cmd, inputs = self.virtual()
            burn = cmd.burn_efuse
            observed = []

            def observe(values):
                observed.extend(values)
                burn(values)

            with patch.object(protection, "_s3_readback", return_value=esp), patch.object(cmd, "burn_efuse", observe):
                protection.burn_s3(esp, lambda **_: cmd, "000000000000", protection.S3_ORDER,
                                   flash_mib=4, flash_inputs=lambda: inputs)
        efuses = cmd.efuses
        self.assertEqual(observed, ["SECURE_BOOT_EN", "DIS_PAD_JTAG", "DIS_USB_JTAG", "ENABLE_SECURITY_DOWNLOAD"])
        self.assertTrue(efuses["DIS_PAD_JTAG"].get_raw())
        self.assertTrue(efuses["DIS_USB_JTAG"].get_raw())
        self.assertFalse(efuses["DIS_USB_SERIAL_JTAG"].get_raw())
        self.assertFalse(efuses["SOFT_DIS_JTAG"].get_raw())
        self.assertEqual(efuses["RD_DIS"].get_raw(), 1)
        self.assertEqual(efuses["SPI_BOOT_CRYPT_CNT"].get_raw(), 0)

    def test_disable_jtag_only_flips_exact_two_bits_and_is_idempotent(self):
        with contextlib.redirect_stdout(io.StringIO()):
            esp, cmd, _ = self.virtual()
            before_all = self._all_blocks_raw(cmd)
            expected_mask = protection._s3_block0_bitmask(cmd.efuses, protection.S3_JTAG_EFUSES)
            protection.burn_s3(esp, lambda **_: cmd, "000000000000", ("disable-jtag",))
            after_first = self._all_blocks_raw(cmd)

        self.assertTrue(protection._s3_block0_matches_mask(before_all[0], after_first[0], expected_mask))
        self.assertEqual(before_all[1:], after_first[1:])
        self.assertEqual(len(self._diff_bits(before_all, after_first)), 2)
        efuses = cmd.efuses
        self.assertTrue(efuses["DIS_PAD_JTAG"].get_raw())
        self.assertTrue(efuses["DIS_USB_JTAG"].get_raw())
        for other in protection.S3_JTAG_UNCHANGED_FLAGS:
            self.assertEqual(efuses[other].get_raw(), 0, other)
        self.assertEqual(efuses["WR_DIS"].get_raw(), 0)
        self.assertEqual(efuses["RD_DIS"].get_raw(), 0)
        self.assertFalse(efuses["SECURE_BOOT_EN"].get_raw())
        self.assertFalse(efuses["ENABLE_SECURITY_DOWNLOAD"].get_raw())

        # Re-running disable-jtag any number of times must not invoke any burn operation.
        with contextlib.redirect_stdout(io.StringIO()) as output, \
             patch.object(cmd, "burn_efuse", side_effect=AssertionError("must not burn")) as burn_efuse, \
             patch.object(cmd, "burn_key", side_effect=AssertionError("must not burn")) as burn_key, \
             patch.object(cmd, "burn_key_digest", side_effect=AssertionError("must not burn")) as burn_digest:
            for _ in range(3):
                protection.burn_s3(esp, lambda **_: cmd, "000000000000", ("disable-jtag",))
        burn_efuse.assert_not_called()
        burn_key.assert_not_called()
        burn_digest.assert_not_called()
        self.assertEqual(self._all_blocks_raw(cmd), after_first)
        self.assertIn("no eFuse written", output.getvalue())

    def test_disable_jtag_partial_state_burns_only_missing_bit(self):
        for preset, missing in (("DIS_PAD_JTAG", "DIS_USB_JTAG"), ("DIS_USB_JTAG", "DIS_PAD_JTAG")):
            with self.subTest(preset=preset), contextlib.redirect_stdout(io.StringIO()):
                esp, cmd, _ = self.virtual()
                cmd.burn_efuse({preset: "1"})
                before_all = self._all_blocks_raw(cmd)
                expected_mask = protection._s3_block0_bitmask(cmd.efuses, (missing,))
                burn = cmd.burn_efuse
                seen = []

                def observe(values):
                    seen.append(dict(values))
                    burn(values)

                with patch.object(cmd, "burn_efuse", observe):
                    protection.burn_s3(esp, lambda **_: cmd, "000000000000", ("disable-jtag",))
                after = self._all_blocks_raw(cmd)
                self.assertEqual(seen, [{missing: "1"}])
                self.assertTrue(protection._s3_block0_matches_mask(before_all[0], after[0], expected_mask))
                self.assertEqual(before_all[1:], after[1:])
                self.assertEqual(len(self._diff_bits(before_all, after)), 1)
                with patch.object(cmd, "burn_efuse", side_effect=AssertionError("must not reburn")):
                    protection.burn_s3(esp, lambda **_: cmd, "000000000000", ("disable-jtag",))

    def test_disable_jtag_refuses_when_usb_serial_jtag_already_disabled(self):
        with contextlib.redirect_stdout(io.StringIO()):
            esp, cmd, inputs = self.virtual()
            cmd.burn_efuse({"DIS_USB_SERIAL_JTAG": "1"})
            before_all = self._all_blocks_raw(cmd)
            with patch.object(cmd, "burn_efuse") as burn_efuse, \
                 patch.object(cmd, "burn_key") as burn_key, \
                 patch.object(cmd, "burn_key_digest") as burn_digest:
                for selected in (("disable-jtag",), protection.S3_ORDER):
                    with self.assertRaisesRegex(AssertionError, "DIS_USB_SERIAL_JTAG"):
                        protection.burn_s3(esp, lambda **_: cmd, "000000000000", selected,
                                           flash_mib=4, flash_inputs=lambda: inputs)
                burn_efuse.assert_not_called()
                burn_key.assert_not_called()
                burn_digest.assert_not_called()
            self.assertEqual(self._all_blocks_raw(cmd), before_all)

    def test_disable_jtag_noop_succeeds_even_if_wr_dis_locked(self):
        with contextlib.redirect_stdout(io.StringIO()):
            esp, cmd, _ = self.virtual()
            cmd.burn_efuse({"DIS_PAD_JTAG": "1", "DIS_USB_JTAG": "1"})
            cmd.burn_efuse({"WR_DIS": str(1 << 2)})
            self.assertFalse(cmd.efuses["DIS_PAD_JTAG"].is_writeable())
            self.assertFalse(cmd.efuses["DIS_USB_JTAG"].is_writeable())
            before_all = self._all_blocks_raw(cmd)
            with patch.object(cmd, "burn_efuse", side_effect=AssertionError("must not burn")):
                protection.burn_s3(esp, lambda **_: cmd, "000000000000", ("disable-jtag",))
            self.assertEqual(self._all_blocks_raw(cmd), before_all)

    def test_secure_download_refuses_when_jtag_enabled_without_keep_jtag(self):
        with contextlib.redirect_stdout(io.StringIO()):
            esp, cmd, inputs = self.virtual()
            before_all = self._all_blocks_raw(cmd)
            with patch.object(cmd, "burn_efuse") as burn_efuse, \
                 patch.object(cmd, "burn_key") as burn_key, \
                 patch.object(cmd, "burn_key_digest") as burn_digest:
                for selected in (("secure-download",), ("hmac-root", "secure-boot", "secure-download")):
                    with self.assertRaisesRegex(ValueError, "--keep-jtag"):
                        protection.burn_s3(esp, lambda **_: cmd, "000000000000", selected,
                                           flash_mib=4, flash_inputs=lambda: inputs)
                burn_efuse.assert_not_called()
                burn_key.assert_not_called()
                burn_digest.assert_not_called()
            self.assertEqual(self._all_blocks_raw(cmd), before_all)

            # Partial JTAG disablement (only one bit set) must still be refused without --keep-jtag.
            cmd.burn_efuse({"DIS_PAD_JTAG": "1"})
            with patch.object(cmd, "burn_efuse") as burn_efuse:
                with self.assertRaisesRegex(ValueError, "DIS_USB_JTAG"):
                    protection.burn_s3(esp, lambda **_: cmd, "000000000000", ("secure-download",))
                burn_efuse.assert_not_called()

            # Once both JTAG bits are set, secure-download succeeds without --keep-jtag.
            cmd.burn_efuse({"DIS_USB_JTAG": "1"})
            protection.burn_s3(esp, lambda **_: cmd, "000000000000", ("secure-download",))
            self.assertTrue(cmd.efuses["ENABLE_SECURITY_DOWNLOAD"].get_raw())

    def test_secure_download_only_does_not_provision_other_protections(self):
        with contextlib.redirect_stdout(io.StringIO()):
            esp, cmd, _ = self.virtual()
            protection.burn_s3(esp, lambda **_: cmd, "000000000000", ("secure-download",), keep_jtag=True)
        self.assertTrue(cmd.efuses["ENABLE_SECURITY_DOWNLOAD"].get_raw())
        self.assertFalse(cmd.efuses["SECURE_BOOT_EN"].get_raw())
        self.assertFalse(cmd.efuses["DIS_PAD_JTAG"].get_raw())
        self.assertFalse(cmd.efuses["DIS_USB_JTAG"].get_raw())
        self.assertEqual(cmd.efuses["RD_DIS"].get_raw(), 0)

    def test_wrong_serial_or_failed_flash_readback_leaves_fuses_clear(self):
        with contextlib.redirect_stdout(io.StringIO()):
            esp, cmd, inputs = self.virtual()
            with patch.object(protection, "_s3_readback", side_effect=AssertionError("not staged")) as read:
                with self.assertRaisesRegex(AssertionError, "MAC"):
                    protection.burn_s3(esp, lambda **_: cmd, "0123456789AB", protection.S3_ORDER,
                                       flash_mib=4, flash_inputs=lambda: inputs)
                read.assert_not_called()
                with self.assertRaisesRegex(AssertionError, "not staged"):
                    protection.burn_s3(esp, lambda **_: cmd, "000000000000", protection.S3_ORDER,
                                       flash_mib=4, flash_inputs=lambda: inputs)
        self.assertFalse(cmd.efuses["SECURE_BOOT_EN"].get_raw())
        self.assertFalse(cmd.efuses["ENABLE_SECURITY_DOWNLOAD"].get_raw())
        self.assertFalse(cmd.efuses["RD_DIS"].get_raw())


    def test_existing_hmac_blocks_all_burns_and_reports_slot(self):
        for index in (0, 4):
            with self.subTest(index=index), contextlib.redirect_stdout(io.StringIO()):
                esp, cmd, _ = self.virtual()
                cmd.burn_key([f"BLOCK_KEY{index}"], [io.BytesIO(b"X" * 32)], ["HMAC_UP"])
                before = cmd.efuses["RD_DIS"].get_raw()
                with patch.object(cmd, "burn_key") as burn, patch.object(cmd, "burn_efuse") as flags, \
                     patch.object(cmd, "burn_key_digest") as digest, patch.object(protection, "s3_flash_inputs") as build:
                    with self.assertRaisesRegex(ValueError, rf"KEY{index} \(HMAC_UP"):
                        protection.burn_s3(esp, lambda **_: cmd, "000000000000", protection.S3_ORDER,
                                           flash_mib=4, flash_inputs=build)
                    for operation in (burn, flags, digest, build):
                        operation.assert_not_called()
                self.assertEqual(cmd.efuses["RD_DIS"].get_raw(), before)

    def test_unprotected_hmac_key_is_not_reported_as_usable_but_blocks_new_root(self):
        with contextlib.redirect_stdout(io.StringIO()):
            esp, cmd, _ = self.virtual()
            cmd.burn_key(["BLOCK_KEY5"], [io.BytesIO(b"Y" * 32)], ["HMAC_UP"], no_read_protect=True)
            with self.assertRaisesRegex(ValueError, r"KEY5 \(purpose=HMAC_UP; data readable=True"):
                protection.burn_s3(esp, lambda **_: cmd, "000000000000", ("hmac-root",))
        self.assertEqual(cmd.efuses["KEY_PURPOSE_0"].get(), "USER")

    def test_skip_hmac_root_and_apply_separate_protection(self):
        with contextlib.redirect_stdout(io.StringIO()):
            esp, cmd, _ = self.virtual()
            cmd.burn_key(["BLOCK_KEY4"], [io.BytesIO(b"X" * 32)], ["HMAC_UP"])
            protection.burn_s3(esp, lambda **_: cmd, "000000000000", ("secure-download",), keep_jtag=True)
        self.assertTrue(cmd.efuses["ENABLE_SECURITY_DOWNLOAD"].get_raw())
        self.assertEqual(cmd.efuses["RD_DIS"].get_raw(), 1 << 4)
        self.assertEqual(cmd.efuses["KEY_PURPOSE_0"].get(), "USER")
