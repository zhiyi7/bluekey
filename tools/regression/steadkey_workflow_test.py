"""Offline tests of the three public workflow entry points."""
import contextlib
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import steadkey_device as daily
import steadkey_protection as protection
import steadkey_regression as regression
from steadkey_shared import steadkey_rp2350_zero as rp, usb_startup, steadkey_workflow as workflow


class OutputTests(unittest.TestCase):
    def test_firmware_mounts_selected_identity_read_only(self):
        default = workflow.ROOT / "protocol/usb-identity.json"
        with tempfile.TemporaryDirectory() as tmp:
            custom = Path(tmp).resolve() / "test identity.json"
            custom.write_bytes(default.read_bytes())
            for override, expected in (("", default), (str(custom), custom)):
                with patch.dict(os.environ, STEADKEY_USB_IDENTITY_CONFIG=override):
                    args = workflow.docker_args(workflow.ROOT / "firmware")
                    mounts = [arg for arg in args if "target=/protocol/" in arg]
                    self.assertEqual(mounts, [f"type=bind,source={expected},target=/protocol/usb-identity.json,readonly"])
                    self.assertNotIn(str(custom), " ".join(workflow.docker_args(workflow.ROOT)))

    def test_success_never_creates_or_changes_failure_log(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "test-failure.log"
            self.assertEqual(workflow.run([sys.executable, "-c", "print('progress')"], log=log), "progress")
            self.assertFalse(log.exists())
            log.write_text("previous failure")
            workflow.run([sys.executable, "-c", "print('success')"], log=log)
            self.assertEqual(log.read_text(), "previous failure")

    def test_failure_only_saves_useful_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "test-failure.log"
            command = [sys.executable, "-c",
                       "print('[1/20] compiling example.c'); print('FAILED: long output list'); "
                       "print('fatal error: missing header'); raise SystemExit(9)"]
            with self.assertRaisesRegex(AssertionError, "exited 9") as error:
                workflow.run(command, log=log)
            self.assertIn(str(log), str(error.exception))
            self.assertIn("missing header", log.read_text())
            self.assertNotIn("example.c", log.read_text())
            self.assertNotIn("long output list", log.read_text())

    def test_timeout_only_saves_failure_diagnostic(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "test-failure.log"
            with self.assertRaisesRegex(AssertionError, "timed out"):
                workflow.run([sys.executable, "-c", "import time; time.sleep(5)"], log=log, timeout=0.1)
            self.assertIn("timed out", log.read_text())

    def test_signing_failure_never_exposes_private_stdout(self):
        command = [sys.executable, "-c",
                   "import sys; print('private stdout'); print('error: unreadable key', file=sys.stderr); "
                   "raise SystemExit(2)"]
        with self.assertRaisesRegex(AssertionError, "unreadable key") as error:
            workflow.run_private(command)
        self.assertNotIn("private stdout", str(error.exception))


class ArtifactTests(unittest.TestCase):
    def test_s3_build_requires_public_key_before_starting_sdk(self):
        s3 = daily.s3
        with tempfile.TemporaryDirectory() as tmp, \
             patch.object(s3, "ROOT", Path(tmp)), patch.object(s3, "run") as run, \
             patch.dict(s3.os.environ, {"STEADKEY_S3_SIGNING_PUBKEY": str(Path(tmp) / "missing.pem")}):
            with self.assertRaisesRegex(AssertionError, "STEADKEY_S3_SIGNING_PUBKEY"):
                s3.build_firmware("production", 4)
            run.assert_not_called()

    def test_s3_unsigned_build_and_verify_skip_signing_and_use_separate_dir(self):
        s3 = daily.s3
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp) / "s3-supermini-factory-4m-quiet-unsigned"

            def build(profile, capacity, staging, log, *, unsigned=False, firmware_version=None):
                self.assertTrue(unsigned)
                for name in (*s3.S3_UNSIGNED, s3.S3_PARTITION, s3.S3_MANIFEST):
                    path = staging / name
                    path.parent.mkdir(exist_ok=True, parents=True)
                    path.write_bytes(b"fixture")
                return "fake unsigned metadata"

            with patch.object(s3, "directory_for", return_value=directory) as dir_for, \
                 patch.object(s3, "_build_firmware", side_effect=build), \
                 patch.object(s3, "_boot_digest", side_effect=AssertionError("must not read pubkey")), \
                 patch.object(s3, "unsigned_security_config") as check_cfg, \
                 patch.object(s3, "check_firmware_layout", return_value=456) as check_layout, \
                 patch.object(s3, "run") as run_cmd, \
                 patch.dict(s3.os.environ, {"STEADKEY_S3_SIGNING_PUBKEY": str(Path(tmp) / "missing.pem")}):
                s3.build_firmware("production", 4, unsigned=True)
                self.assertEqual({str(p.relative_to(directory)) for p in directory.rglob("*") if p.is_file()},
                                 {*s3.S3_UNSIGNED, s3.S3_PARTITION, s3.S3_MANIFEST})
                result = s3.verify_unsigned("production", 4)
            self.assertIn("signature check skipped", result)
            dir_for.assert_called_with("production", 4, unsigned=True)
            check_cfg.assert_called_once_with(directory)
            check_layout.assert_called_once_with(directory, 4, generate_manifest=False, unsigned=True)
            run_cmd.assert_not_called()

    def test_single_app_unsigned_allows_unpadded_image_within_slot(self):
        import hashlib, struct
        from build_checks import check_single_app as layout
        capacity = 4 * layout.MIB
        layout_id, _, _, rows = layout.expected_layout(capacity)
        table = bytearray()
        for name, (kind, subtype, address, length) in rows.items():
            table += layout.PARTITION.pack(0x50AA, kind, subtype, address, length, name, 0)
        table += b"\xeb\xeb" + b"\xff" * 14 + hashlib.md5(table).digest()
        image = bytearray(10240 + 123)  # Intentionally not 4 KiB aligned.
        image[0] = 0xE9
        image[12:14] = struct.pack("<H", layout.CHIP_ID["esp32s3"])
        image[288:300] = b"SKIM" + bytes((1, 1, layout_id, 0)) + struct.pack("<I", capacity)
        self.assertEqual(layout.check("esp32s3", capacity, bytes(table), bytes(image), unsigned=True), len(image))
        with self.assertRaisesRegex(ValueError, "sector aligned"):
            layout.check("esp32s3", capacity, bytes(table), bytes(image), unsigned=False)
        oversized = bytes(image) + b"\x00" * (layout.APP_SIZE - len(image) + 1)
        with self.assertRaisesRegex(ValueError, "does not fit slot"):
            layout.check("esp32s3", capacity, bytes(table), oversized, unsigned=True)

    def test_s3_rejects_changed_pin_before_reading_private_key(self):
        s3 = daily.s3
        with tempfile.TemporaryDirectory() as tmp, \
             patch.object(s3, "_boot_digest", return_value=b"B" * 32), \
             patch.object(s3, "_s3_signing_key_data") as read_private:
            directory = Path(tmp)
            (directory / "bootloader").mkdir()
            (directory / "bootloader/bootloader.bin").write_bytes(b"A" * 32)
            with self.assertRaisesRegex(AssertionError, "public key mismatch"):
                s3.sign_firmware(directory, 'CONFIG_IDF_TARGET="esp32s3"')
            read_private.assert_not_called()

    def test_rp_build_always_starts_empty_and_preserves_previous_on_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp) / "result"
            directory.mkdir()
            (directory / rp.RP_UNSIGNED).write_bytes(b"old")
            (directory / "otp-snapshot.bin").write_bytes(b"unrelated")
            build_log = directory.with_name("result-failure.log")
            build_log.write_text("old failure")
            args = SimpleNamespace(build_dir=directory)
            stages = []

            def build(staged, log):
                stages.append(staged.build_dir)
                self.assertEqual(list(staged.build_dir.iterdir()), [])
                (staged.build_dir / "CMakeCache.txt").write_text("temporary cache")
                (staged.build_dir / rp.RP_UNSIGNED).write_bytes(b"new")
                if len(stages) == 1:
                    raise ValueError("simulated build failure")

            with patch.object(rp, "_build", side_effect=build):
                with self.assertRaisesRegex(ValueError, "simulated build failure"):
                    rp.build(args)
                self.assertEqual((directory / rp.RP_UNSIGNED).read_bytes(), b"old")
                self.assertTrue(build_log.exists())
                rp.build(args)

            self.assertNotEqual(*stages)
            self.assertTrue(all(not stage.exists() for stage in stages))
            self.assertFalse(build_log.exists())
            self.assertEqual({p.name for p in directory.iterdir()}, {rp.RP_UNSIGNED, "otp-snapshot.bin"})
            self.assertEqual((directory / rp.RP_UNSIGNED).read_bytes(), b"new")

    def test_s3_publishes_only_unsigned_inputs_and_then_final_package(self):
        s3 = daily.s3
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp) / "output"

            def write_files(staging, names):
                for name in names:
                    path = staging / name
                    path.parent.mkdir(exist_ok=True, parents=True)
                    path.write_bytes(b"fixture")

            def build(profile, capacity, staging, log, *, unsigned=False, firmware_version=None):
                self.assertFalse(unsigned)
                write_files(staging, (*s3.S3_UNSIGNED, s3.S3_PARTITION, "log/compile.log", "steadkey.elf"))
                return "fake metadata"

            with patch.object(s3, "directory_for", return_value=directory), \
                 patch.object(s3, "_build_firmware", side_effect=build), \
                 patch.object(s3, "shared_security_config"), \
                 patch.object(s3, "sign_firmware", side_effect=lambda stage, _: write_files(stage, s3.S3_SIGNED)), \
                 patch.object(s3, "_verify_signed", side_effect=lambda stage, *a, **kw:
                                   write_files(stage, (s3.S3_MANIFEST,)) or 123):
                s3.build_firmware("production", 4)
                self.assertEqual({str(p.relative_to(directory)) for p in directory.rglob("*") if p.is_file()},
                                 {*s3.S3_UNSIGNED, s3.S3_PARTITION})
                s3.sign_build("production", 4)
            self.assertEqual({str(p.relative_to(directory)) for p in directory.rglob("*") if p.is_file()},
                             {*s3.S3_SIGNED, s3.S3_PARTITION, s3.S3_MANIFEST})
            self.assertEqual(list(Path(tmp).iterdir()), [directory])

    def test_publish_rejects_linked_output_subfolder_without_touching_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            stage, destination, shared = (root / name for name in ("stage", "output", "shared"))
            for path in (stage, destination, shared, stage / "bootloader"):
                path.mkdir()
            (destination / "bootloader").symlink_to(shared, target_is_directory=True)
            name = "bootloader/app.bin"
            (stage / name).write_bytes(b"candidate")
            (shared / "app.bin").write_bytes(b"original")
            with self.assertRaisesRegex(AssertionError, "symlink"):
                workflow.publish_artifacts(stage, destination, (name,))
            self.assertEqual((shared / "app.bin").read_bytes(), b"original")


class DailyTests(unittest.TestCase):
    def test_firmware_version_precedence_and_bounds(self):
        for board in (["rp2350"], ["esp32-s3", "--flash-mib", "8", "--profile", "production"]):
            base = ["--board", *board, "--only", "build"]
            with patch.dict(daily.os.environ, {"STEADKEY_FIRMWARE_VERSION": "1.2.3-rc.1"}):
                self.assertEqual(daily.parser_and_args(base)[1].firmware_version, "1.2.3-rc.1")
                cli = [*base, "--firmware-version"]
                self.assertEqual(daily.parser_and_args([*cli, "1.0.0"])[1].firmware_version, "1.0.0")
                self.assertEqual(daily.parser_and_args([*cli, "x" * 31])[1].firmware_version, "x" * 31)
                for bad in ("", "x" * 32, "1.0;other", "1.0\n"):
                    with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                        daily.parser_and_args([*cli, bad])

    def test_absent_steps_never_select_a_default(self):
        for board in ("esp32-s3", "rp2350"):
            for extra in ([], ["--except", "verify"], ["--serial", "0123456789ABCDEF"]):
                with self.subTest(board=board, extra=extra), contextlib.redirect_stderr(io.StringIO()), \
                     self.assertRaises(SystemExit):
                    daily.parser_and_args(["--board", board, *extra])

    def test_explicit_selection_and_exclusions(self):
        args = ["--board", "esp32-s3", "--only", "verify,config,sdk-check,build,sign",
                "--flash-mib", "4", "--profile", "production", "--except", "sign,verify"]
        _, _, chosen = daily.parser_and_args(args)
        self.assertEqual(chosen, ["sdk-check", "config", "build"])

    def test_s3_web_flash_only_prepares_verified_artifact(self):
        args = ["device", "--board", "esp32-s3", "--only", "web-flash",
                "--except", "verify", "--port", "/fixture", "--flash-mib", "4", "--profile", "production"]
        with patch.object(sys, "argv", args), patch.object(daily.s3, "verify_signed") as verify, \
             patch.object(daily.subprocess, "run") as serial, contextlib.redirect_stdout(io.StringIO()) as out:
            daily.main()
        verify.assert_called_once_with("production", 4)
        serial.assert_not_called()
        self.assertIn("only prepares the file", out.getvalue())

    def test_s3_unsigned_web_flash_uses_unsigned_verify_and_bin(self):
        args = ["device", "--board", "esp32-s3", "--unsigned", "--only", "web-flash",
                "--flash-mib", "4", "--profile", "production"]
        with patch.object(sys, "argv", args), patch.object(daily.s3, "verify_unsigned", return_value="PASS") as verify, \
             patch.object(daily.s3, "verify_signed") as signed, \
             contextlib.redirect_stdout(io.StringIO()) as out:
            daily.main()
        verify.assert_called_once_with("production", 4)
        signed.assert_not_called()
        self.assertIn("steadkey.bin", out.getvalue())
        self.assertNotIn("steadkey.signed.bin", out.getvalue())

    def test_s3_unsigned_cli_validation(self):
        _, args, chosen = daily.parser_and_args([
            "--board", "esp32-s3", "--unsigned", "--flash-mib", "4", "--profile", "production",
            "--only", "build,verify",
        ])
        self.assertTrue(args.unsigned)
        self.assertEqual(chosen, ["build", "verify"])
        for bad in (
            ["--board", "rp2350", "--unsigned", "--only", "build"],
            ["--board", "esp32-s3", "--unsigned", "--flash-mib", "4", "--profile", "production", "--only", "sign"],
            ["--board", "esp32-s3", "--unsigned", "--flash-mib", "4", "--profile", "production", "--only", "build,sign"],
        ):
            with self.subTest(bad=bad), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                daily.parser_and_args(bad)

    def test_explicit_rp_flash_sequence_is_ordered(self):
        _, _, chosen = daily.parser_and_args([
            "--board", "rp2350", "--only", "reboot,flash,device-info,enter-rom",
            "--serial", "0123456789ABCDEF", "--application-serial", "12345678",
        ])
        self.assertEqual(chosen, ["enter-rom", "device-info", "flash", "reboot"])

    def test_reject_before_running_any_step(self):
        invalid = [
            ["esp32-s3", "--only", "device-info"],
            ["esp32-s3", "--only", "apply"],
            ["esp32-s3", "--only", "clean", "--flash-mib", "4", "--profile", "production"],
            ["esp32-s3", "--only", "build", "--flash-mib", "4"],
            ["esp32-s3", "--only", "verify", "--profile", "production"],
            ["rp2350", "--only", "flash"],
            ["rp2350", "--only", "erase-data", "--serial", "0123456789ABCDEF"],
            ["rp2350", "--only", "flash,erase-data", "--serial", "0123456789ABCDEF",
             "--confirm-erase-user-data"],
        ]
        for args in invalid:
            with self.subTest(args=args), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                daily.parser_and_args(["--board", *args])

    def test_s3_reboot_is_rejected_before_any_usb_call(self):
        for extra in (["--only", "reboot"],
                      ["--only", "device-info,reboot", "--port", "/dev/cu.fixture"]):
            with self.subTest(extra=extra), patch.object(sys, "argv", ["device", "--board", "esp32-s3", *extra]), \
                 patch.object(daily.subprocess, "run") as call, contextlib.redirect_stderr(io.StringIO()) as err, \
                 self.assertRaises(SystemExit):
                daily.main()
            self.assertIn("press RESET once", err.getvalue())
            call.assert_not_called()

    def test_s3_startup_check_only_probes_selected_application(self):
        args = ["device", "--board", "esp32-s3", "--only", "startup-check", "--application-serial", "01234567"]
        with patch.object(sys, "argv", args), patch.object(daily.subprocess, "run") as call:
            daily.main()
        call.assert_called_once()
        self.assertEqual(call.call_args.args[0], daily.startup_probe("01234567"))
        self.assertNotIn("--absent", call.call_args.args[0])
        # Exercise the child interpreter without uv or USB enumeration.
        command = call.call_args.args[0]
        subprocess.run([sys.executable, *command[command.index("python") + 1:-1], "--help"],
                       cwd=call.call_args.kwargs["cwd"], env={**os.environ, "PYTHONPATH": ""},
                       check=True, capture_output=True)

    def test_reboot_precheck_failure_never_requests_reset(self):
        args = SimpleNamespace(board="rp2350", application_serial="01234567")
        with patch.object(daily.subprocess, "run", side_effect=subprocess.CalledProcessError(1, "probe")), \
             patch.object(rp, "reboot") as reboot, self.assertRaisesRegex(ValueError, "no reboot requested"):
            daily.reboot_device(args)
        reboot.assert_not_called()

    def test_rp_uses_picoboot_and_verifies_the_application_serial(self):
        args = SimpleNamespace(board="rp2350", serial="0123456789ABCDEF", application_serial="01234567")
        with patch.object(rp, "rom_target", return_value=("fixture",)), patch.object(rp, "run") as picotool, \
             patch.object(daily.subprocess, "run") as usb:
            args.picotool = "picotool"
            daily.reboot_device(args)
        picotool.assert_called_once_with("picotool", "reboot", "-a", "fixture")
        self.assertEqual(usb.call_args_list[-1].args[0][-1], "01234567")
        for probe in usb.call_args_list:
            self.assertEqual(probe.kwargs["cwd"], workflow.ROOT / "tools")

    def test_usb_probe_ignores_unrelated_devices(self):
        from steadkey_shared.usb_identity import load_usb_identity
        identity = load_usb_identity()
        unrelated = SimpleNamespace(vid=identity.vid, pid=identity.pid_otp_fido_ccid, serial_number="00000000", path="ignore")
        intended = SimpleNamespace(vid=identity.vid, pid=identity.pid_otp_fido_ccid, serial_number="01234567", path="target")
        with patch.object(usb_startup, "sleep"), patch.object(usb_startup, "monotonic", side_effect=[0, 1, 2]):
            found = iter([[unrelated], [unrelated, intended]])
            seen = []
            usb_startup.wait_for_usb_app("01234567", lambda: next(found), lambda path: seen.append(path) or True)
        self.assertEqual(seen, ["target"])

    def test_rp_flash_never_erases_or_reboots_and_checks_otp(self):
        args = SimpleNamespace(application_serial="01234567", picotool="not-a-device")
        with patch.object(rp, "rom_target", return_value=("TEST",)), \
            patch.object(rp, "check_signed_image", return_value=b"fixture"), \
            patch.object(rp, "run") as tool, patch.object(rp, "enter_bootsel") as enter, \
            patch.object(rp, "read_readable_otp", side_effect=[[1], [2]]), \
            self.assertRaisesRegex(ValueError, "OTP differs"):
            rp.flash_image(args, already_in_rom=True)
        enter.assert_not_called()
        self.assertEqual([call.args[1] for call in tool.call_args_list], ["load"])


class RegressionTests(unittest.TestCase):
    def test_default_never_selects_a_device_driver(self):
        _, chosen, _ = regression.parser_and_args([])
        self.assertEqual(chosen, list(regression.DEFAULT))
        _, chosen, _ = regression.parser_and_args(["--except", "web"])
        self.assertEqual(chosen, [group for group in regression.DEFAULT if group != "web"])
        self.assertFalse(set(chosen) & set(regression.DRIVERS))

    def test_one_device_driver_with_explicit_options(self):
        _, chosen, extra = regression.parser_and_args(
            ["--only", "usb-fido", "--", "--serial", "fixture", "--touch"])
        self.assertEqual(chosen, ["usb-fido"])
        self.assertEqual(extra, ["--serial", "fixture", "--touch"])
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            regression.parser_and_args(["--only", "usb-fido"])


class ProtectionTests(unittest.TestCase):
    def test_missing_or_invalid_apply_never_programs(self):
        for board, selected, serial, device_opts in (
            ("esp32-s3", "secure-boot", "0123456789AB", ["--port", "/fixture", "--flash-mib", "4"]),
            ("rp2350", "plan-a", "0123456789ABCDEF", []),
        ):
            flags = ["--protection", selected, "--serial", serial, *device_opts,
                     "--confirm-irreversible-otp-burn"]
            for extra in ([], ["--only", "plan"], ["--only", "apply"],
                          ["--only", "apply", "--protection", selected, "--serial", serial, *device_opts],
                          ["--only", "apply", "--protection", selected, *device_opts,
                           "--confirm-irreversible-otp-burn"],
                          ["--only", "apply", "--serial", serial, *device_opts,
                           "--confirm-irreversible-otp-burn"],
                          ["--only", "apply,plan", "--except", "plan", *flags]):
                with self.subTest(board=board, extra=extra), contextlib.redirect_stderr(io.StringIO()), \
                     patch.object(protection, "provision_otp") as rp_burn, \
                     patch.object(protection, "provision_s3") as s3_burn, self.assertRaises(SystemExit):
                    protection.main(["--board", board, *extra])
                rp_burn.assert_not_called()
                s3_burn.assert_not_called()

    def test_s3_plan_contains_only_explicit_changes(self):
        with contextlib.redirect_stdout(io.StringIO()) as output, patch.object(protection, "provision_s3") as burn:
            protection.main(["--board", "esp32-s3", "--only", "plan", "--protection", "secure-download"])
        self.assertIn('"ENABLE_SECURITY_DOWNLOAD": 1', output.getvalue())
        self.assertIn('"requires_jtag_decision"', output.getvalue())
        self.assertNotIn('"SECURE_BOOT_EN"', output.getvalue())
        self.assertNotIn('"DIS_PAD_JTAG"', output.getvalue())
        self.assertIn('"JTAG policy"', output.getvalue())
        burn.assert_not_called()

        with contextlib.redirect_stdout(io.StringIO()) as output, patch.object(protection, "provision_s3") as burn:
            protection.main(["--board", "esp32-s3", "--only", "plan", "--protection", "secure-download", "--keep-jtag"])
        self.assertIn('"keep_jtag": true', output.getvalue())
        self.assertIn('explicitly kept via --keep-jtag', output.getvalue())
        burn.assert_not_called()

        with contextlib.redirect_stdout(io.StringIO()) as output, patch.object(protection, "provision_s3") as burn:
            protection.main(["--board", "esp32-s3", "--only", "plan", "--protection", "disable-jtag"])
        self.assertIn('"DIS_PAD_JTAG": 1', output.getvalue())
        self.assertIn('"DIS_USB_JTAG": 1', output.getvalue())
        self.assertNotIn('"SECURE_BOOT_EN"', output.getvalue())
        self.assertNotIn('"ENABLE_SECURITY_DOWNLOAD"', output.getvalue())
        self.assertNotIn('"JTAG policy"', output.getvalue())
        burn.assert_not_called()

    def test_s3_dispatch_preserves_order_and_rejects_invalid_mac(self):
        base = ["--board", "esp32-s3", "--only", "apply", "--protection", "secure-download,disable-jtag,secure-boot",
                "--flash-mib", "4", "--port", "/fixture", "--confirm-irreversible-otp-burn", "--serial"]
        with patch.object(protection, "provision_s3") as burn, contextlib.redirect_stderr(io.StringIO()), \
             self.assertRaises(SystemExit):
            protection.main([*base, "01:23:45:67:89:ab"])
        burn.assert_not_called()
        with patch.object(protection, "provision_s3") as burn:
            protection.main([*base, "0123456789AB"])
        opts = burn.call_args.args[0]
        self.assertEqual(opts.protections, ("secure-boot", "disable-jtag", "secure-download"))
        for bad in (
            ["--board", "rp2350", "--only", "plan", "--protection", "disable-jtag"],
            ["--board", "rp2350", "--only", "plan", "--protection", "plan-a", "--keep-jtag"],
            ["--board", "esp32-s3", "--only", "plan", "--protection", "disable-jtag", "--keep-jtag"],
            ["--board", "esp32-s3", "--only", "plan", "--protection", "disable-jtag,secure-download", "--keep-jtag"],
            ["--board", "esp32-s3", "--only", "plan", "--protection", "secure-boot", "--keep-jtag"],
        ):
            with self.subTest(bad=bad), patch.object(protection, "provision_otp") as rp_burn, \
                 patch.object(protection, "provision_s3") as s3_burn, \
                 contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                protection.main(bad)
            rp_burn.assert_not_called()
            s3_burn.assert_not_called()

    def test_rp_existing_reserved_slots_never_extend_provisioning(self):
        for row in (0x90, 0xBF, 0xC11, 49 * 64, 51 * 64 + 17, 0xFE3, 0xFE6, 0xF84, 0xFE0):
            with self.subTest(row=hex(row)):
                raw = bytearray(4096 * 4)
                raw[row * 4] = 1
                args = SimpleNamespace(confirm_irreversible_otp_burn=True, resume_provision=False,
                                       key_pub=None)
                with tempfile.TemporaryDirectory() as scratch, \
                     patch.object(protection, "rom_target"), \
                     patch.object(protection, "public_key_bootkey_hash", return_value=bytes(32)), \
                     patch.object(protection, "_secret_tempdir", return_value=contextlib.nullcontext(scratch)), \
                     patch.object(protection, "read_otp", return_value=raw), \
                     patch.object(protection, "run") as write, \
                     self.assertRaisesRegex(AssertionError, "RP2350|Page 48"):
                    protection.provision_otp(args)
                write.assert_not_called()

    def test_snapshot_will_not_overwrite(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "snapshot.bin"
            protection.save_private_snapshot(path, b"private")
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            with self.assertRaises(FileExistsError):
                protection.save_private_snapshot(path, b"replacement")


if __name__ == "__main__":
    unittest.main()
