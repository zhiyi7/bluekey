from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from steadkey_shared import steadkey_s3 as s3


class S3BuildMetadataTests(unittest.TestCase):
    def test_full_build_ignores_cached_objects_and_restores_previous_image_on_error(self):
        with TemporaryDirectory() as path:
            out = Path(path) / "build"
            out.mkdir()
            previous = out / s3.S3_SIGNED[0]
            previous.write_bytes(b"old")
            stages = []

            def failed_build(profile, capacity, directory, log, *, unsigned=False, firmware_version=None):
                self.assertEqual(list(directory.iterdir()), [])
                stages.append(directory)
                (directory / "build.ninja").touch()
                raise RuntimeError("compile failed")

            with patch.object(s3, "directory_for", return_value=out), \
                 patch.object(s3, "_build_firmware", side_effect=failed_build):
                with self.assertRaisesRegex(RuntimeError, "compile failed"):
                    s3.build_firmware("production")
            self.assertEqual(previous.read_bytes(), b"old")
            self.assertFalse(stages[0].exists())
            self.assertEqual(list(Path(path).iterdir()), [out])

    def test_app_descriptor_must_have_the_current_version_and_timestamp(self):
        with TemporaryDirectory() as path:
            out = Path(path)
            (out / "project_description.json").write_text('{"project_version":"0.1.1"}')
            header = bytearray(144)
            header[0] = 0xe9
            header[32:36] = bytes.fromhex("3254cdab")
            header[48:53] = b"0.1.1"
            header[112:120] = b"00:57:08"
            header[128:139] = b"Dec 14 2026"
            binary = out / "steadkey.bin"
            binary.write_bytes(header)
            start = datetime(2026, 12, 14, 0, 57, 0, tzinfo=timezone.utc)
            end = start.replace(second=34)
            self.assertEqual(s3.check_build_metadata(out, start, end), "0.1.1, 2026-12-14T00:57:08+00:00")
            with self.assertRaisesRegex(AssertionError, "expected version"):
                s3.check_build_metadata(out, start, end, expected_version="1.0.0")
            with self.assertRaisesRegex(AssertionError, "outside this build"):
                s3.check_build_metadata(out, start.replace(second=12), end)
            header[52] = ord("0")
            binary.write_bytes(header)
            with self.assertRaisesRegex(AssertionError, "version does not match"):
                s3.check_build_metadata(out, start, end)
