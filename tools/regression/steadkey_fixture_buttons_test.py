import unittest
from unittest.mock import patch

from steadkey_fixture_buttons import RelayButtons


class Relay:
    def __init__(self, ident="TEST1234", mask=0):
        self.ident, self.mask = ident, mask
        self.commands = []
        self.closed = False

    def write(self, data):
        cmd = data.decode().rstrip("\r")
        self.commands.append(cmd)
        result = {"id get": self.ident, "relay readall": f"{self.mask:02x}"}.get(cmd)
        if cmd.startswith("relay writeall "):
            self.mask = int(cmd.split()[-1], 16)
        self.answer = f"{cmd}\r\n{result or ''}\r\n>".encode()

    def read_until(self, *args):
        return self.answer

    def close(self):
        self.closed = True


class Buttons(unittest.IsolatedAsyncioTestCase):
    async def test_press_reset_and_exit_leave_open_contacts(self):
        serial = Relay()
        with patch("steadkey_fixture_buttons.serial.Serial", return_value=serial):
            buttons = RelayButtons("/dev/test", "TEST1234")
        with patch("steadkey_fixture_buttons.time.sleep"):
            buttons.touch_once()
            buttons.touch_once()
            await buttons.reboot()
        buttons.close()
        self.assertEqual([cmd for cmd in serial.commands if cmd.startswith("relay writeall")],
                         ["relay writeall 01", "relay writeall 00", "relay writeall 02",
                          "relay writeall 00", "relay writeall 00"])
        self.assertEqual(serial.mask, 0)
        self.assertTrue(serial.closed)

    async def test_misidentified_or_busy_fixture_does_not_actuate(self):
        for serial in [Relay("OTHER123"), Relay(mask=1)]:
            with patch("steadkey_fixture_buttons.serial.Serial", return_value=serial):
                with self.assertRaises(RuntimeError):
                    RelayButtons("/dev/test", "TEST1234")
            self.assertFalse(any(cmd.startswith("relay writeall") for cmd in serial.commands))

    async def test_interruption_releases_single_contact(self):
        serial = Relay()
        with patch("steadkey_fixture_buttons.serial.Serial", return_value=serial):
            buttons = RelayButtons("/dev/test", "TEST1234")
        with patch("steadkey_fixture_buttons.time.sleep", side_effect=RuntimeError("test stop")):
            with self.assertRaisesRegex(RuntimeError, "test stop"):
                buttons.touch_once()
        self.assertEqual(serial.mask, 0)
        buttons.close()


if __name__ == "__main__":
    unittest.main()
