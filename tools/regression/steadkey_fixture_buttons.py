"""External, normally-open dry-contact fixture for a disposable SteadKey S3.

The target's USB is not the fixture port. No commands run on the target firmware.
"""
import asyncio
import re
from threading import RLock
import time

import serial


class RelayButtons:
    manual = False
    quiet = True

    def __init__(self, port, fixture_id):
        if not re.fullmatch(r"[A-Za-z0-9]{8}", fixture_id):
            raise ValueError("Expected the external fixture's eight-character ID")
        self._port = serial.Serial(port, 19200, timeout=0.5, write_timeout=0.5, exclusive=True)
        self._lock = RLock()
        self._next_touch = 0.0
        try:
            self._exchange("")
            if self._exchange("id get") != [fixture_id]:
                raise RuntimeError("Wrong fixture connected; no relay command was sent")
            if self._exchange("relay readall") != ["00"]:
                raise RuntimeError("Fixture must start with both channels open")
        except BaseException:
            self._port.close()
            raise

    def _exchange(self, command):
        self._port.write(command.encode("ascii") + b"\r")
        answer = self._port.read_until(b">", 128)
        if not answer.endswith(b">"):
            raise RuntimeError(f"Fixture did not acknowledge {command!r}")
        return [line.strip() for line in answer[:-1].decode("ascii").splitlines()
                if line.strip() and line.strip() != command]

    def _set(self, mask):
        self._exchange(f"relay writeall {mask:02x}")
        if self._exchange("relay readall") != [f"{mask:02x}"]:
            raise RuntimeError(f"Unexpected fixture contact state after requesting {mask:02x}")

    def _pulse(self, channel, duration):
        with self._lock:
            try:
                self._set(1 << channel)
                time.sleep(duration)
            finally:
                self._set(0)

    def touch_once(self):
        with self._lock:
            if time.monotonic() < self._next_touch:
                return
            self._pulse(0, 0.12)
            # A stale transport keepalive must not turn into a multi-click.
            self._next_touch = time.monotonic() + 0.8

    async def touch(self):
        await asyncio.to_thread(self.touch_once)

    async def reboot(self):
        await asyncio.to_thread(self._pulse, 1, 0.20)
        await asyncio.sleep(2)

    def _management(self):
        with self._lock:
            for _ in range(5):
                self._pulse(0, 0.08)
                time.sleep(0.075)

    async def open_management(self):
        await asyncio.to_thread(self._management)

    async def hold_boot(self, seconds):
        if not 0 < seconds <= 12:
            raise ValueError("Fixture BOOT hold must be 0–12 seconds")
        await asyncio.to_thread(self._pulse, 0, seconds)

    def close(self):
        with self._lock:
            try:
                self._set(0)
            finally:
                self._port.close()

    def clear_log(self):
        pass

    def read_available_log(self, limit=8192):
        return b""
