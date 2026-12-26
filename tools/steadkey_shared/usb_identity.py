"""Load the shared USB identity configuration used by firmware and Python scripts."""
from dataclasses import dataclass
import json
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CONFIG_PATH = ROOT / "protocol" / "usb-identity.json"
ENV_VAR = "STEADKEY_USB_IDENTITY_CONFIG"


@dataclass(frozen=True)
class UsbIdentity:
    vid: int
    pid_fido: int
    pid_fido_ccid: int
    pid_otp_fido_ccid: int
    bcd_device: int
    manufacturer: str
    product_fido: str
    product_fido_ccid: str
    product_otp_fido_ccid: str
    ccid_fixture_name: str

    @property
    def product_ids(self) -> frozenset[int]:
        return frozenset({self.pid_fido, self.pid_fido_ccid, self.pid_otp_fido_ccid})

    @property
    def ccid_product_ids(self) -> frozenset[int]:
        return frozenset({self.pid_fido_ccid, self.pid_otp_fido_ccid})

    @property
    def product_map(self) -> dict[int, str]:
        return {
            self.pid_fido: self.product_fido,
            self.pid_fido_ccid: self.product_fido_ccid,
            self.pid_otp_fido_ccid: self.product_otp_fido_ccid,
        }

    @property
    def product_pairs(self) -> frozenset[tuple[int, str]]:
        return frozenset(self.product_map.items())


def _parse_hex_u16(value: object, key: str, path: Path) -> int:
    if not isinstance(value, str) or not value.lower().startswith("0x"):
        raise ValueError(f"Expected hex string for '{key}' in {path}")
    number = int(value, 16)
    if not 0 <= number <= 0xFFFF:
        raise ValueError(f"Value out of uint16 range for '{key}' in {path}: {value}")
    return number


def _parse_str(value: object, key: str, path: Path) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError(f"Expected non-empty string for '{key}' in {path}")
    return value


def config_path(override: str | Path | None = None) -> Path:
    if override:
        return Path(override).expanduser().resolve()
    env = os.environ.get(ENV_VAR, "").strip()
    if env:
        return Path(env).expanduser().resolve()
    return DEFAULT_CONFIG_PATH


def load_usb_identity(override: str | Path | None = None) -> UsbIdentity:
    path = config_path(override)
    data = json.loads(path.read_text(encoding="utf-8"))
    return UsbIdentity(
        vid=_parse_hex_u16(data["vid"], "vid", path),
        pid_fido=_parse_hex_u16(data["pid_fido"], "pid_fido", path),
        pid_fido_ccid=_parse_hex_u16(data["pid_fido_ccid"], "pid_fido_ccid", path),
        pid_otp_fido_ccid=_parse_hex_u16(data["pid_otp_fido_ccid"], "pid_otp_fido_ccid", path),
        bcd_device=_parse_hex_u16(data["bcd_device"], "bcd_device", path),
        manufacturer=_parse_str(data["manufacturer"], "manufacturer", path),
        product_fido=_parse_str(data["product_fido"], "product_fido", path),
        product_fido_ccid=_parse_str(data["product_fido_ccid"], "product_fido_ccid", path),
        product_otp_fido_ccid=_parse_str(data["product_otp_fido_ccid"], "product_otp_fido_ccid", path),
        ccid_fixture_name=_parse_str(data["ccid_fixture_name"], "ccid_fixture_name", path),
    )
