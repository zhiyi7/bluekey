#!/usr/bin/env python3
"""Check the shared logical-fragment and error-envelope wire vectors."""

from __future__ import annotations

import json
import struct

from steadkey_protocol_generated import is_native_vault_id
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]


def uint(value: int) -> bytes:
    if value < 24:
        return bytes([value])
    if value < 0x100:
        return b"\x18" + bytes([value])
    if value < 0x10000:
        return b"\x19" + struct.pack(">H", value)
    return b"\x1a" + struct.pack(">I", value)


def text(value: str) -> bytes:
    encoded = value.encode("ascii")
    if len(encoded) >= 24:
        raise AssertionError("test text is outside the fixed vector encoder")
    return bytes([0x60 + len(encoded)]) + encoded


def value(encoded_value) -> bytes:
    if isinstance(encoded_value, dict):
        return bytes([0xA0 + len(encoded_value)]) + b"".join(
            text(key) + value(item) for key, item in encoded_value.items())
    if isinstance(encoded_value, int):
        return uint(encoded_value)
    if isinstance(encoded_value, str):
        return text(encoded_value)
    if encoded_value is None:
        return b"\xf6"
    raise AssertionError(f"unsupported vector value: {encoded_value!r}")


def envelope(vector: dict) -> bytes:
    fields = [
        ("version", uint(vector["version"])),
        ("requestId", uint(vector["requestId"])),
        ("status", text(vector["status"])),
        ("result", value(vector.get("result"))),
    ]
    context = vector.get("errorContext")
    if context is not None:
        fields.append(("errorContext", value(context)))
    return bytes([0xA0 + len(fields)]) + b"".join(text(name) + value for name, value in fields)


def main() -> int:
    spec = json.loads((ROOT / "protocol/steadkey-private.json").read_text())
    vectors = json.loads((ROOT / "protocol/steadkey-private-vectors.json").read_text())
    assert is_native_vault_id(b"0abcdefghijklm2")
    assert not is_native_vault_id(b"0abcdefghijklm2-")
    assert not is_native_vault_id(b"0Abcdefghijklm2")
    assert not is_native_vault_id(b"0abcde\x00ghijklm2")
    assert is_native_vault_id(b"1" * 32, "passkey")
    assert not is_native_vault_id(b"a" * 15, "passkey")
    assert is_native_vault_id(b"0a123fe" + b"xyz789ab", "totp")
    assert not is_native_vault_id(b"ga123fe" + b"xyz789ab", "totp")

    main = spec["main"]
    assert main["record"]["version"] == 2
    assert main["operationContracts"]["pin.openEntry"]["resultSchema"] == "pinOpenEntryResult"
    assert "93" in main["resultSchemas"]["pinOpenEntryResult"]["fields"]
    identity_operations = {
        name for name, operation in ((entry["name"], entry) for entry in main["operations"])
        if operation.get("auth") in {"management", "managementAndTouch", "managementAndViewGrant", "viewGrant"}
    } - {"pin.confirm.continue"} | {"pin.login", "pin.set", "pin.change", "pin.confirm.poll", "pin.confirm.cancel", "pin.confirm.login"}
    for name in identity_operations:
        schema = main["argumentSchemas"][main["operationContracts"][name]["argsSchema"]]
        assert any(field.get("key") == 97 and field.get("exactBytes") == 16 for field in schema["fields"]), name
    continue_fields = main["argumentSchemas"]["pin.confirm.continue"]["fields"]
    assert any(field.get("key") == "identityToken" for field in continue_fields)
    assert not any(field.get("key") == 97 for field in continue_fields)
    approved_args = next(field for field in continue_fields if field.get("key") == "approvedArgs")
    assert "numeric key 97" in approved_args.get("meaning", "")
    for name in ("pin.set", "pin.change"):
        schema = main["argumentSchemas"][name]
        fields = {field["key"]: field for field in schema["fields"]}
        assert fields[1]["const"] == 1 and fields[4]["exactBytes"] == 16
        assert len(fields) == schema["maxEntries"]
    first_setup = {field["key"]: field for field in main["argumentSchemas"]["pin.set"]["fields"]}
    assert first_setup[97]["required"] and first_setup[98]["exactBytes"] == 16 and 99 not in first_setup
    assert not any(field.get("key") == 97 for field in main["argumentSchemas"]["pin.resumeToken"]["fields"])
    for vector in vectors["logicalFragmentHeaders"]:
        values = vector["values"]
        encoded = struct.pack(">IIIII", *(values[name] for name in (
            "messageId", "fragmentIndex", "fragmentCount", "totalBytes", "offsetBytes")))
        assert encoded.hex() == vector["hex"], vector["name"]
    for vector in vectors["responseEnvelopes"]:
        assert envelope(vector).hex() == vector["hex"], vector["name"]
    print("PASS shared logical-fragment, version, common-error and management-binding contract vectors")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
