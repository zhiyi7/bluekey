"""Validate the generated ESP-IDF single-app partition table and image bounds."""
import argparse
import hashlib
import json
import struct
from pathlib import Path

PARTITION = struct.Struct("<HBBII16sI")
SECTOR = 4096
MIB = 1048576
APP_SIZE = 1536 * 1024
NVS_SIZE = 48 * 1024
CHIP_ID = {"esp32s3": 9}


def expected_layout(capacity):
    if capacity == 4 * MIB:
        return 6, 0xF000, 0x10000, {
            b"main": (0, 0, 0x10000, APP_SIZE),
            b"nvs": (1, 2, 0x190000, NVS_SIZE),
            b"vault": (1, 0x83, 0x19C000, capacity - 0x19C000),
        }
    if capacity != 8 * MIB:
        raise ValueError("Unsupported Flash capacity")
    return 5, 0x10000, 0x20000, {
        b"nvs": (1, 2, 0x11000, NVS_SIZE),
        b"otadata": (1, 0, 0x1D000, 8 * 1024),
        b"phy_init": (1, 1, 0x1F000, 4 * 1024),
        b"ota_0": (0, 0x10, 0x20000, APP_SIZE),
        b"vault": (1, 0x83, 0x1A0000, capacity - 0x1A0000),
    }


def expected_flash_files(capacity, app="bluekey.bin", *, include_bootloader=False):
    _, table_offset, app_offset, rows = expected_layout(capacity)
    files = {0x0: "bootloader/bootloader.bin"} if include_bootloader else {}
    files.update({table_offset: "partition_table/partition-table.bin", app_offset: app})
    if b"otadata" in rows:
        files[rows[b"otadata"][2]] = "ota_data_initial.bin"
    return files



def require(condition, message):
    if not condition:
        raise ValueError(message)


def check(target, capacity, partition, image, signed=False, unsigned=False):
    require(not (signed and unsigned), "Cannot combine --signed and --unsigned")
    require(len(partition) <= SECTOR and len(partition) % PARTITION.size == 0,
            "Unexpected partition table length")
    layout, _, _, expected = expected_layout(capacity)
    rows = {}
    for offset in range(0, len(partition) - PARTITION.size + 1, PARTITION.size):
        record = partition[offset:offset + PARTITION.size]
        if record.startswith(b"\xeb\xeb"):
            require(record == b"\xeb\xeb" + b"\xff" * 14 + hashlib.md5(partition[:offset]).digest(),
                    "Invalid partition table MD5 record")
            require(not partition[offset + PARTITION.size:].strip(b"\xff"),
                    "Unexpected bytes after partition table MD5")
            break
        magic, kind, subtype, address, length, name, flags = PARTITION.unpack(record)
        name = name.rstrip(b"\0")
        require(magic == 0x50AA and name not in rows and flags == 0, "Invalid or duplicate partition")
        require(address % (65536 if kind == 0 else SECTOR) == 0 and length % SECTOR == 0,
                "Misaligned partition")
        rows[name] = kind, subtype, address, length
    else:
        raise ValueError("Missing partition table MD5")
    require(rows == expected, "Unexpected single-app partition layout")
    marker = b"BKIM" + bytes((1, 1, layout, 0))
    require(image[:1] == b"\xe9" and image[12:14] == struct.pack("<H", CHIP_ID[target])
            and image[288:300] == marker + struct.pack("<I", capacity),
            "Image does not identify itself as the matching single-app layout")
    if unsigned:
        app_size = len(image)
        require(app_size <= APP_SIZE, "Unsigned main application does not fit slot")
        return app_size
    # ESP-IDF generates secure-padded binaries under the required Secure Boot V2
    # configuration. Signing adds a complete final signature sector.
    require(len(image) % SECTOR == 0, "Image is not secure-boot sector aligned")
    if signed:
        require(len(image) >= 2 * SECTOR and image[-SECTOR] == 0xE7, "Missing signature sector")
    signed_size = len(image) + (0 if signed else SECTOR)
    require(signed_size <= APP_SIZE, "Signed main application does not fit slot")
    return signed_size


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", choices=CHIP_ID)
    parser.add_argument("mib", type=int, choices=(4, 8))
    parser.add_argument("table", type=Path)
    parser.add_argument("image", type=Path)
    parser.add_argument("--flash-map", type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--signed", action="store_true", help="Check the size of an already signature-verified image")
    mode.add_argument("--unsigned", action="store_true", help="Check an unsigned build without Secure Boot padding")
    args = parser.parse_args()
    capacity = args.mib * 1048576
    try:
        image_size = check(args.target, capacity, args.table.read_bytes(), args.image.read_bytes(),
                           args.signed, args.unsigned)
        if args.flash_map:
            manifest = json.loads(args.flash_map.read_text())
            files = {int(offset, 0): name for offset, name in manifest["flash_files"].items()}
            require(manifest["extra_esptool_args"]["chip"] == args.target and
                    files == expected_flash_files(capacity, include_bootloader=args.unsigned),
                    "ESP-IDF build map references an unexpected image or offset")
    except (ValueError, KeyError) as error:
        parser.exit(1, f"Single-app layout: {error}\n")
    label = "unsigned-size budget" if args.unsigned else "signed-size budget"
    print(f"PASS single-app layout: {label} {image_size}/{APP_SIZE} bytes; "
          f"Vault {expected_layout(capacity)[3][b'vault'][3] // 1024} KiB")


if __name__ == "__main__":
    main()
