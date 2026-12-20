#!/usr/bin/env python3
"""Generate RFC 6238 TOTP test vectors for SHA-1, SHA-256 and SHA-512."""

import hashlib
import hmac
import struct

SEEDS = {
    "SHA1": b"12345678901234567890",
    "SHA256": b"12345678901234567890123456789012",
    "SHA512": b"1234567890123456789012345678901234567890123456789012345678901234",
}
DIGESTS = {"SHA1": hashlib.sha1, "SHA256": hashlib.sha256, "SHA512": hashlib.sha512}
TIMES = [59, 1111111109, 1111111111, 1234567890, 2000000000, 20000000000]


def code(seed, digestmod, timestamp, digits=8):
    counter = struct.pack(">Q", timestamp // 30)
    mac = hmac.new(seed, counter, digestmod).digest()
    offset = mac[-1] & 0x0F
    value = struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF
    return f"{value % (10 ** digits):0{digits}d}"


def main():
    for name, seed in SEEDS.items():
        for timestamp in TIMES:
            print(f"{name} T={timestamp} {code(seed, DIGESTS[name], timestamp)}")


if __name__ == "__main__":
    main()
