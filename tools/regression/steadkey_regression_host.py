"""Container-side native regression implementations."""
import argparse
import os
import sys
import tempfile
from pathlib import Path

from steadkey_shared.steadkey_workflow import ROOT, run, run_private

def verify_ed25519(fixture):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    with (fixture / "ed25519-vectors.bin").open("rb") as vectors:
        key = Ed25519PublicKey.from_public_bytes(vectors.read(32))
        message = bytes(range(256)) * 4
        for length in (0, 1, 31, 32, 48, 64, 111, 112, 127, 128, 129, 255, 1024):
            key.verify(vectors.read(64), message[:length])
        assert not vectors.read(1)

    for name in ("resident", "nonresident"):
        key = Ed25519PublicKey.from_public_bytes((fixture / f"{name}.pub").read_bytes())
        message = (fixture / f"{name}.msg").read_bytes()
        key.verify((fixture / f"{name}.sig").read_bytes(), message)
        if name == "resident":
            key.verify((fixture / "restored.sig").read_bytes(), message)
    print("PASS independent Ed25519 verification for HAL, resident, restored and sealed credentials", flush=True)


def verify_piv_attestation(fixture):
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa, utils, x25519
    from cryptography.hazmat.primitives import hashes

    data = (fixture / "issuer.tlv").read_bytes()
    assert data[:2] == b"\x53\x82" and int.from_bytes(data[2:4], "big") == len(data) - 4
    assert data[4:6] == b"\x70\x82" and data[-5:] == b"\x71\x01\x00\xfe\x00"
    assert int.from_bytes(data[6:8], "big") == len(data) - 13
    issuer = x509.load_der_x509_certificate(data[8:-5])
    issuer.verify_directly_issued_by(issuer)
    bc = issuer.extensions.get_extension_for_class(x509.BasicConstraints)
    assert bc.critical and bc.value.ca
    ku = issuer.extensions.get_extension_for_class(x509.KeyUsage)
    assert ku.critical and ku.value.key_cert_sign
    assert not any((ku.value.digital_signature, ku.value.content_commitment,
                    ku.value.key_encipherment, ku.value.data_encipherment,
                    ku.value.key_agreement, ku.value.crl_sign))
    serials = {issuer.serial_number}
    for name, expected in (("p256", ec.EllipticCurvePublicKey), ("ed", ed25519.Ed25519PublicKey),
                           ("x", x25519.X25519PublicKey), ("p384", ec.EllipticCurvePublicKey),
                           ("rsa2048", rsa.RSAPublicKey), ("rsa3072", rsa.RSAPublicKey), ("rsa4096", rsa.RSAPublicKey)):
        leaf = x509.load_der_x509_certificate((fixture / f"{name}.der").read_bytes())
        leaf.verify_directly_issued_by(issuer)
        assert leaf.serial_number not in serials
        serials.add(leaf.serial_number)
        key = leaf.public_key()
        assert isinstance(key, expected)
        if isinstance(key, rsa.RSAPublicKey):
            assert key.key_size == int(name[3:]) and key.public_numbers().e == 65537
            raw = key.public_numbers().n.to_bytes(key.key_size // 8, "big")
        elif isinstance(key, ec.EllipticCurvePublicKey):
            raw = key.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
            if name == "p384":
                sig = (fixture / "p384.sig").read_bytes()
                der = utils.encode_dss_signature(int.from_bytes(sig[:48], "big"), int.from_bytes(sig[48:], "big"))
                key.verify(der, bytes(48), ec.ECDSA(utils.Prehashed(hashes.SHA384())))
        else:
            raw = key.public_bytes_raw()
        assert raw == (fixture / f"{name}.pub").read_bytes()
        for suffix, value in ((7, bytes.fromhex("020412345678")), (8, bytes([2, 1]))):
            oid = x509.ObjectIdentifier(f"1.3.6.1.4.1.41482.3.{suffix}")
            assert leaf.extensions.get_extension_for_oid(oid).value.value == value
    print("PASS PIV issuer and seven attested public keys verified independently", flush=True)


def card_vectors():
    """Build independent PIV and OpenPGP APDUs without writing test keys to disk."""
    import hashlib
    import struct
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

    def header(tag, n):
        length = bytes([n]) if n < 128 else bytes([129, n]) if n < 256 else b"\x82" + n.to_bytes(2, "big")
        return tag.to_bytes(1 if tag < 256 else 2, "big") + length

    def tlv(tag, data):
        return header(tag, len(data)) + data

    def apdu(ins, p1, p2, data=b"", reply=b"", status=0x9000):
        return struct.pack(">BBBHH", ins, p1, p2, len(data), len(reply) + 2) + data + reply + status.to_bytes(2, "big")

    def verify(ref, pin):
        return apdu(0x20, 0, ref, pin)

    def metadata(alg, public):
        return apdu(0xf7, 0, 0x9d, reply=bytes([1, 1, alg, 2, 2, 2, 1, 3, 1, 2]) + tlv(4, public))

    piv = bytearray()
    pgp = bytearray()
    none = bytes.fromhex("810100")
    pgp += apdu(0xca, 0, 0xf9, reply=none)
    pgp += apdu(0xda, 0, 0xf9, none, status=0x6982)
    pgp += verify(0x83, b"12345678")
    for alg, digest, salts in ((8, hashlib.sha256, 3), (10, hashlib.sha512, 1)):
        salt = [os.urandom(8) for _ in range(salts)]

        def derive(i, pin):
            data = salt[i % salts] + pin
            return digest((data * (65536 // len(data) + 1))[:65536]).digest()

        user, admin = derive(0, b"123456"), derive(2, b"12345678")
        changed, reset = derive(0, b"111111a"), derive(1, b"111111a")
        params = tlv(0x81, b"\x03") + tlv(0x82, bytes([alg])) + tlv(0x83, (65536).to_bytes(4, "big"))
        params += b"".join(tlv(0x84 + i, value) for i, value in enumerate(salt))
        kdf = params + tlv(0x87, user) + tlv(0x88, admin)
        pgp += apdu(0xda, 0, 0xf9, kdf[:-1], status=0x6a80)
        pgp += apdu(0xda, 0, 0xf9, kdf)
        pgp += apdu(0xca, 0, 0xf9, reply=params + tlv(0x87, bytes(len(user))) + tlv(0x88, bytes(len(admin))))
        pgp += apdu(0xda, 0, 0xd3, reset, status=0x6982)
        pgp += apdu(0x20, 0, 0x81, b"123456", status=0x63c2)
        pgp += verify(0x81, user) + verify(0x83, admin)
        pgp += apdu(0x24, 0, 0x81, user + changed[:-1], status=0x6700)
        pgp += apdu(0x24, 0, 0x81, user + changed) + verify(0x82, changed)
        pgp += apdu(0xda, 0, 0xd3, reset) + apdu(0x2c, 0, 0x81, reset + user)
        pgp += verify(0x82, user)
    pgp += apdu(0xda, 0, 0xf9, none) + verify(0x83, b"12345678")
    pgp += apdu(0x2c, 0, 0x81, b"111111a111111a", status=0x6983)
    pgp += verify(0x81, b"123456") + verify(0x82, b"123456")

    private = ec.generate_private_key(ec.SECP384R1())
    peer = ec.generate_private_key(ec.SECP384R1()).public_key()

    def point(key):
        return key.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)

    piv += apdu(0xfe, 0x14, 0x9d, tlv(6, bytes(48)), status=0x6a80)
    piv += apdu(0xfe, 0x14, 0x9d, tlv(6, private.private_numbers().private_value.to_bytes(48, "big")))
    piv += metadata(0x14, tlv(0x86, point(private.public_key())))
    piv += apdu(0x87, 0x14, 0x9d, tlv(0x7c, tlv(0x82, b"") + tlv(0x85, point(peer))),
                tlv(0x7c, tlv(0x82, private.exchange(ec.ECDH(), peer))))

    for curve, width, oid in ((ec.SECP384R1(), 48, 0x22), (ec.SECP521R1(), 66, 0x23)):
        key = ec.generate_private_key(curve)
        peer = ec.generate_private_key(curve).public_key()
        attr = bytes([0x12, 0x2b, 0x81, 4, 0, oid])
        pgp += apdu(0xda, 0, 0xc2, attr) + apdu(0xca, 0, 0xc2, reply=attr)
        ref = tlv(0xb8, b"")
        template = ref + tlv(0x7f48, header(0x92, width))
        for scalar in (bytes(width), b"\xff" * width):
            pgp += apdu(0xdb, 0x3f, 0xff, tlv(0x4d, template + tlv(0x5f48, scalar)), status=0x6a80)
        scalars = [key.private_numbers().private_value.to_bytes(width, "big")]
        if width == 66:
            # Same P-521 scalar in fixed-width and minimal unsigned encodings.
            short = b"\x80" + bytes(range(64))
            scalars = [b"\x00" + short, *scalars, short]
        for scalar in scalars:
            imported = ec.derive_private_key(int.from_bytes(scalar, "big"), curve)
            template = ref + tlv(0x7f48, header(0x92, len(scalar)))
            pgp += apdu(0xdb, 0x3f, 0xff, tlv(0x4d, template + tlv(0x5f48, scalar)))
            pgp += apdu(0x47, 0x81, 0, ref, tlv(0x7f49, tlv(0x86, point(imported.public_key()))))
            pgp += apdu(0x2a, 0x80, 0x86, tlv(0xa6, tlv(0x7f49, tlv(0x86, point(peer)))),
                        imported.exchange(ec.ECDH(), peer))
        pgp += apdu(0x2a, 0x80, 0x86, tlv(0xa6, tlv(0x7f49, tlv(0x86, b"\x04" + bytes(2 * width)))),
                    status=0x6a80)

    message = b"SteadKey card interoperability"
    digest_info = bytes.fromhex("3031300d060960864801650304020105000420") + hashlib.sha256(message).digest()
    for bits, alg in ((2048, 7), (3072, 5), (4096, 0x16)):
        key = rsa.generate_private_key(65537, bits)
        numbers = key.private_numbers()
        n = bits // 8
        parts = [x.to_bytes(n // 2, "big") for x in
                 (numbers.p, numbers.q, numbers.dmp1, numbers.dmq1, numbers.iqmp)]
        exponent = b"\x01\x00\x01"
        public = tlv(0x81, numbers.public_numbers.n.to_bytes(n, "big")) + tlv(0x82, exponent)
        signature = key.sign(message, padding.PKCS1v15(), hashes.SHA256())
        block = b"\0\x01" + b"\xff" * (n - 3 - len(digest_info)) + b"\0" + digest_info
        components = b"".join(tlv(i + 1, part) for i, part in enumerate(parts))
        piv += apdu(0xfe, alg, 0x9d, components)
        signed_parts = b"".join(tlv(i + 1, b"\0" + part if part[0] & 0x80 else part)
                                for i, part in enumerate(parts))
        piv += apdu(0xfe, alg, 0x9d, signed_parts)
        piv += apdu(0xfe, alg, 0x9d, tlv(1, b"\x01" + parts[0]) + components[len(tlv(1, parts[0])):], status=0x6a80)
        piv += apdu(0xfe, alg, 0x9d, components[:-1] + bytes([components[-1] ^ 1]), status=0x6a80)
        piv += metadata(alg, public)
        piv += apdu(0x87, alg, 0x9d, tlv(0x7c, tlv(0x82, b"") + tlv(0x81, block)), tlv(0x7c, tlv(0x82, signature)))

        attr = struct.pack(">BHHB", 1, bits, 17, 0)
        fields = (exponent, *parts[:2])
        template = tlv(0x7f48, b"".join(header(0x91 + i, len(v)) for i, v in enumerate(fields)))
        for i, role in enumerate((0xb6, 0xb8, 0xa4)):
            ref = tlv(role, b"")
            pgp += apdu(0xda, 0, 0xc1 + i, attr) + apdu(0xca, 0, 0xc1 + i, reply=attr)
            pgp += apdu(0xdb, 0x3f, 0xff, tlv(0x4d, ref + template + tlv(0x5f48, b"".join(fields))))
            pgp += apdu(0x47, 0x81, 0, ref, tlv(0x7f49, public))
        pgp += apdu(0x2a, 0x9e, 0x9a, digest_info, signature)
        pgp += apdu(0x88, 0, 0, digest_info, signature)
        limit = bytes([0x5a]) * (bits // 20)
        encoded = b"\0\x01" + b"\xff" * (n - 3 - len(limit)) + b"\0" + limit
        expected = pow(int.from_bytes(encoded, "big"), numbers.d, numbers.public_numbers.n).to_bytes(n, "big")
        pgp += verify(0x81, b"123456")
        for ins, p1, p2 in ((0x2a, 0x9e, 0x9a), (0x88, 0, 0)):
            pgp += apdu(ins, p1, p2, limit + b"\0", status=0x6700)
            pgp += apdu(ins, p1, p2, limit, expected)
        encrypted = key.public_key().encrypt(message, padding.PKCS1v15())
        pgp += apdu(0x2a, 0x80, 0x86, b"\0" + encrypted, message)
        pgp += apdu(0x2a, 0x80, 0x86, bytes(n + 1), status=0x6a80)
    return piv, pgp


def inside_host(rp2350_oath=False):
    source = Path(os.environ["IDF_PATH"]) / "components/mbedtls/mbedtls/tf-psa-crypto"
    with tempfile.TemporaryDirectory(prefix="steadkey-native-build-") as temporary:
        build = Path(temporary)
        print(run([sys.executable, str(ROOT / "tools/regression/private_protocol_vector_test.py")]), flush=True)
        run(["cmake", "-G", "Ninja", "-S", str(ROOT / "tools/regression/vault_host"), "-B", str(build),
             f"-DTF_PSA_CRYPTO_SOURCE={source}",
             *(["-DSTEADKEY_OATH_NATIVE_ONLY=ON"] if rp2350_oath else [])], timeout=90)
        target = ["--target", "steadkey_oath_native_host"] if rp2350_oath else []
        run(["cmake", "--build", str(build), "--parallel", "6", *target], timeout=240)
        if rp2350_oath:
            print(run([str(build / "steadkey_oath_native_host")]), flush=True)
            return
        print(run([str(build / "steadkey_private_protocol_host")]), flush=True)
        print(run([str(build / "steadkey_usb_otp_wire_host")]), flush=True)
        print(run([str(build / "steadkey_u2f_wire_host")]), flush=True)
        print(run([str(build / "steadkey_ccid_layers_host")]), flush=True)
        print(run([str(build / "steadkey_usb_local_input_host")]), flush=True)
        print(run([str(build / "steadkey_app_start_host")]), flush=True)
        print(run([str(build / "steadkey_oath_layers_host")]), flush=True)
        print(run([str(build / "steadkey_items_native_host")]), flush=True)
        print(run([str(build / "steadkey_items_no_notes_host")]), flush=True)
        print(run([str(build / "steadkey_fido_query_host")]), flush=True)
        print(run([str(build / "steadkey_oath_native_host")]), flush=True)
        for app, vectors in zip(("piv", "openpgp"), card_vectors()):
            result = run_private([str(build / f"steadkey_{app}_native_host"), "--vectors"], input=vectors)
            print(result.decode().strip(), flush=True)
        print(run([str(build / "steadkey_otp_slot_native_host")]), flush=True)
        for scenario in ("data", "settings", "erase", "bond-failure", "erase-failure", "fido"):
            print(run([str(build / "steadkey_device_reset_host"), scenario]), flush=True)
        print(run([str(build / "steadkey_public_suffix_host")]), flush=True)
        for layer in ("dispatch", "gesture"):
            run([str(build / f"steadkey_button_{layer}_host")])
            print(f"PASS button {layer} unit cases", flush=True)
        print(run([str(build / "steadkey_board_interaction_host")]), flush=True)
        print(run([str(build / "steadkey_board_interaction_host"), "usb-only"]), flush=True)
        print(run([str(build / "steadkey_link_host")]), flush=True)
        print(run([str(build / "steadkey_entropy_fallback_host")]), flush=True)
        print(run([str(build / "steadkey_card_crypto_ccid_host")]), flush=True)
        with tempfile.TemporaryDirectory(prefix="steadkey-ppuat-") as fixture:
            print(run([str(build / "steadkey_ctap_ppuat_host"), "ctap-ppuat"], cwd=fixture), flush=True)
            verify_ed25519(Path(fixture))
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives.asymmetric import ec
            for name in ("es384", "es384-nr"):
                base = Path(fixture) / name
                public = ec.EllipticCurvePublicKey.from_encoded_point(
                    ec.SECP384R1(), b"\x04" + base.with_suffix(".pub").read_bytes())
                public.verify(base.with_suffix(".sig").read_bytes(),
                              base.with_suffix(".msg").read_bytes(), ec.ECDSA(hashes.SHA384()))
            verify_piv_attestation(Path(fixture))
            print(run([str(build / "steadkey_ctap_ppuat_host"), "ctap-ppuat-post-reset"], cwd=fixture), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rp2350-oath", action="store_true")
    inside_host(parser.parse_args().rp2350_oath)
