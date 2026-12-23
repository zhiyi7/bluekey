"""Container-side native regression implementations."""
import argparse
import os
import sys
import tempfile
from pathlib import Path

from bluekey_shared.bluekey_workflow import ROOT, run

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
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, x25519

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
                           ("x", x25519.X25519PublicKey)):
        leaf = x509.load_der_x509_certificate((fixture / f"{name}.der").read_bytes())
        leaf.verify_directly_issued_by(issuer)
        assert leaf.serial_number not in serials
        serials.add(leaf.serial_number)
        key = leaf.public_key()
        assert isinstance(key, expected)
        raw = key.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint) \
            if name == "p256" else key.public_bytes_raw()
        assert raw == (fixture / f"{name}.pub").read_bytes()
        for suffix, value in ((7, bytes.fromhex("020412345678")), (8, bytes([2, 1]))):
            oid = x509.ObjectIdentifier(f"1.3.6.1.4.1.41482.3.{suffix}")
            assert leaf.extensions.get_extension_for_oid(oid).value.value == value
    print("PASS PIV issuer and three attested public keys verified independently", flush=True)


def inside_host(rp2350_oath=False):
    source = Path(os.environ["IDF_PATH"]) / "components/mbedtls/mbedtls/tf-psa-crypto"
    with tempfile.TemporaryDirectory(prefix="bluekey-native-build-") as temporary:
        build = Path(temporary)
        print(run([sys.executable, str(ROOT / "tools/regression/private_protocol_vector_test.py")]), flush=True)
        run(["cmake", "-G", "Ninja", "-S", str(ROOT / "tools/regression/vault_host"), "-B", str(build),
             f"-DTF_PSA_CRYPTO_SOURCE={source}",
             *(["-DBLUEKEY_OATH_NATIVE_ONLY=ON"] if rp2350_oath else [])], timeout=90)
        target = ["--target", "bluekey_oath_native_host"] if rp2350_oath else []
        run(["cmake", "--build", str(build), "--parallel", "6", *target], timeout=240)
        if rp2350_oath:
            print(run([str(build / "bluekey_oath_native_host")]), flush=True)
            return
        print(run([str(build / "bluekey_private_protocol_host")]), flush=True)
        print(run([str(build / "bluekey_usb_otp_wire_host")]), flush=True)
        print(run([str(build / "bluekey_u2f_wire_host")]), flush=True)
        print(run([str(build / "bluekey_ccid_layers_host")]), flush=True)
        print(run([str(build / "bluekey_usb_local_input_host")]), flush=True)
        print(run([str(build / "bluekey_app_start_host")]), flush=True)
        print(run([str(build / "bluekey_oath_layers_host")]), flush=True)
        print(run([str(build / "bluekey_items_native_host")]), flush=True)
        print(run([str(build / "bluekey_items_no_notes_host")]), flush=True)
        print(run([str(build / "bluekey_fido_query_host")]), flush=True)
        print(run([str(build / "bluekey_oath_native_host")]), flush=True)
        for card_target in ("bluekey_piv_native_host", "bluekey_openpgp_native_host", "bluekey_otp_slot_native_host"):
            print(run([str(build / card_target)]), flush=True)
        for scenario in ("data", "settings", "erase", "bond-failure", "erase-failure", "fido"):
            print(run([str(build / "bluekey_device_reset_host"), scenario]), flush=True)
        print(run([str(build / "bluekey_public_suffix_host")]), flush=True)
        for layer in ("dispatch", "gesture"):
            run([str(build / f"bluekey_button_{layer}_host")])
            print(f"PASS button {layer} unit cases", flush=True)
        print(run([str(build / "bluekey_board_interaction_host")]), flush=True)
        print(run([str(build / "bluekey_board_interaction_host"), "usb-only"]), flush=True)
        print(run([str(build / "bluekey_link_host")]), flush=True)
        print(run([str(build / "bluekey_entropy_fallback_host")]), flush=True)
        with tempfile.TemporaryDirectory(prefix="bluekey-ppuat-") as fixture:
            print(run([str(build / "bluekey_ctap_ppuat_host"), "ctap-ppuat"], cwd=fixture), flush=True)
            verify_ed25519(Path(fixture))
            verify_piv_attestation(Path(fixture))
            print(run([str(build / "bluekey_ctap_ppuat_host"), "ctap-ppuat-post-reset"], cwd=fixture), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rp2350-oath", action="store_true")
    inside_host(parser.parse_args().rp2350_oath)
