"""Offline USB GetInfo and PIN cache regression driver checks."""
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from fido2.webauthn import AuthenticatorData

import steadkey_usb_fido_regression as fido


class UsbFidoDriverTest(unittest.TestCase):
    def test_transport_accepts_both_boolean_policies_only(self):
        device = SimpleNamespace(ping=lambda payload: payload)
        options = {"credMgmt": True, "perCredMgmtRO": True}
        info = SimpleNamespace(aaguid=fido.STEADKEY_AAGUID, transports=["usb"], options=options,
                               versions=["FIDO_2_1", "FIDO_2_3"], pin_uv_protocols=[2, 1])
        ctap = SimpleNamespace(get_info=lambda: info)
        for value in (None, 0, 1, "false"):
            if value is not None:
                options["alwaysUv"] = value
            with self.assertRaisesRegex(RuntimeError, "alwaysUv"):
                fido.check_transport(device, ctap)
        for value in (False, True):
            options["alwaysUv"] = value
            fido.check_transport(device, ctap)

    def test_cache_requires_actual_touch_only_assertion_and_cleans_up(self):
        ctap = Mock()
        ctap.get_info.return_value.options = {"alwaysUv": True}
        with (patch.object(fido, "make_credential") as register, patch.object(fido, "ClientPin"),
              patch.object(fido, "CredentialManagement") as management):
            with self.assertRaisesRegex(RuntimeError, "alwaysUv"):
                fido.check_pin_cache(ctap, "1111")
            register.assert_not_called()
            ctap.get_info.return_value.options = {"alwaysUv": False}
            ctap.get_assertion.side_effect = fido.CtapError(fido.CtapError.ERR.PUAT_REQUIRED)
            with self.assertRaises(fido.CtapError):
                fido.check_pin_cache(ctap, "1111")
            self.assertNotIn("pin_uv_param", ctap.get_assertion.call_args.kwargs)
            management.return_value.delete_cred.assert_called_once_with({
                "type": "public-key", "id": register.return_value.auth_data.credential_data.credential_id})

    def test_cache_verifies_three_signed_assertions_with_only_middle_pin_proof(self):
        ctap = Mock()
        ctap.get_info.return_value.options = {"alwaysUv": False}
        assertions = []
        for uv in (False, True, False):
            flags = AuthenticatorData.FLAG.UP
            if uv:
                flags |= AuthenticatorData.FLAG.UV
            data = AuthenticatorData.create(bytes(32), flags, 1)
            assertions.append(SimpleNamespace(auth_data=data, signature=b"signature"))
        ctap.get_assertion.side_effect = assertions
        with (patch.object(fido, "make_credential") as register, patch.object(fido, "ClientPin") as client,
              patch.object(fido, "CredentialManagement")):
            client.return_value.get_pin_token.return_value = bytes(32)
            fido.check_pin_cache(ctap, "1111")
            calls = ctap.get_assertion.call_args_list
            self.assertEqual(["pin_uv_param" in call.kwargs for call in calls], [False, True, False])
            verify = register.return_value.auth_data.credential_data.public_key.verify
            self.assertEqual(verify.call_count, 3)

    def test_full_touch_runs_all_touch_checks_before_non_touch_checks(self):
        order = []
        desc = SimpleNamespace(vid=0x1209, pid=0x0001, product_name="SteadKey", serial_number="42", path="dev")
        identity = SimpleNamespace(vid=0x1209, product_pairs={(0x0001, "SteadKey")})
        ctap = Mock()
        ctap.info.aaguid = fido.STEADKEY_AAGUID
        device = Mock()
        with (patch("sys.argv", ["prog", "--serial", "42", "--pin", "1111", "--full-touch", "--large-blobs-write"]),
              patch("steadkey_shared.usb_identity.load_usb_identity", return_value=identity),
              patch.object(fido, "list_descriptors", return_value=[desc]),
              patch.object(fido, "open_device", return_value=device),
              patch.object(fido, "Ctap2", return_value=ctap),
              patch.object(fido, "check_signature", side_effect=lambda *_: order.append("es256")),
              patch.object(fido, "check_pin_cache", side_effect=lambda *_: order.append("cache")),
              patch.object(fido, "check_ed25519_touch", side_effect=lambda *_: order.append("ed25519")),
              patch.object(fido, "check_rfc9864_touch", side_effect=lambda *_: order.append("rfc9864")),
              patch.object(fido, "check_es384_touch", side_effect=lambda *_: order.append("es384")),
              patch.object(fido, "check_u2f", side_effect=lambda *_: order.append("u2f")),
              patch.object(fido, "check_transport", side_effect=lambda *_: order.append("transport")),
              patch.object(fido, "check_selection", side_effect=lambda *_: order.append("selection")),
              patch.object(fido, "check_large_blob_limits", side_effect=lambda *_: order.append("large-blobs")),
              patch.object(fido, "check_pin_agreement", side_effect=lambda *_: order.append("agreement")),
              patch.object(fido, "check_pin_protocols", side_effect=lambda *_: order.append("protocols")),
              patch.object(fido, "check_ppuat", side_effect=lambda *_: order.append("ppuat")),
              patch.object(fido, "check_large_blobs", side_effect=lambda *_: order.append("large-blobs-rw")),
              patch.object(fido, "check_cancel", side_effect=lambda *_: order.append("cancel")),
              patch.object(fido, "check_ed25519_negative", side_effect=lambda *_: order.append("ed25519-neg"))):
            fido.main()
        self.assertEqual(
            order,
            ["es256", "cache", "ed25519", "rfc9864", "es384", "u2f",
             "transport", "selection", "large-blobs", "agreement", "protocols", "ppuat",
             "large-blobs-rw", "cancel", "ed25519-neg"],
        )
        device.close.assert_called_once()

    def test_selection_only_includes_large_blob_limits(self):
        order = []
        desc = SimpleNamespace(vid=0x1209, pid=0x0001, product_name="SteadKey", serial_number="42", path="dev")
        identity = SimpleNamespace(vid=0x1209, product_pairs={(0x0001, "SteadKey")})
        ctap = Mock()
        ctap.info.aaguid = fido.STEADKEY_AAGUID
        device = Mock()
        with (patch("sys.argv", ["prog", "--serial", "42", "--selection-only"]),
              patch("steadkey_shared.usb_identity.load_usb_identity", return_value=identity),
              patch.object(fido, "list_descriptors", return_value=[desc]),
              patch.object(fido, "open_device", return_value=device),
              patch.object(fido, "Ctap2", return_value=ctap),
              patch.object(fido, "check_transport", side_effect=lambda *_: order.append("transport")),
              patch.object(fido, "check_selection", side_effect=lambda *_: order.append("selection")),
              patch.object(fido, "check_large_blob_limits", side_effect=lambda *_: order.append("large-blobs")),
              patch.object(fido, "check_pin_agreement", side_effect=lambda *_: order.append("agreement"))):
            fido.main()
        self.assertEqual(order, ["transport", "selection", "large-blobs", "agreement"])
        device.close.assert_called_once()

    def test_large_blob_preserves_existing_array_longer_than_prefix(self):
        body = b"\x81\x58\x50" + bytes(80)
        existing = body + fido.sha256(body).digest()[:16]
        ctap = Mock()
        ctap.send_cbor.side_effect = lambda cmd, args: {1: existing[args[3]:args[3] + args[1]]}
        with patch.object(fido, "ClientPin") as client:
            fido.check_large_blobs(ctap, "1111")
            client.assert_not_called()

    def test_large_blob_cleanup_refuses_unrelated_data(self):
        empty = b"\x80" + fido.sha256(b"\x80").digest()[:16]
        ctap = Mock()
        ctap.send_cbor.side_effect = [
            {1: empty}, {1: empty}, {1: b""}, fido.CtapError(fido.CtapError.ERR.INVALID_PARAMETER),
            {1: empty}, {}, {1: empty}, {}, {1: b"changed"}, {1: b"changed"},
        ]
        with patch.object(fido, "ClientPin") as client:
            client.return_value.get_pin_token.return_value = bytes(32)
            with self.assertRaisesRegex(RuntimeError, "Refusing to clear"):
                fido.check_large_blobs(ctap, "1111")
        self.assertEqual(ctap.send_cbor.call_count, 10)

    def test_flag_mutual_exclusion(self):
        for argv in (
            ["prog", "--serial", "42", "--u2f-touch", "--full-touch"],
            ["prog", "--serial", "42", "--selection-only", "--large-blobs-write"],
            ["prog", "--serial", "42", "--u2f-touch", "--large-blobs-write"],
            ["prog", "--serial", "42", "--u2f-touch", "--ed25519-touch"],
            ["prog", "--serial", "42", "--u2f-touch", "--rfc9864-touch"],
            ["prog", "--serial", "42", "--selection-only", "--full-touch"],
            ["prog", "--serial", "42", "--selection-only", "--ed25519-touch"],
            ["prog", "--serial", "42", "--selection-only", "--rfc9864-touch"],
        ):
            with self.subTest(argv=argv), patch("sys.argv", argv), self.assertRaises(SystemExit):
                fido.main()

    def test_ed25519_touch_verifies_hmac_match_cleans_up_and_runs_nonresident(self):
        from cryptography.hazmat.primitives.asymmetric import ed25519
        from fido2.cose import EdDSA

        sk_res = ed25519.Ed25519PrivateKey.generate()
        pub_res_raw = sk_res.public_key().public_bytes_raw()
        cose_res = EdDSA({1: 1, 3: -8, -1: 6, -2: pub_res_raw})
        sk_nr = ed25519.Ed25519PrivateKey.generate()
        pub_nr_raw = sk_nr.public_key().public_bytes_raw()
        cose_nr = EdDSA({1: 1, 3: -8, -1: 6, -2: pub_nr_raw})

        reg_res = SimpleNamespace(auth_data=SimpleNamespace(
            credential_data=SimpleNamespace(public_key=cose_res, credential_id=b"res-id"),
            extensions={"hmac-secret": True, "hmac-secret-mc": b"enc-out"},
        ))
        reg_nr = SimpleNamespace(auth_data=SimpleNamespace(
            credential_data=SimpleNamespace(public_key=cose_nr, credential_id=b"SKNR\x02" + bytes(61)),
            extensions={},
        ))
        ctap = Mock()
        ctap.client_pin.return_value = {1: b"peer"}

        class AuthDataWithExt(bytes):
            def __new__(cls, raw, extensions):
                obj = super().__new__(cls, raw)
                obj.extensions = extensions
                return obj

        def fake_get_assertion(rp, challenge, allow, **kwargs):
            if allow[0]["id"] == b"res-id":
                auth_data = AuthenticatorData.create(bytes(32), AuthenticatorData.FLAG.UP | AuthenticatorData.FLAG.UV, 0)
                wrapped = AuthDataWithExt(auth_data, {"hmac-secret": b"enc-out"})
                return SimpleNamespace(auth_data=wrapped, signature=sk_res.sign(auth_data + challenge))
            auth_data = AuthenticatorData.create(bytes(32), AuthenticatorData.FLAG.UP | AuthenticatorData.FLAG.UV, 0)
            return SimpleNamespace(auth_data=auth_data, signature=sk_nr.sign(auth_data + challenge))

        ctap.get_assertion.side_effect = fake_get_assertion
        proto = Mock()
        proto.VERSION = 2
        proto.encapsulate.return_value = (b"key", b"sec")
        proto.encrypt.return_value = b"enc-salt"
        proto.decrypt.return_value = b"\x01" * 32
        proto.authenticate.return_value = b"mac"

        with (patch.object(fido, "PinProtocolV2", return_value=proto),
              patch.object(fido, "ClientPin") as client,
              patch.object(fido, "CredentialManagement") as cm,
              patch.object(fido, "make_credential", side_effect=[reg_res, reg_nr])):
            client.return_value.get_pin_token.return_value = bytes(32)
            fido.check_ed25519_touch(ctap, "1111")
            cm.return_value.delete_cred.assert_called_once_with({"type": "public-key", "id": b"res-id"})

    def test_rfc9864_touch_verifies_esp256_resident_and_ed25519_nonresident(self):
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec, ed25519

        sk_esp = ec.generate_private_key(ec.SECP256R1())
        nums = sk_esp.public_key().public_numbers()
        cose_esp = {1: 2, 3: -9, -1: 1, -2: nums.x.to_bytes(32, "big"), -3: nums.y.to_bytes(32, "big")}
        sk_ed = ed25519.Ed25519PrivateKey.generate()
        cose_ed = {1: 1, 3: -19, -1: 6, -2: sk_ed.public_key().public_bytes_raw()}

        reg_esp = SimpleNamespace(auth_data=SimpleNamespace(
            credential_data=SimpleNamespace(public_key=cose_esp, credential_id=b"esp-id"),
            extensions={"hmac-secret": True, "hmac-secret-mc": b"enc-out"},
        ))
        reg_ed = SimpleNamespace(auth_data=SimpleNamespace(
            credential_data=SimpleNamespace(public_key=cose_ed, credential_id=b"SKNR\x04" + bytes(61)),
            extensions={},
        ))
        ctap = Mock()
        ctap.client_pin.return_value = {1: b"peer"}

        class AuthDataWithExt(bytes):
            def __new__(cls, raw, extensions):
                obj = super().__new__(cls, raw)
                obj.extensions = extensions
                return obj

        def fake_get_assertion(rp, challenge, allow, **kwargs):
            auth_data = AuthenticatorData.create(bytes(32), AuthenticatorData.FLAG.UP | AuthenticatorData.FLAG.UV, 0)
            if allow[0]["id"] == b"esp-id":
                return SimpleNamespace(
                    auth_data=AuthDataWithExt(auth_data, {"hmac-secret": b"enc-out"}),
                    signature=sk_esp.sign(auth_data + challenge, ec.ECDSA(hashes.SHA256())),
                )
            return SimpleNamespace(auth_data=auth_data, signature=sk_ed.sign(auth_data + challenge))

        ctap.get_assertion.side_effect = fake_get_assertion
        proto = Mock()
        proto.VERSION = 2
        proto.encapsulate.return_value = (b"key", b"sec")
        proto.encrypt.return_value = b"enc-salt"
        proto.decrypt.return_value = b"\x02" * 32
        proto.authenticate.return_value = b"mac"

        with (patch.object(fido, "PinProtocolV2", return_value=proto),
              patch.object(fido, "ClientPin") as client,
              patch.object(fido, "CredentialManagement") as cm,
              patch.object(fido, "make_credential", side_effect=[reg_esp, reg_ed])):
            client.return_value.get_pin_token.return_value = bytes(32)
            fido.check_rfc9864_touch(ctap, "1111")
            cm.return_value.delete_cred.assert_called_once_with({"type": "public-key", "id": b"esp-id"})
