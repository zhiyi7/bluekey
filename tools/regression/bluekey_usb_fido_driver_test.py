"""Offline USB GetInfo and PIN cache regression driver checks."""
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from fido2.webauthn import AuthenticatorData

import bluekey_usb_fido_regression as fido


class UsbFidoDriverTest(unittest.TestCase):
    def test_transport_accepts_both_boolean_policies_only(self):
        device = SimpleNamespace(ping=lambda payload: payload)
        options = {"credMgmt": True, "perCredMgmtRO": True}
        info = SimpleNamespace(aaguid=fido.BLUEKEY_AAGUID, transports=["usb"], options=options,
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
