"""Container-side native regression implementations."""
import argparse
import os
import sys
import tempfile
from pathlib import Path

from bluekey_shared.bluekey_workflow import ROOT, run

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
            print(run([str(build / "bluekey_ctap_ppuat_host"), "ctap-ppuat-post-reset"], cwd=fixture), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rp2350-oath", action="store_true")
    inside_host(parser.parse_args().rp2350_oath)
