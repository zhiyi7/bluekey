"""Check an explicitly selected application's USB re-enumeration, never reset it."""
import argparse
from threading import Event, Timer
from time import monotonic, sleep

from steadkey_shared.usb_identity import load_usb_identity

STEADKEY_AAGUID = bytes.fromhex("6885e12d559c49cbab952b3d37438f01")


def targets(descriptors, serial):
    identity = load_usb_identity()
    return [d for d in descriptors
            if d.vid == identity.vid and d.pid in identity.product_ids and d.serial_number == serial]


def wait_for_usb_app(serial, list_descriptors, probe, *, seconds=12):
    deadline = monotonic() + seconds
    while monotonic() < deadline:
        matches = targets(list_descriptors(), serial)
        if len(matches) > 1:
            raise ValueError(f"More than one USB interface matches application serial {serial}")
        if matches:
            try:
                if probe(matches[0].path):
                    return
            except OSError:
                pass  # The HID interface can appear before it can take commands.
        sleep(0.25)
    raise ValueError(f"USB startup not confirmed for application serial {serial}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("serial")
    parser.add_argument("--absent", action="store_true", help="require the application not to be running yet")
    args = parser.parse_args()
    from fido2 import cbor
    from fido2.ctap import CtapError
    from fido2.ctap2 import Ctap2, Info
    from fido2.hid import CTAPHID, list_descriptors, open_device

    def probe(path):
        with open_device(path) as device:
            cancelled = Event()
            timer = Timer(2, cancelled.set)
            timer.daemon = True
            timer.start()
            try:
                # CTAP2 GetInfo (0x04) over CTAPHID CBOR (0x10). Parse without
                # constructing Ctap2, which would send its own uncancellable request.
                data = device.call(CTAPHID.CBOR, bytes([Ctap2.CMD.GET_INFO]), event=cancelled)
            except CtapError:
                return False
            finally:
                timer.cancel()
            if not data or data[0] != 0:
                return False
            if bytes(Info.from_dict(cbor.decode(data[1:])).aaguid) != STEADKEY_AAGUID:
                raise ValueError("Selected USB application does not report the SteadKey AAGUID")
            return True

    try:
        if args.absent:
            if targets(list_descriptors(), args.serial):
                raise ValueError(f"Application serial {args.serial} is already visible; refusing an ambiguous reboot check")
        else:
            wait_for_usb_app(args.serial, list_descriptors, probe)
            print(f"USB startup verified: SteadKey FIDO2 GetInfo, application serial {args.serial}")
    except (OSError, ValueError) as exc:
        parser.exit(1, f"{exc}\n")


if __name__ == "__main__":
    main()
