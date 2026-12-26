#!/usr/bin/env python3
"""SteadKey test entry point. The default runs without physical devices."""
import argparse
from functools import partial
from pathlib import Path
import os
import subprocess
import sys
from types import SimpleNamespace

from steadkey_shared.steadkey_workflow import ROOT, docker_args, run as run_buffered, step_arguments, steps
from steadkey_shared import steadkey_rp2350_zero as rp
from steadkey_shared.steadkey_s3 import verify_observability_profiles

DEFAULT = ("boundaries", "bindings", "python", "web", "host")
LOCAL_EXTRA = ("rp-oath-host", "rp-ccid-host", "rp-security-host", "s3-profiles")
# These are explicit-only suites. Parameters are handled by the original case
# driver, including selection of the exact fixture and any destructive gates.
DRIVERS = {
    "ble-board": "steadkey_board_regression.py",
    "ble-protocol": "steadkey_ble_regression.py",
    "ble-items": "steadkey_items_ble_regression.py",
    "ble-reset": "steadkey_reset_ble_regression.py",
    "s3-dual": "steadkey_s3_dual_stack_regression.py",
    "s3-fido-dual": "steadkey_s3_fido_dual_regression.py",
    "oath-dual": "steadkey_oath_dual_regression.py",
    "backup-dual": "steadkey_dual_backup_regression.py",
    "usb-management": "steadkey_usb_management_regression.py",
    "usb-web": "steadkey_usb_web_regression.py",
    "usb-fido": "steadkey_usb_fido_regression.py",
    "usb-cards": "steadkey_usb_cards_regression.py",
}
if (ROOT / "mac").is_dir():
    LOCAL_EXTRA += ("mac-build",)
    DRIVERS.update({"mac-browser": "steadkey_mac_browser_regression.py",
                    "password-fixture": "steadkey_password_fill_fixture.py"})
REGRESSION = Path("tools/regression")
ORDER = (*DEFAULT, *LOCAL_EXTRA, *DRIVERS)
PYTHON_DEPS = ("bleak>=1,<3", "cbor2>=5,<7", "cryptography>=44,<49", "pyserial>=3.5,<4", "fido2>=2,<3", "esptool==5.7.0")


def run(*argv, timeout=600, log=None, live=False):
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": str(ROOT / "tools")}
    if live:
        subprocess.run(argv, cwd=ROOT, env=env, timeout=timeout, check=True)
    else:
        run_buffered(argv, cwd=ROOT, env=env, timeout=timeout, log=log)


def run_group(group, extra):
    # Physical/client drivers need to display prompts and live device instructions.
    log = ROOT / "firmware/build" / f"regression-{group}-failure.log"
    execute = partial(run, log=log, live=group in DRIVERS)
    if group in DRIVERS:
        file = ROOT / REGRESSION / DRIVERS[group]
        # uv handles the dependency declarations in the physical case drivers.
        if "# /// script" in file.read_text()[:600]:
            execute("uv", "run", "--script", str(file), *extra, timeout=None)
        else:
            execute(sys.executable, str(file), *extra, timeout=None)
    elif group == "boundaries":
        execute(sys.executable, "tools/regression/check_steadkey_firmware_boundaries.py")
    elif group == "bindings":
        execute(sys.executable, "tools/generators/generate_steadkey_protocol.py", "--check")
    elif group == "python":
        deps = [arg for item in PYTHON_DEPS for arg in ("--with", item)]
        execute("uv", "run", *deps, "python", "-B", "-m", "unittest", "discover", "-s", str(REGRESSION),
            "-p", "steadkey*_test.py")
        execute("uv", "run", "--script", str(REGRESSION / "steadkey_usb_cards_regression.py"), "--self-test")
        execute("uv", "run", "--script", str(REGRESSION / "steadkey_usb_web_regression.py"), "--self-test")
    elif group == "web":
        files = sorted(ROOT.glob("web/*.test.js")) + sorted(ROOT.glob("web/**/*.test.mjs"))
        execute("node", "--test", *(str(file) for file in files))
        execute("node", "tools/regression/steadkey_private_transport_test.mjs")
    elif group in ("host", "rp-oath-host"):
        execute(*docker_args(ROOT), "env", "PYTHONPATH=/project/tools", "python", "-B", "tools/regression/steadkey_regression_host.py",
            *(["--rp2350-oath"] if group == "rp-oath-host" else []), timeout=420)
    elif group in ("rp-security-host", "rp-ccid-host"):
        args = SimpleNamespace(psa_crypto=ROOT / "firmware/build/rp2350-deps/tf-psa-crypto-1.3.0",
                               pico_sdk=ROOT / "firmware/build/rp2350-deps/pico-sdk", cc="cc")
        (rp.check_security_host if group == "rp-security-host" else rp.check_ccid_host)(args)
    elif group == "s3-profiles":
        for size in (4, 8):
            verify_observability_profiles(size)
    elif group == "mac-build":
        import os
        team = os.environ.get("STEADKEY_TEAM", "").strip()
        extra = (f"DEVELOPMENT_TEAM={team}",) if team else ("CODE_SIGNING_ALLOWED=NO",)
        execute("xcodebuild", "-project", "mac/SteadKeyPasskeys.xcodeproj", "-scheme", "SteadKey Passkeys",
            "-configuration", "Release", "-destination", "generic/platform=macOS", "-derivedDataPath",
            "mac/.build/xcode-upgrade-archive", "ARCHS=arm64", *extra, "build")
    else:
        raise AssertionError(f"Unhandled regression group: {group}")


def parser_and_args(argv):
    parser = argparse.ArgumentParser(description=__doc__, epilog="Pass driver arguments after --, for one explicit driver only.")
    step_arguments(parser)
    parser.add_argument("--list", action="store_true", help="list test groups without running anything")
    before, sep, extra = [], False, []
    if "--" in argv:
        i = argv.index("--")
        before, extra, sep = argv[:i], argv[i+1:], True
    else:
        before = argv
    args = parser.parse_args(before)
    if args.list:
        if args.only or args.excluded or sep:
            parser.error("--list does not take selections or driver arguments")
        return parser, [], extra
    plan = steps(args, parser, ORDER, DEFAULT)
    if sep and (len(plan) != 1 or plan[0] not in DRIVERS):
        parser.error("driver arguments require --only with exactly one physical/client group")
    # Do not guess fixture IDs, run the defaults of a physical suite, or
    # accidentally simulate keyboard input to the user's current desktop.
    if any(group in DRIVERS for group in plan) and (len(plan) != 1 or not extra):
        parser.error("select one device/client group with --only and supply that driver's arguments after --")
    return parser, plan, extra


def main():
    parser, plan, extra = parser_and_args(sys.argv[1:])
    if not plan:
        for step in ORDER:
            print(f"{step}: {'default (no device)' if step in DEFAULT else 'explicit only'}")
        return
    failed = []
    for group in plan:
        try:
            run_group(group, extra)
        except (AssertionError, OSError, ValueError, subprocess.SubprocessError) as exc:
            failed.append(group)
            print(f"FAIL {group}: {exc}", file=sys.stderr)
    if failed:
        parser.exit(1, "Failed groups: " + ", ".join(failed) + "\n")


if __name__ == "__main__":
    main()
