"""Shared host command runner and step selection."""
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
IMAGE = "espressif/idf:v6.1.1"


def configured_path(env_var, default):
    value = os.environ.get(env_var, "").strip()
    return Path(value).expanduser() if value else Path(default)


def read_signing_key(env_var, default):
    value = os.environ.get(env_var, "").strip()
    if value == "-":
        data = sys.stdin.buffer.read()
        check(bool(data), f"{env_var}=- requires signing key PEM on stdin")
        return data
    path = Path(value).expanduser() if value else Path(default)
    return path.read_bytes()

_ERROR = re.compile(
    r"error|failed|failure|fatal|exception|panic|undefined reference|not found|missing|"
    r"permission denied|timed out|assert(?:ion)?|\bnot ok\b|\bfail\b",
    re.IGNORECASE,
)
_PROGRESS = re.compile(r"^\[\d+/\d+\] |^FAILED:\s|^(?:✔|ok \d+|# Subtest:|PASS) ")


def _failure(args, reason, output, log):
    command = Path(args[0]).name
    lines = [line.strip() for line in output.splitlines()
             if line.strip() and not _PROGRESS.match(line.strip())]
    errors = [line for line in lines if _ERROR.search(line)]
    details = list(dict.fromkeys(line[:350] for line in (errors[:8] or lines[-4:])))
    headline = f"{command} {reason}"
    if log is not None:
        try:
            log.parent.mkdir(parents=True, exist_ok=True)
            log.write_text("\n".join([headline, *details]) + "\n", encoding="utf-8")
            headline += f"; failure log: {log}"
        except OSError as exc:
            headline += f"; could not save failure log: {exc}"
    return AssertionError("\n".join([headline, *details[:3]]))


def run(args, *, cwd=None, env=None, log=None, timeout=30, expected=0):
    # Buffer in memory. Successful commands never create or append a diagnostic file.
    try:
        result = subprocess.run(args, cwd=cwd, env=env, timeout=timeout,
                                capture_output=True, encoding="utf-8", errors="replace")
    except subprocess.TimeoutExpired as exc:
        output = b"\n".join(part or b"" for part in (exc.stdout, exc.stderr)).decode(errors="replace")
        raise _failure(args, f"timed out after {timeout}s", output, log) from None
    except OSError as exc:
        raise _failure(args, "could not start", str(exc), log) from None
    if result.returncode != expected:
        raise _failure(args, f"exited {result.returncode}, expected {expected}",
                       result.stdout + "\n" + result.stderr, log)
    return result.stdout.strip()


def run_private(args, **kwargs):
    """Binary signing plumbing: never include its stdout in diagnostics."""
    result = subprocess.run(args, capture_output=True, timeout=30, **kwargs)
    if result.returncode:
        raise _failure(args, f"exited {result.returncode}",
                       result.stderr.decode(errors="replace"), None)
    return result.stdout


def check(condition, message):
    if not condition:
        raise AssertionError(message)


def publish_artifacts(source, destination, keep, retire=()):
    """Replace only named workflow files, leaving other contents untouched."""
    paths = tuple(dict.fromkeys((*keep, *retire)))
    for name in keep:
        check((source / name).is_file(), f"Missing output: {name}")
    check(not destination.is_symlink(), f"Refusing symlink output directory: {destination}")
    for name in paths:
        target = destination / name
        check(all(not parent.is_symlink() for parent in target.parents if parent == destination or destination in parent.parents),
              f"Refusing symlink output path: {target}")
        check(not target.is_symlink() and (not target.exists() or target.is_file()),
              f"Expected an ordinary artifact file: {target}")
    destination.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".steadkey-previous-", dir=destination.parent) as temp:
        previous = Path(temp)
        moved, installed = [], []
        try:
            for name in paths:
                target = destination / name
                if target.exists():
                    saved = previous / name
                    saved.parent.mkdir(parents=True, exist_ok=True)
                    target.rename(saved)
                    moved.append(name)
            for name in keep:
                target = destination / name
                target.parent.mkdir(parents=True, exist_ok=True)
                (source / name).replace(target)
                installed.append(name)
        except BaseException:
            for name in installed:
                (destination / name).unlink()
            for name in moved:
                (previous / name).rename(destination / name)
            raise


def docker_args(work_directory, docker_root="/project"):
    args = ["docker", "run", "--rm", "--pull=never",
            "--mount", f"type=bind,source={work_directory},target={docker_root}"]
    if work_directory == ROOT / "firmware":
        from steadkey_shared.usb_identity import config_path
        # On Linux, bind-mounted output directories otherwise belong to root,
        # so the host cannot move nested artifacts or clean the staging tree.
        if sys.platform == "linux":
            args += ["--user", f"{os.getuid()}:{os.getgid()}", "--env", "HOME=/tmp"]
        args += ["--mount", f"type=bind,source={ROOT / 'tools'},target=/tools,readonly",
                 "--mount", f"type=bind,source={config_path()},target=/protocol/usb-identity.json,readonly"]
    return [*args, "--workdir", docker_root, IMAGE]


def step_arguments(parser):
    parser.add_argument("--only", action="append", default=[], metavar="STEP[,STEP]",
                        help="select named steps (repeat or separate by commas)")
    parser.add_argument("--except", dest="excluded", action="append", default=[], metavar="STEP[,STEP]",
                        help="skip named steps from the selected set")


def steps(args, parser, order, routine):
    requested = {x.strip() for group in args.only for x in group.split(",")}
    excluded = {x.strip() for group in args.excluded for x in group.split(",")}
    unknown = (requested | excluded) - set(order)
    if unknown:
        parser.error("unknown or unavailable step: " + ", ".join(repr(x) for x in sorted(unknown)))
    # The caller validates explicit selection and authorization before doing anything.
    chosen = [step for step in order if step in (requested or set(routine)) and step not in excluded]
    if not chosen:
        parser.error("no steps selected")
    return chosen
