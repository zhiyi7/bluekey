"""ESP32-S3 build, signing, verification and ROM inspection helpers."""
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from steadkey_shared.steadkey_workflow import ROOT, check, configured_path, docker_args, publish_artifacts, read_signing_key, run, run_private
from build_checks.check_single_app import expected_flash_files, expected_layout

def standard_build_name(profile, capacity, unsigned=False):
    suffix = "quiet" if profile == "production" else profile
    base = f"s3-supermini-factory-4m-{suffix}" if capacity == 4 else f"s3-supermini-{capacity}m-{suffix}"
    return f"{base}-unsigned" if unsigned else base


def _s3_signing_key_data():
    return read_signing_key("STEADKEY_S3_SIGNING_KEY", ROOT / "keys/secure-boot/steadkey-secure-boot.pem")


def _s3_signing_pubkey():
    return configured_path("STEADKEY_S3_SIGNING_PUBKEY", ROOT / "keys/secure-boot/steadkey-secure-boot.pub.pem")


ESPSECURE = ["uv", "tool", "run", "--offline", "--from", "esptool==5.7.0", "espsecure"]


def _boot_digest():
    public_key = _s3_signing_pubkey()
    check(public_key.is_file(), "Set STEADKEY_S3_SIGNING_PUBKEY to an RSA-3072 public PEM before building")
    # espsecure also accepts private keys and EC keys. Require an RSA public PEM here.
    with tempfile.TemporaryDirectory() as tmp:
        pem = Path(tmp) / "public.pem"
        run(["openssl", "rsa", "-pubin", "-in", str(public_key), "-pubout", "-out", str(pem)])
        digest = Path(tmp) / "digest.bin"
        run(ESPSECURE + ["digest-sbv2-public-key", "--keyfile", str(pem), "--output", str(digest)])
        data = digest.read_bytes()
        check(len(data) == 32, "Invalid Secure Boot V2 digest")
        return data


def sign_firmware(directory, config):
    public_key = _s3_signing_pubkey()
    sdk = dict(line.split("=", 1) for line in config.splitlines() if line.startswith("CONFIG_") and "=" in line)
    target = sdk["CONFIG_IDF_TARGET"].strip('"')
    check(target == "esp32s3", "Unsupported signing target")
    bootloader = (directory / "bootloader/bootloader.bin").read_bytes()
    check(_boot_digest() in bootloader, "Bootloader public key mismatch; rebuild with STEADKEY_S3_SIGNING_PUBKEY")

    with tempfile.TemporaryDirectory(prefix="sign-", dir=directory) as temporary:
        work = Path(temporary)
        padded = work / "padded.bin"
        # IDF emits a Secure Boot V2 padded S3 application.
        content = (directory / "steadkey.bin").read_bytes()
        check(len(content) % int(sdk["CONFIG_MMU_PAGE_SIZE"], 0) == 0, "S3 application is not secure-padded")
        padded.write_bytes(content)

        private_key = _s3_signing_key_data()
        boot_padded = work / "boot-padded.bin"
        boot_padded.write_bytes(bootloader + b"\xff" * (-len(bootloader) % 4096))
        files = [(padded, directory / "steadkey.signed.bin"),
                 (boot_padded, directory / "bootloader/bootloader.signed.bin")]
        for unsigned, output in files:
            signature = run_private(["openssl", "dgst", "-sha256", "-sign", "/dev/stdin", "-sigopt",
                "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:32", str(unsigned)], input=private_key)
            signature_file = work / "signature.bin"
            signature_file.write_bytes(signature)
            signed = work / output.name
            run(ESPSECURE + ["sign-data", "--version", "2", "--pub-key", str(public_key), "--signature",
                            str(signature_file), "--output", str(signed), str(unsigned)])
            verifier = ESPSECURE + ["verify-signature", "--version", "2", "--keyfile", str(public_key)]
            run(verifier + [str(signed)])
            signed.replace(output)


def check_firmware_layout(directory, capacity, *, generate_manifest=True, target="esp32s3", unsigned=False):
    mib = 1024 * 1024
    table_path = directory / "partition_table/partition-table.bin"
    image = directory / ("steadkey.bin" if unsigned else "steadkey.signed.bin")
    run([sys.executable, str(ROOT / "tools/build_checks/check_single_app.py"), target,
         str(capacity), str(table_path), str(image), "--unsigned" if unsigned else "--signed"])
    data = image.read_bytes()
    board = "esp32-s3-supermini"
    check(data[300:332].rstrip(b"\0") == (board + "-v1").encode(),
          f"{directory.name}: invalid board identity")
    _, table_offset, _, _ = expected_layout(capacity * mib)
    boot = directory / ("bootloader/bootloader.bin" if unsigned else "bootloader/bootloader.signed.bin")
    check(8192 <= boot.stat().st_size <= table_offset, f"{directory.name}: bootloader overlaps partition table")
    paths = {"0x0": str(boot.relative_to(directory)),
             **{hex(address): name for address, name in expected_flash_files(capacity * mib, image.name).items()}}
    manifest = {"board": board, "flash_bytes": capacity * mib,
                "flash_files": paths,
                "sha256": {address: hashlib.sha256((directory / path).read_bytes()).hexdigest()
                           for address, path in paths.items()}}
    if unsigned:
        manifest["signed"] = False
    manifest_path = directory / S3_MANIFEST
    if generate_manifest:
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")
    else:
        check(json.loads(manifest_path.read_text()) == manifest, f"{directory.name}: stale flash manifest")

    return len(data)


UNIFIED_SDKCONFIG = "sdkconfig.single-app"
S3_UNSIGNED = ("steadkey.bin", "bootloader/bootloader.bin", UNIFIED_SDKCONFIG)
S3_SIGNED = ("steadkey.signed.bin", "bootloader/bootloader.signed.bin")
S3_PARTITION = "partition_table/partition-table.bin"
S3_MANIFEST = "steadkey-flash.json"
SHARED_SECURITY = {
    "CONFIG_SECURE_BOOT=y", "CONFIG_SECURE_BOOT_V2_ENABLED=y",
    "CONFIG_SECURE_BOOT_V2_ALLOW_EFUSE_RD_DIS=y", "CONFIG_SECURE_SIGNED_ON_BOOT=y",
    "CONFIG_SECURE_SIGNED_ON_UPDATE=y", "CONFIG_SECURE_ENABLE_SECURE_ROM_DL_MODE=y",
}
UNSAFE_STARTUP_OPTIONS = {
    "CONFIG_SECURE_FLASH_ENC_ENABLED=y", "CONFIG_SECURE_DISABLE_ROM_DL_MODE=y",
    "CONFIG_BOOTLOADER_APP_ANTI_ROLLBACK=y", "CONFIG_BOOTLOADER_ANTI_ROLLBACK_ENABLE=y",
    "CONFIG_NVS_SEC_KEY_PROTECT_USING_HMAC=y", "CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE=y",
    "CONFIG_BOOT_ROM_LOG_ALWAYS_OFF=y",
    "CONFIG_BOOT_ROM_LOG_ON_GPIO_LOW=y", "CONFIG_BOOT_ROM_LOG_ON_GPIO_HIGH=y",
}


def shared_security_config(directory):
    config = set((directory / UNIFIED_SDKCONFIG).read_text().splitlines())
    check(SHARED_SECURITY <= config and not UNSAFE_STARTUP_OPTIONS & config,
          f"{directory.name}: missing shared signature and startup protection policy")
    return config


UNSIGNED_FORBIDDEN = {
    "CONFIG_SECURE_BOOT=y", "CONFIG_SECURE_BOOT_V2_ENABLED=y",
    "CONFIG_SECURE_BOOT_V1_ENABLED=y", "CONFIG_SECURE_SIGNED_ON_BOOT=y",
    "CONFIG_SECURE_SIGNED_ON_UPDATE=y", "CONFIG_SECURE_ENABLE_SECURE_ROM_DL_MODE=y",
}


def unsigned_security_config(directory):
    config = set((directory / UNIFIED_SDKCONFIG).read_text().splitlines())
    check(not (UNSIGNED_FORBIDDEN | UNSAFE_STARTUP_OPTIONS) & config,
          f"{directory.name}: unexpected Secure Boot or unsafe startup option in unsigned build")
    return config


def verify_startup_guards(firmware, build, toolchain, *, unsigned=False):
    def disassemble(image, *arguments):
        return run(docker_args(firmware) + [f"{toolchain}-objdump", "-d", *arguments, image], timeout=40)

    app = f"{build}/steadkey.elf"
    full = disassemble(app)
    startup = "\n".join(disassemble(app, f"--disassemble={function}") for function in
                        ("__esp_sys_init_fn_init_efuse", "init_efuse_secure"))
    for writer in ("esp_secure_boot_init_checks", "esp_efuse_enable_rom_secure_download_mode"):
        wrapped = f"<__wrap_{writer}>"
        if unsigned:
            check(f"<{writer}>:" not in full and f"<{writer}>" not in startup,
                  f"{build}: application startup can change eFuse via {writer}")
        else:
            check(wrapped + ":" in full and f"<{writer}>:" not in full and wrapped in startup,
                  f"{build}: application startup can change eFuse via {writer}")
    if unsigned:
        return
    boot = f"{build}/bootloader/bootloader.elf"
    for caller, wrapped in (("load_image", "__wrap_esp_secure_boot_v2_permanently_enable"),
                            ("image_load", "__wrap_esp_secure_boot_verify_sbv2_signature_block")):
        check(f"<{wrapped}>" in disassemble(boot, f"--disassemble={caller}"),
              f"{build}: {caller} does not call the SteadKey wrapper")


def check_observability_pair(production, development):
    def options(path):
        return {name: value for line in path.read_text().splitlines()
                if line.startswith("CONFIG_") for name, value in [line.split("=", 1)]}

    def differences(a, b):
        return {key for key in a.keys() | b.keys() if a.get(key) != b.get(key)}

    a, b = (options(p / UNIFIED_SDKCONFIG) for p in (production, development))
    # Deliberately enumerate, not prefix-match, the observable-only options.
    allowed = {"CONFIG_STEADKEY_OBSERVABILITY", "CONFIG_LOG_DEFAULT_LEVEL_INFO",
               "CONFIG_LOG_DEFAULT_LEVEL_NONE", "CONFIG_LOG_DEFAULT_LEVEL_WARN",
               "CONFIG_LOG_DEFAULT_LEVEL", "CONFIG_LOG_MAXIMUM_EQUALS_DEFAULT",
               "CONFIG_LOG_MAXIMUM_LEVEL", "CONFIG_LOG_MAXIMUM_LEVEL_DEBUG",
               "CONFIG_BOOTLOADER_LOG_LEVEL_INFO", "CONFIG_BOOTLOADER_LOG_LEVEL_NONE",
               "CONFIG_BOOTLOADER_LOG_LEVEL", "CONFIG_BT_NIMBLE_LOG_LEVEL_INFO",
               "CONFIG_BT_NIMBLE_LOG_LEVEL_NONE", "CONFIG_BT_NIMBLE_LOG_LEVEL",
               "CONFIG_ESP_CONSOLE_UART_DEFAULT", "CONFIG_ESP_CONSOLE_NONE",
               "CONFIG_ESP_CONSOLE_UART_NONE", "CONFIG_ESP_CONSOLE_UART",
               "CONFIG_ESP_CONSOLE_UART_NUM", "CONFIG_ESP_CONSOLE_ROM_SERIAL_PORT_NUM",
               "CONFIG_ESP_CONSOLE_UART_BAUDRATE", "CONFIG_ESP_CONSOLE_SECONDARY_NONE",
               "CONFIG_ESP_CONSOLE_SECONDARY_USB_SERIAL_JTAG", "CONFIG_ESP_CONSOLE_USB_SERIAL_JTAG_ENABLED",
               # The pinned SDK still emits these compatibility names.
               "CONFIG_CONSOLE_UART", "CONFIG_CONSOLE_UART_BAUDRATE", "CONFIG_CONSOLE_UART_DEFAULT",
               "CONFIG_CONSOLE_UART_NONE", "CONFIG_CONSOLE_UART_NUM", "CONFIG_LOG_BOOTLOADER_LEVEL",
               "CONFIG_LOG_BOOTLOADER_LEVEL_INFO", "CONFIG_LOG_BOOTLOADER_LEVEL_NONE"}
    changed = differences(a, b)
    check(changed <= allowed and "CONFIG_STEADKEY_OBSERVABILITY" in changed,
          f"{development.name}: non-observability config changes: {sorted(changed - allowed)}")
    def boot_options(directory):
        return {line for line in (directory / "bootloader/config/sdkconfig.h").read_text().splitlines()
                if line.startswith("#define ") and line.split()[1] not in allowed}
    check(boot_options(production) == boot_options(development),
          f"{development.name}: bootloader settings differ outside observability")
    return f"PASS {development.name}: only logging and timing configuration differs"


def check_build_metadata(directory, started, finished, expected_version=None):
    # ESP-IDF app descriptor follows the 24-byte image and 8-byte segment
    # headers. Version, time and date have fixed offsets in esp_app_desc_t.
    with (directory / "steadkey.bin").open("rb") as image:
        header = image.read(144)
    check(len(header) == 144 and header[:1] == b"\xe9" and header[32:36] == bytes.fromhex("3254cdab"),
          f"{directory.name}: missing ESP-IDF application descriptor")
    def field(first, end):
        return header[first:end].split(b"\0", 1)[0].decode("ascii")
    version, clock, date = field(48, 80), field(112, 128), field(128, 144)
    configured = json.loads((directory / "project_description.json").read_text())["project_version"]
    check(bool(version) and version == configured, f"{directory.name}: application version does not match the build")
    if expected_version is not None:
        check(version == expected_version, f"{directory.name}: expected version {expected_version}, got {version}")
    built = datetime.strptime(f"{date} {clock}", "%b %d %Y %H:%M:%S").replace(tzinfo=timezone.utc)
    check(started.replace(microsecond=0) <= built <= finished,
          f"{directory.name}: descriptor timestamp {built.isoformat()} is outside this build")
    return f"{version}, {built.isoformat()}"


def _build_firmware(profile, capacity, directory, log, *, profile_test_digest=None, unsigned=False, firmware_version=None):
    target, toolchain = "esp32s3", "xtensa-esp32s3-elf"
    firmware = ROOT / "firmware"
    build = "/project/" + directory.relative_to(firmware).as_posix()
    directory.mkdir(exist_ok=True)
    extra_cmake = ["-D", "STEADKEY_UNSIGNED=ON"] if unsigned else []
    if firmware_version is not None:
        extra_cmake.extend(["-D", f"STEADKEY_FIRMWARE_VERSION={firmware_version}"])
    pin = None
    if not unsigned:
        pin = _boot_digest() if profile_test_digest is None else profile_test_digest
        (directory / "steadkey-sbv2.bin").write_bytes(pin)
    started = datetime.now(timezone.utc)
    run(docker_args(firmware) + ["env", "TZ=UTC", "LC_ALL=C", "idf.py", "-B", build,
        "-D", "STEADKEY_BOARD=esp32-s3", "-D", f"STEADKEY_FLASH_MIB={capacity}",
        "-D", "STEADKEY_ALLOW_TEST_FIRMWARE=OFF",
        "-D", f"STEADKEY_PROFILE={profile}", *extra_cmake, "build"], timeout=600, log=log)
    metadata = check_build_metadata(directory, started, datetime.now(timezone.utc), firmware_version)
    config = (directory / UNIFIED_SDKCONFIG).read_text()
    settings = unsigned_security_config(directory) if unsigned else shared_security_config(directory)
    check(("CONFIG_STEADKEY_OBSERVABILITY=y" in settings) == (profile == "development"),
          f"{profile}: unexpected observation configuration")
    verify_startup_guards(firmware, build, toolchain, unsigned=unsigned)
    if not unsigned:
        check(pin in (directory / "bootloader/bootloader.bin").read_bytes(),
              "Bootloader does not contain the configured Secure Boot V2 digest")
    check(not {"CONFIG_STEADKEY_BLE_REGRESSION=y", "CONFIG_STEADKEY_RESET_KEEP_BONDS_FIXTURE=y"} & settings,
          f"{profile}: diagnostic configuration in a normal build")
    check("# CONFIG_BT_CTRL_MODEM_SLEEP is not set" in config.splitlines(), f"{profile}: BLE modem sleep enabled")
    symbols = run(docker_args(firmware) + [f"{toolchain}-nm", f"{build}/steadkey.elf"], timeout=40)
    check("__wrap_mbedtls_psa_external_get_random" in symbols, f"{profile}: PSA RNG wrapper missing")
    check(" T mbedtls_psa_external_get_random" not in symbols, f"{profile}: IDF RNG bypass linked")
    flash = json.loads((directory / "flasher_args.json").read_text())
    files = {int(address, 0): path for address, path in flash["flash_files"].items()}
    check(flash["extra_esptool_args"]["chip"] == target and
          files == expected_flash_files(capacity * 1024 * 1024, include_bootloader=unsigned),
          f"{directory.name}: unexpected ESP-IDF flash map")
    if unsigned:
        check_firmware_layout(directory, capacity, generate_manifest=True, unsigned=True)
    return metadata


def build_firmware(profile, capacity=4, *, unsigned=False, firmware_version=None):
    directory = directory_for(profile, capacity, unsigned=unsigned)
    directory.parent.mkdir(parents=True, exist_ok=True)
    log = directory.parent / f"{directory.name}-failure.log"
    with tempfile.TemporaryDirectory(prefix=".steadkey-s3-build-", dir=directory.parent) as temporary:
        staging = Path(temporary)
        metadata = _build_firmware(profile, capacity, staging, log, unsigned=unsigned, firmware_version=firmware_version)
        if unsigned:
            publish_artifacts(staging, directory, (*S3_UNSIGNED, S3_PARTITION, S3_MANIFEST), S3_SIGNED)
        else:
            publish_artifacts(staging, directory, (*S3_UNSIGNED, S3_PARTITION), (*S3_SIGNED, S3_MANIFEST))
    log.unlink(missing_ok=True)
    label = "unsigned build" if unsigned else "full build"
    return f"PASS {directory.name}: {label} ({metadata}); startup guards and RNG linkage verified"


def verify_observability_profiles(capacity):
    parent = directory_for("production", capacity).parent
    parent.mkdir(parents=True, exist_ok=True)
    log = parent / "regression-s3-profiles-failure.log"
    with tempfile.TemporaryDirectory(prefix=".steadkey-s3-profiles-", dir=parent) as temporary:
        production, development = (Path(temporary) / name for name in ("production", "development"))
        # Compile-only comparison. Neither image is published or signed.
        pin = os.urandom(32)
        _build_firmware("production", capacity, production, log, profile_test_digest=pin)
        _build_firmware("development", capacity, development, log, profile_test_digest=pin)
        check_observability_pair(production, development)
    log.unlink(missing_ok=True)


def directory_for(profile, capacity, unsigned=False):
    return ROOT / "firmware" / "build" / standard_build_name(profile, capacity, unsigned=unsigned)


def _verify_signed(directory, capacity, *, unsigned=False):
    pub = _s3_signing_pubkey()
    for signed_name, unsigned_name in zip(S3_SIGNED, S3_UNSIGNED):
        image = directory / signed_name
        if unsigned or (directory / unsigned_name).is_file():
            original = (directory / unsigned_name).read_bytes()
            signed = image.read_bytes()
            check(len(signed) >= 4096 and signed[:-4096] == original + b"\xff" * (-len(original) % 4096),
                  f"{image.name}: does not match the current unsigned build")
        run(ESPSECURE + ["verify-signature", "--version", "2", "--keyfile", str(pub), str(image)], timeout=45)
    signed_boot = (directory / S3_SIGNED[1]).read_bytes()
    pinned = hashlib.sha256(signed_boot[-4096 + 36:-4096 + 36 + 776]).digest()
    check(pinned in signed_boot[:-4096], f"{directory.name}: signed bootloader does not pin the signing key")
    return check_firmware_layout(directory, capacity, generate_manifest=unsigned)


def verify_signed(profile, capacity):
    directory = directory_for(profile, capacity)
    size = _verify_signed(directory, capacity)
    return f"PASS {directory.name}: signatures, board and layout; {size} bytes"


def verify_unsigned(profile, capacity):
    directory = directory_for(profile, capacity, unsigned=True)
    unsigned_security_config(directory)
    size = check_firmware_layout(directory, capacity, generate_manifest=False, unsigned=True)
    return f"PASS {directory.name}: unsigned board, config and layout (signature check skipped); {size} bytes"


def sign_build(profile, capacity):
    directory = directory_for(profile, capacity)
    if not (directory / UNIFIED_SDKCONFIG).exists() and (directory / S3_MANIFEST).is_file():
        return verify_signed(profile, capacity)
    with tempfile.TemporaryDirectory(prefix=".steadkey-s3-sign-", dir=directory.parent) as temporary:
        staging = Path(temporary)
        for name in (*S3_UNSIGNED, S3_PARTITION):
            target = staging / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(directory / name, target)
        config = (staging / UNIFIED_SDKCONFIG).read_text()
        shared_security_config(staging)
        sign_firmware(staging, config)
        size = _verify_signed(staging, capacity, unsigned=True)
        publish_artifacts(staging, directory, (*S3_SIGNED, S3_PARTITION, S3_MANIFEST), S3_UNSIGNED)
    return f"PASS {directory.name}: signatures, build correspondence, board and layout; {size} bytes"
