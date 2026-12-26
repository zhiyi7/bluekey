"""Audit ESP32-S3 bootloader and app ELFs for any linked provisioning writers."""
import argparse
from pathlib import Path
import re
import subprocess

APP_CHECKS = "__wrap_esp_secure_boot_init_checks"
APP_DOWNLOAD = "__wrap_esp_efuse_enable_rom_secure_download_mode"
BOOT_ENABLE = "__wrap_esp_secure_boot_v2_permanently_enable"
BOOT_VERIFY = "__wrap_esp_secure_boot_verify_sbv2_signature_block"
WRITERS = re.compile(
    r"(?:esp_secure_boot_(?:v2_permanently_enable|enable_secure_features|init_checks)"
    r"|esp_flash_encrypt_(?:init|check_and_update)"
    r"|esp_efuse_(?:enable_rom_secure_download_mode|disable_rom_download_mode|set_rom_log_scheme"
    r"|update_secure_version|set_digest_revoke|write_\w+|batch_write_commit|utility_burn_\w+)|efuse_hal_program)"
    r"(?:\..*)?"
)
ROM_WRITERS = r"ets_efuse_write_key|ets_secure_boot_revoke_public_key_digest|ets_efuse_program"
FORBIDDEN_CONFIG = (
    "SECURE_FLASH_ENC_ENABLED", "BOOTLOADER_APP_ANTI_ROLLBACK", "BOOTLOADER_ANTI_ROLLBACK_ENABLE",
    "SECURE_BOOT_ENABLE_AGGRESSIVE_KEY_REVOKE", "SECURE_DISABLE_ROM_DL_MODE",
    "NVS_SEC_KEY_PROTECT_USING_HMAC", "BOOT_ROM_LOG_ALWAYS_OFF",
    "BOOT_ROM_LOG_ON_GPIO_LOW", "BOOT_ROM_LOG_ON_GPIO_HIGH",
)


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def tool(name, elf, *args):
    return subprocess.check_output([f"xtensa-esp32s3-elf-{name}", *args, elf], text=True, timeout=45)


def disassemble(elf, function=None):
    return tool("objdump", elf, "-d", *([f"--disassemble={function}"] if function else []))


def called(elf, source, destination):
    code = disassemble(elf, source)
    target = re.escape(destination)
    return re.search(rf"\b(?:call\d+|jal|j)\s+[^\n]*<{target}>", code) or re.search(
        rf"\bl32r\s+(a\d+),[^\n]*<{target}>[^\n]*\n[^\n]*\bcallx\d+\s+\1\b", code
    )


def return_only(elf, name, value=None):
    code = disassemble(elf, name)
    ops = re.findall(r"^\s*[0-9a-f]+:\s+[0-9a-f]+\s+(.+)$", code, re.M)
    pattern = [r"entry\s+a1,\s*\d+"]
    if value is not None:
        pattern.append(rf"movi(?:\.n)?\s+a2,\s*{value}")
    pattern.append(r"retw(?:\.n)?")
    require(len(ops) == len(pattern) and all(re.fullmatch(p, x.strip()) for p, x in zip(pattern, ops)),
            f"{name} is not a simple return in {elf.name}")


UNSIGNED_FORBIDDEN = (
    "SECURE_BOOT_V2_ENABLED", "SECURE_BOOT_V1_ENABLED",
    "SECURE_SIGNED_ON_BOOT", "SECURE_SIGNED_ON_UPDATE",
    "SECURE_ENABLE_SECURE_ROM_DL_MODE",
)


def audit(build, unsigned=False):
    app, boot = build / "steadkey.elf", build / "bootloader/bootloader.elf"
    for path in (build / "config/sdkconfig.h", build / "bootloader/config/sdkconfig.h"):
        defines = set(re.findall(r"^#define CONFIG_(\w+) 1$", path.read_text(), re.M))
        if unsigned:
            require("IDF_TARGET_ESP32S3" in defines and not (set(UNSIGNED_FORBIDDEN) & defines),
                    f"Not an ESP32-S3 unsigned boot configuration: {path}")
        else:
            require({"SECURE_BOOT_V2_ENABLED", "SECURE_SIGNED_ON_BOOT"} <= defines and
                    "IDF_TARGET_ESP32S3" in defines, f"Not an ESP32 signed boot configuration: {path}")
        require(not set(FORBIDDEN_CONFIG) & defines, f"Unexpected provisioning option: {path}")

    for elf in (app, boot):
        symbols = re.findall(r"^[0-9a-f]+\s+[TtWw]\s+(\S+)$", tool("nm", elf, "--defined-only"), re.M)
        require(not any(WRITERS.fullmatch(name) for name in symbols), f"Linked SDK eFuse writer: {elf}")
        require(not re.search(rf"<(?:{ROM_WRITERS})>", disassemble(elf)), f"ROM eFuse writer reference: {elf}")

    if unsigned:
        print(f"PASS {build.name}: SDK app and bootloader provisioning blocked (unsigned build)")
        return

    for wrapper in (APP_CHECKS, APP_DOWNLOAD):
        require(called(app, "__esp_sys_init_fn_init_efuse", wrapper), f"SDK init does not call {wrapper}")
    return_only(app, APP_CHECKS)
    return_only(app, APP_DOWNLOAD, 0)
    require(called(boot, "load_image", BOOT_ENABLE), "Bootloader did not route automatic provisioning to wrapper")
    return_only(boot, BOOT_ENABLE, 0)
    require(called(boot, "image_load", BOOT_VERIFY), "Bootloader lost SteadKey's signed-image verification")
    print(f"PASS {build.name}: SDK app and bootloader provisioning blocked; signature verification retained")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--unsigned", action="store_true", help="Audit an unsigned build without Secure Boot wrappers")
    parser.add_argument("build", nargs="+", type=Path)
    parsed = parser.parse_args()
    for build in parsed.build:
        audit(build, unsigned=parsed.unsigned)
