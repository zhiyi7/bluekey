# BlueKey Security Architecture & Data Protection

[English](SECURITY.md) · [简体中文](SECURITY.zh-CN.md)

BlueKey is built around transparency and defense in depth, combining modern authenticated encryption, PIN-bound key derivation, and optional chip-level hardware protections so you can keep your everyday security key firmly under your own control.

## 1. PIN Protection and Per-Record Authenticated Encryption

Both ESP32-S3 and RP2350 store the vault on LittleFS and encrypt **each record individually**:

- **Scope of the main PIN**: For records protected by the main PIN, BlueKey derives the encryption key from the PIN and the device root key using PBKDF2-HMAC-SHA-256. OATH, smart cards and other applications use their own access controls and key protection mechanisms.
- **One file per record — one bad record won't break the whole vault**: Each record is stored in its own encrypted file with built-in integrity checks (**AES-256-GCM**, fresh 12-byte random nonce and 16-byte authentication tag on every write). If a single file is ever damaged or tampered with, only that entry is rejected — **it will not corrupt the rest of your records or wipe your vault**.
- **Brute-force cooldown**: Repeated incorrect PIN attempts lead to **longer and longer wait times** that stay in effect even after unplugging or rebooting, preventing fast guessing.
- **Application isolation**: OATH time-based codes support their own independent password (and still use a device-root-derived key when unset). Sensitive key operations and authentication requests require physical button confirmation.

See the implementation in [root_service.c](firmware/main/root_key/root_service.c), [record_crypto.c](firmware/main/record/record_crypto.c), and the Chinese architecture note [Storage & Recovery Boundaries](docs/design/bluekey%20layer%20design.md#26-存储与恢复边界).

## 2. Hardware-Level Protections (Recommended for Daily Use)

During testing and evaluation you can skip hardware protection so the board stays easy to re-flash and debug. **For daily use, chip-level hardware protections are strongly recommended** to bind the vault to the chip itself:

| Platform | Hardware Protection | What It Protects Against & Real-World Benefit |
| --- | --- | --- |
| **ESP32-S3** | **Hardware root key (eFuse HMAC)** | **Stops offline PIN brute-forcing on a PC**: Because the root key is sealed inside the chip and cannot be read out, dumping the flash does not let an attacker crack your PIN offline at high speed — guesses can only happen on the chip itself, subject to cooldown limits |
| **ESP32-S3** | **Secure Boot + Secure Download + JTAG disabled** | **Stops fake firmware and debug snooping**: The device only runs firmware signed by you. If someone gets hold of it, they cannot flash malicious firmware to steal secrets or attach a debugger to dump memory and bypass your PIN |
| **RP2350** | **Hardware root key (protected OTP page)** | **Stops offline PIN brute-forcing on a PC**: The root key stays sealed in a protected area inside the chip, so copying flash data does not allow fast offline guessing — attempts remain limited by the chip itself |
| **RP2350** | **Secure Boot + SWD disabled** | **Stops fake firmware and debug snooping**: Only firmware signed by you can run, blocking rogue firmware replacement and debugger access while still allowing legitimate signed updates |

> Flashing signed firmware and running routine tests **never** burn eFuse or OTP bits automatically. Permanent provisioning only runs when explicitly invoked via `tools/bluekey_protection.py --only apply`. See the [ESP32-S3 guide](docs/design/platforms/esp32-s3/README.md) and [RP2350 guide](docs/design/platforms/rp2350/bluekey-production-protection-design.md) (Chinese).

## 3. Everyday Tips & Reporting Issues

- **Keep a backup**: As with any hardware security key, keep a second key or offline recovery codes for your most important accounts so a lost or damaged board never locks you out.
- **If a device is lost**: Sign in with your backup method and remove the lost key from each account. There is no backdoor if you forget your main PIN — use your backups or the service's own recovery flow instead.
- **Reporting security issues**: BlueKey is a community-driven open-source project and has not undergone a formal third-party commercial audit. If you spot a security issue in the code or design, please report it via a repository issue or contact the maintainer privately.

Back to: [README](README.md)
