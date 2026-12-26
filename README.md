# SteadKey

[English](README.md) · [简体中文](README.zh-CN.md)

**An open-source hardware security key compatible with YubiKey 5C, designed for a daily experience close to the 5C.**

Turn a common development board into a pocket security key: plug it into USB for passkeys, U2F, one-time codes (TOTP), PIV / OpenPGP smart cards, and dual USB OTP slots — and on **Windows, connect directly over Bluetooth as a passkey**.

- **ESP32-S3 SuperMini (Recommended)**: Supports capacitive touch confirmation for an everyday feel close to YubiKey 5C, plus dual USB and Bluetooth (BLE) connectivity.
- **RP2350-Zero (Alternative)**: Already have one on hand? It works great as a dedicated USB security key with a data cable and the built-in button.

---

## Quick Try

Open the **[SteadKey Web Portal](https://steadkey-flasher.zhiyi-25c.workers.dev)** (Chrome / Edge or another Chromium-based browser recommended) to jump straight into either tool:

- **[Web Manager (Bluetooth / USB)](https://steadkey-flasher.zhiyi-25c.workers.dev/manage/)**: Press `BOOT` five times quickly to open the management window, then connect over Web Bluetooth (ESP32-S3) or WebHID USB (`SteadKey Management`, ESP32-S3 and RP2350-Zero) to manage passkeys, TOTP codes, logins, cards, secure notes, shortcuts (BLE), LED effects, PIN settings, and encrypted backups (bilingual EN / 中文).
- **[Web Flasher (USB)](https://steadkey-flasher.zhiyi-25c.workers.dev/flash/)**: Flash firmware directly from your browser without installing a build toolchain:

1. Pick your board and flash size: **ESP32-S3 SuperMini (4 MiB / 8 MiB)** or **RP2350-Zero (2 MiB / 4 MiB)**.
2. Put the board into download mode:
   - **ESP32-S3**: Hold `BOOT` → briefly press `RESET` → release `BOOT`, then select the device over Web Serial. Choose **Full Partition Flash (First Time)** for blank or non-SteadKey boards, or **App Firmware Only (Update & Keep Data)** when updating an existing SteadKey layout.
   - **RP2350-Zero**: Hold `BOOTSEL` while plugging in USB until the `RP2350` drive mounts, then write directly from the browser (or download the `.uf2` file and drag it onto the drive).
3. Follow the on-screen prompt to reset or reconnect once flashing finishes. Importing your own local `.bin` / `.uf2` firmware files is also supported.

> **Security Notice**: The web flasher offers both **community-signed** and **unsigned** builds:
> - **Community-signed**: Built automatically from this open-source repository by GitHub Actions, signed with dedicated community keys (public keys published in [`steadkey-web-flasher/keys/`](https://github.com/zhiyi7/steadkey-web-flasher/tree/main/keys)), and SHA-256 verified in the browser before flashing. This verifies build origin/integrity and supports Secure Boot / bootkey checks, though it still relies on trusting the CI pipeline and does not automatically enable hardware protection.
> - **Unsigned**: Strictly for testing on development boards without hardware protection enabled — do not store real credentials on them, as no security or authenticity guarantee is provided.
>
> The flasher never burns eFuse/OTP bits and automatically rejects devices with Secure Boot or Flash Encryption enabled. For zero third-party trust in daily use, build and sign your own firmware and enable hardware-backed protection (see [Getting Started](#getting-started)).

## Highlights

- **Broad protocol & algorithm support**:
  - **FIDO2 / WebAuthn** (`FIDO_2_0`, `FIDO_2_1`, and `FIDO_2_3` over USB): ES256 (`-7`), ESP256 (`-9`), EdDSA (`-8`), Ed25519 (`-19`), and ES384 (`-35`), with extensions `credProtect`, `hmac-secret`, `hmac-secret-mc` (and `credBlob`, `largeBlobKey`, `minPinLength` over USB).
  - **U2F (CTAP1)** and **OATH (TOTP)** over USB.
  - **PIV** (USB CCID): RSA-2048/3072/4096, P-256, P-384, Ed25519, and X25519, with key generation/import, signing/ECDH, attestation certificates, and configurable PIN/PUK retry limits.
  - **OpenPGP** (USB CCID): RSA-2048/3072/4096, P-256, P-384, P-521, Ed25519 (signing and authentication), and X25519 (decryption), with key generation/import, UIF touch policies, and KDF-DO derived PINs.
    - For ECDSA signing and authentication, P-384 accepts 48- or 64-byte digests and P-521 accepts only 64-byte digests. SHA-512 works with both curves. Both reject SHA-256.
  - **Dual USB OTP slots**: Static passwords and HMAC challenge-response with 6-byte access code protection.
- **YubiKey 5C-compatible daily experience**: Built around core YubiKey 5C / 5.8 protocols and workflows for a familiar day-to-day feel.
- **Yubico Authenticator / `ykman` management**: With the local setup from the [compatibility notes](docs/design/yubico-compatibility.md), you can manage TOTP, smart cards, and app toggles directly from familiar third-party tools (unaffiliated with Yubico; personal testing only).
- **Touch confirmation (ESP32-S3)**: Tap a touch electrode to confirm requests smoothly, just like a YubiKey 5C. The built-in `BOOT` button also works without soldering.
- **Direct Bluetooth passkeys on Windows**: Pair over BLE on Windows to use passkeys wirelessly without cables.
- **Per-record encryption**: Sensitive records use **AES-256-GCM** authenticated encryption. For records protected by the main PIN, SteadKey derives the encryption key from the PIN and the device root key.
- **Hardware-backed protection recommended for daily use**: During testing and evaluation you can skip hardware protection so it stays easy to re-flash and debug; for everyday use, **enable Secure Boot**, **eFuse HMAC (ESP32-S3)** or a **protected OTP page (RP2350)** as the hardware root key, and disable debug interfaces.
- **Fully open and inspectable**: Firmware, protocol specs, and regression suites are open source. SteadKey encrypts and stores credentials on the device, requires no cloud account or third-party cloud service, and supports optional encrypted local backups.

## Platform & Connectivity

| Platform | Passkey Connection | Notes |
| --- | --- | --- |
| **Windows** | **Bluetooth (BLE) direct** & USB | Pair over Bluetooth directly as a passkey, or plug in via USB |
| **macOS** | **USB only** | Bluetooth is not supported on macOS; plug in over USB for passkeys, TOTP, and smart cards |
| **Linux / Others** | USB (BLE depends on OS FIDO support) | Standard USB FIDO2 / U2F / CCID interfaces |

## Feature Comparison with YubiKey 5C

| Feature | YubiKey 5C | ESP32-S3 SuperMini (Recommended) | RP2350-Zero (Alternative) |
| --- | --- | --- | --- |
| FIDO2 / WebAuthn passkeys | USB | USB & Bluetooth (BLE direct on Windows) | USB |
| U2F second-factor auth | USB | USB | USB |
| OATH one-time codes (TOTP) | USB | USB | USB |
| PIV & OpenPGP smart cards | USB CCID | USB CCID | USB CCID |
| Dual USB OTP slots | Static password & challenge-response | Static password & HMAC challenge-response | Static password & HMAC challenge-response |
| Web management | N/A (desktop / CLI tools) | Bluetooth (Web Bluetooth) & USB (WebHID) | USB (WebHID) |
| Touch confirmation | Built-in metal contact | Touch electrode supported (or `BOOT` button) | Built-in `BOOT` button |
| NFC | No | No | No |
| Hardware root & boot lock | Dedicated secure element | Recommended: eFuse HMAC + Secure Boot + JTAG disable | Recommended: OTP page + Secure Boot + SWD disable |
| Open source & auditable | Proprietary | Open source (Apache-2.0) | Open source (Apache-2.0) |

> The repository defaults to an open-source test identity in [protocol/usb-identity.json](protocol/usb-identity.json). For local interoperability testing with third-party tools such as Yubico Authenticator or `ykman`, see the [Yubico compatibility notes](docs/design/yubico-compatibility.md).

## Security Highlights

- **Per-record encryption**: Each sensitive record is stored in LittleFS with **AES-256-GCM** (unique random nonce + authentication tag). For records protected by the main PIN, SteadKey derives the encryption key from the PIN and the device root key using PBKDF2-HMAC-SHA-256. OATH, smart cards and other applications use their own access controls and key protection mechanisms.
- **Brute-force cooldown**: Repeated incorrect PIN attempts cause **longer and longer wait times** that persist even after unplugging or rebooting.
- **Application isolation**: OATH supports an independent password, and sensitive operations require physical user presence confirmation.
- **Chip-level hardening recommended**: Skip hardware protection only while testing and evaluating; for daily use, enable Secure Boot, eFuse HMAC / protected OTP pages, and disable debug interfaces.

See [Security Architecture & Data Protection](SECURITY.md) for full details.

## Hardware Options

| Board | Notes |
| --- | --- |
| **Recommended: [NoLogo ESP32-S3 SuperMini](docs/design/platforms/esp32-s3/README.md)** | Touch support, dual USB & BLE, 4 MiB (default) or 8 MiB flash, `BOOT` on GPIO0, status LED on GPIO48 |
| **Alternative: [Waveshare RP2350-Zero](docs/design/platforms/rp2350/steadkey-production-protection-design.md)** | Great if you already own one for USB-only use; 2 or 4 MiB external flash (prefer revision A4 for physical protection) |

**No soldering is required to start** — both boards confirm requests with the built-in `BOOT` button. Adding a simple touch electrode on the ESP32-S3 (GPIO7 by default) gives a tap-to-confirm experience close to YubiKey 5C. Just bring a USB data cable.

## Getting Started

### 1. Build, Sign & Flash

1. Follow the [first build guide](docs/design/platforms/firmware-build.md#首次构建) to set up the toolchain, build the firmware, and sign/verify with your own key (S3 builds require the public key, while host tests require no keys).
2. Flash and boot following the [ESP32-S3 guide](docs/design/platforms/esp32-s3/README.md) or [RP2350 guide](docs/design/platforms/rp2350/steadkey-production-protection-design.md). **No permanent eFuse/OTP bits need to be burned** for everyday testing — you can re-flash and upgrade freely.
3. Register a passkey on any site and enjoy a YubiKey 5C-like sign-in flow (on Windows, you can also pair the ESP32-S3 directly over Bluetooth as a passkey).

### 2. Run Host Regression Tests

```sh
python3 tools/steadkey_regression.py
```

Runs five default host-side suites (layer boundaries, protocol bindings, Python, web, and host C). Hardware test entry points are listed in the [documentation index](docs/README.md#s3-双栈回归入口).

---

[Documentation](docs/README.md) · [Architecture](docs/design/steadkey%20layer%20design.md) · [Security](SECURITY.md) · [Contributing](AGENTS.md)

SteadKey's own code is licensed under the [Apache License 2.0](LICENSE); third-party components retain their respective licenses. SteadKey is an independent open-source project and is not affiliated with, endorsed by, or sponsored by Yubico AB or other vendors. All trademarks belong to their respective owners and are used solely to describe interoperability and feature goals. The project has not yet undergone a formal third-party security audit; keep a backup security key or offline recovery codes for critical accounts.
