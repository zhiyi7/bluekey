# SteadKey Security Architecture & Data Protection

[English](SECURITY.md) · [简体中文](SECURITY.zh-CN.md)

SteadKey is built around transparency and defense in depth, combining modern authenticated encryption, PIN-bound key derivation, and optional chip-level hardware protections so you can keep your everyday security key firmly under your own control.

## 1. PIN Protection and Per-Record Authenticated Encryption

Both ESP32-S3 and RP2350 store the vault on LittleFS and encrypt **each record individually**:

- **Scope of the main PIN**: For records protected by the main PIN, SteadKey derives the encryption key from the PIN and the device root key using PBKDF2-HMAC-SHA-256. OATH, smart cards and other applications use their own access controls and key protection mechanisms.
- **One file per record — one bad record won't break the whole vault**: Each record is stored in its own encrypted file with built-in integrity checks (**AES-256-GCM**, fresh 12-byte random nonce and 16-byte authentication tag on every write). If a single file is ever damaged or tampered with, only that entry is rejected — **it will not corrupt the rest of your records or wipe your vault**.
- **Brute-force cooldown**: Repeated incorrect PIN attempts lead to **longer and longer wait times** that stay in effect even after unplugging or rebooting, preventing fast guessing.
- **Application isolation**: OATH time-based codes support their own independent password (and still use a device-root-derived key when unset). Sensitive key operations and authentication requests require physical button confirmation.

See the implementation in [root_service.c](firmware/main/root_key/root_service.c), [record_crypto.c](firmware/main/record/record_crypto.c), and the Chinese architecture note [Storage & Recovery Boundaries](docs/design/steadkey%20layer%20design.md#26-存储与恢复边界).

## 2. Hardware-Level Protections (Recommended for Daily Use)

During testing and evaluation you can skip hardware protection so the board stays easy to re-flash and debug. **For daily use, chip-level hardware protections are strongly recommended** to bind the vault to the chip itself:

| Platform | Hardware Protection | What It Protects Against & Real-World Benefit |
| --- | --- | --- |
| **ESP32-S3** | **Hardware root key (eFuse HMAC)** | **Stops offline PIN brute-forcing on a PC**: Because the root key is sealed inside the chip and cannot be read out, dumping the flash does not let an attacker crack your PIN offline at high speed — guesses can only happen on the chip itself, subject to cooldown limits |
| **ESP32-S3** | **Secure Boot + Secure Download + JTAG disabled** | **Stops fake firmware and debug snooping**: The device only runs firmware signed by you. If someone gets hold of it, they cannot flash malicious firmware to steal secrets or attach a debugger to dump memory and bypass your PIN |
| **RP2350** | **Hardware root key (protected OTP page)** | **Stops offline PIN brute-forcing on a PC**: The root key stays sealed in a protected area inside the chip, so copying flash data does not allow fast offline guessing — attempts remain limited by the chip itself |
| **RP2350** | **Secure Boot + SWD disabled** | **Stops fake firmware and debug snooping**: Only firmware signed by you can run, blocking rogue firmware replacement and debugger access while still allowing legitimate signed updates |

> Flashing signed firmware and running routine tests **never** burn eFuse or OTP bits automatically. Permanent provisioning only runs when explicitly invoked via `tools/steadkey_protection.py --only apply`. See the [ESP32-S3 guide](docs/design/platforms/esp32-s3/README.md) and [RP2350 guide](docs/design/platforms/rp2350/steadkey-production-protection-design.md) (Chinese).

## 3. Security Boundaries of Open-Source Firmware on ESP32-S3 and RP2350

Neither ESP32-S3 nor RP2350 is a dedicated Secure Element (SE), and SteadKey firmware is fully open source. **Without hardware protections enabled, these boards are not suitable for protecting important accounts; with the recommended hardware protections enabled, they defend effectively against most remote attacks and everyday physical theft.** The subsections below outline the software protections, unprotected risks, platform-specific hardware mechanisms, and practical attack costs.

### 3.1 How Firmware Design Prevents Direct Decryption and Remote Bypass

1. **Stored files alone cannot be decrypted**
   Each record is encrypted individually with AES-256-GCM, and the decryption key is never derived from the PIN alone. Key derivation binds three inputs together:
   - The user PIN
   - The chip's unique factory identifier (ESP32-S3 factory MAC; low 6 bytes of RP2350 Chip ID)
   - The device root key

   These inputs are first passed through an HMAC keyed by the device root key, then through 1,000 iterations of PBKDF2-HMAC-SHA-256 to derive separate data and PIN-verification keys. As long as the device root key cannot be extracted, dumping the encrypted files from external Flash yields no usable plaintext. With hardware protections enabled, the only direct weakness in this path is a **weak PIN**.

2. **Physical confirmation cannot be bypassed over the network**
   Physical presence in SteadKey is not a flag reported by the host client. In the authorization layer, sensitive operations (signing, unlocking management, resets, backup export, etc.) pause until the onboard physical button or capacitive touch peripheral generates a real hardware event matching the operation type, transport source, and timeout window. Only then does the firmware proceed to decryption or signing. Production builds remove any client-side simulation hooks. Consequently, even a compromised host or phishing site cannot bypass confirmation over USB or BLE.

3. **Private keys are not exposed through protocol paths**
   - Non-resident FIDO2 credentials, U2F, PIV, OpenPGP, and USB OTP slots provide no private-key export interface; cryptographic operations run inside the chip and only outputs are returned.
   - Resident passkeys are likewise never returned in plaintext during authentication or management. The only path that allows them to leave the device is an explicit **encrypted `.steadkey` backup**, which requires an unlocked management session (verified main PIN), an independent backup password of at least 12 characters, and physical button confirmation. The archive is encrypted in authenticated chunks and excludes non-resident credentials, U2F, PIV, OpenPGP, USB OTP slots, the PIN, and the device root key.

### 3.2 Unprotected Mode (Software Root)

During development or evaluation without hardware protections enabled, the board uses a **software root key**, introducing two clear risks:

- **Offline PIN brute-forcing**: The software root key resides in external Flash alongside the encrypted records. Anyone with physical access can dump Flash via the download interface or a programmer and enumerate PINs offline at high speed, **bypassing on-chip cooldowns** (30 seconds after 3 failed attempts, 3 minutes after 10). Because PBKDF2 uses 1,000 iterations to fit microcontroller performance, short numeric PINs can be recovered quickly once the software root is extracted.
- **Unauthorized firmware or debugger access**: Without Secure Boot and debug locks, a physical attacker can flash modified firmware or attach a debugger to inspect RAM and bypass access controls.

> **Unprotected software-root mode is intended only for development, testing, and evaluation — not for high-value everyday accounts.**

### 3.3 Hardware Protections and Attack Requirements by Platform

Enabling hardware protections eliminates simple Flash-dump offline attacks and forces an attacker against chip-level boundaries. Because the two chips differ in hardware architecture, their mechanisms are listed separately.

#### Hardware Root Key (Prevents Offline PIN Brute-Forcing)

- **ESP32-S3: eFuse `HMAC_UP`**
  - **Mechanism**: A 256-bit random root key is written into one-time eFuse slot `KEY0`, locked to purpose `HMAC_UP`, with read protection (`RD_DIS`), write protection (`WR_DIS`), and purpose lock enabled.
  - **Protection**: The root key is exclusively accessible to the hardware HMAC peripheral; neither the CPU nor firmware can read its raw bytes. Firmware supplies input bytes and receives only the HMAC digest. Even if external Flash is dumped or RAM is compromised, the root key itself is not exposed. PIN guesses must run on the original chip under persistent cooldown limits (3 minutes per attempt after 10 failures — at most 20 attempts per hour — surviving power cycles and reboots).
  - **Attack requirements**: Standard software, USB, and debug methods cannot retrieve the key. Extracting `HMAC_UP` material requires lab-grade physical attacks such as decapping, microprobing/optical analysis, power or EM side-channel analysis (SCA), or voltage/laser fault injection (FI).

- **RP2350: Protected Internal OTP Page**
  - **Mechanism**: RP2350 has no unreadable hardware HMAC peripheral equivalent to ESP32-S3 `HMAC_UP`. SteadKey stores the 32-byte random root in internal **OTP Page 48** (avoiding Pages 62/63 due to the E15 erratum on A2 silicon) and locks access to `LOCK_BL = INACCESSIBLE`, `LOCK_NS = INACCESSIBLE`, and `LOCK_S = READ_ONLY`.
  - **Protection**: External Flash holds no root key, so dumping Flash does not permit offline brute-forcing. At runtime, only signature-verified Secure-state firmware reads the OTP root briefly into SRAM to compute HMAC-SHA256 and clears the buffer immediately afterward (`mbedtls_platform_zeroize`).
  - **Difference vs. ESP32-S3 and attack requirements**: Because the root briefly resides in SRAM during computation, RP2350 relies more heavily on Secure Boot and disabled SWD to close the execution environment. **RP2350 A4 silicon** is recommended for resistance against physical extraction (fixing A2 BootROM and fault-injection errata E10/E15/E20/E21), alongside `GLITCH_DETECTOR_ENABLE`. Compromising it requires defeating BootROM verification and glitch detection, or conducting lab-grade decapping, probing, fault injection, or side-channel attacks.

#### Secure Boot and Debug/Download Locks (Prevents Rogue Firmware and Debug Access)

- **ESP32-S3: Secure Boot V2 + JTAG Disabled + Secure Download**
  - **Protection**: Secure Boot V2 executes only firmware matching the public-key digest (`SECURE_BOOT_DIGEST0`) locked in `KEY1`. Disabling pad and USB JTAG (`DIS_PAD_JTAG=1`, `DIS_USB_JTAG=1`) prevents debuggers from reading memory or altering control flow. `secure-download` restricts the ROM download interface so it cannot be used to modify eFuses or inspect internal state. Updates signed by the matching private key continue to work normally.
  - **Requirements to install rogue firmware**: The attacker must obtain the signing private key (your own key when self-signing, in which case even community-signed builds are rejected; or the community signing key if using community-signed firmware), bypass ROM signature verification via fault injection, or exploit a BootROM vulnerability.

- **RP2350: Secure Boot + SWD Disabled + SRAM/EXEC2 Boot Paths Blocked**
  - **Protection**: The `secp256k1` public-key SHA-256 is written to read-only `BOOTKEY0` with `BOOTKEY1..3` invalidated. `CRIT1` enables `SECURE_BOOT_ENABLE` (also disabling RISC-V) and `GLITCH_DETECTOR_ENABLE`, and disables SWD (`DEBUG_DISABLE` / `SECURE_DEBUG_DISABLE`). `BOOT_FLAGS0` disables SRAM-window boot, XIP bypass, UART BOOTSEL, and `BOOTSEL_EXEC2`. USB BOOTSEL remains enabled for updates, but executes only properly signed images.
  - **Requirements to install rogue firmware**: The attacker likewise needs the matching signing private key (personal or community, depending on signing setup), or a fault-injection attack/BootROM exploit that defeats signature verification.

> **Note**: Do not retain debug interfaces on daily-use devices (avoid `--keep-jtag` on ESP32-S3 or `--keep-swd` on RP2350), as they leave an extra path for anyone with physical access.

#### Optional Hardware Flash Encryption

- **ESP32-S3: Transparent hardware Flash encryption (not enabled by default)**
  - **Protection**: Hardware transparently encrypts the entire external SPI Flash, including firmware code, partition tables, and filesystem structures. Reading the Flash chip directly yields neither plaintext code layout nor unencrypted metadata, and hinders silent tampering.
  - **Why disabled by default**: Sensitive SteadKey records are already encrypted individually with AES-256-GCM. The default provisioning flow (`tools/steadkey_protection.py`) leaves Flash Encryption off to reduce maintenance complexity and bricking risk; it remains an optional hardening layer on ESP32-S3 when anti-analysis protection is needed.
  - **Attack requirements**: Direct Flash reads provide no useful plaintext. Defeating Flash Encryption requires recovering the eFuse-locked encryption key via lab-grade side-channel, fault-injection, or BootROM-level attacks.

- **RP2350: No equivalent transparent external Flash encryption**
  - RP2350 reads external QSPI Flash in plaintext via XIP, so direct external Flash reads expose the open-source firmware binary as well as LittleFS directory structures and non-secret metadata.
  - **Impact on secrets**: User credentials, private keys, and settings are encrypted individually with **AES-256-GCM** before storage, bound to the hardware root in internal OTP Page 48 (plus the main PIN or OATH password where applicable). Dumping external Flash still cannot decrypt any record, keeping the attack target on internal OTP and the signed execution environment.

### 3.4 Relative Security: Physical Access and Cost-Benefit

Security should be evaluated against realistic prerequisites and attack cost relative to asset value:

- **Physical access is required**: Unlike remote eavesdropping, credential stuffing, phishing, or malware, attacking a hardware-protected SteadKey requires obtaining the physical device first.
- **Disproportionate cost**: With the hardware root, Secure Boot, and debug/download locks enabled, a finder cannot brute-force the PIN offline, install modified firmware, or attach a debugger. Advancing further requires decapping, microprobing, laser/voltage fault injection, and side-channel lab resources whose cost greatly exceeds that of typical personal accounts.
- **Cryptographic brute-force barrier even if hardware fails**:
  - Directly brute-forcing an **AES-256** key (`2²⁵⁶ ≈ 1.16 × 10⁷⁷` possibilities) is completely infeasible with current or foreseeable computing power.
  - Once an attacker has extracted the hardware root key, the realistic target is the user's PIN/password derived through HMAC and 1,000 iterations of PBKDF2-HMAC-SHA-256. For a **truly random** 12-character alphanumeric password (`a–z`, `A–Z`, `0–9`; `62¹² ≈ 3.23 × 10²¹` combinations, ~71.4 bits of entropy), using the published Hashcat `-m 10900` (999-iteration PBKDF2-HMAC-SHA-256) benchmark of ~8.87 MH/s on a single RTX 4090: full exhaustion takes roughly **11.5 million years** on one card (**5.8 million years** on average), and even a **10,000-GPU** cluster of that class requires roughly **1,153 years** (**577 years** on average). (These figures reflect average/exhaustive search against a uniformly random password; dictionary words, predictable patterns, or short numeric PINs reduce the time dramatically.)
- **The weakest link is often outside the hardware**: In a physical theft such as a home burglary, printed **recovery codes or backup sheets** stored alongside the hardware key are typically the far more direct path to account takeover — they grant immediate access without bypassing any chip protection or cryptography.
- **Difference from dedicated Secure Elements (SEs)**: Certified commercial SEs (e.g., CC EAL-rated chips) typically add physical shielding, dedicated anti-side-channel circuitry, and active tamper detection or zeroization, making them better suited to core banking, enterprise infrastructure, or very high-value custody. ESP32-S3 and RP2350 target open-source transparency and lower cost while still covering the vast majority of remote threats and everyday physical theft once hardware protections are enabled.
- **Three practical factors that dominate daily security**:
  1. Enabling hardware protections on daily-use devices (avoiding long-term software-root usage for important accounts);
  2. Choosing a sufficiently strong PIN (with hardware binding and cooldowns active, a weak PIN remains the primary exposure);
  3. Keeping a backup key or offline recovery codes **stored separately** from the hardware key, and revoking a lost device from each service promptly.

## 4. Everyday Tips & Reporting Issues

- **Keep a backup**: As with any hardware security key, keep a second key or offline recovery codes for your most important accounts so a lost or damaged board never locks you out.
- **If a device is lost**: Sign in with your backup method and remove the lost key from each account. There is no backdoor if you forget your main PIN — use your backups or the service's own recovery flow instead.
- **Reporting security issues**: SteadKey is a community-driven open-source project and has not undergone a formal third-party commercial audit. If you spot a security issue in the code or design, please report it via a repository issue or contact the maintainer privately.

Back to: [README](README.md)
