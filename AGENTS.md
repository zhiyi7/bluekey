# SteadKey Contribution & Agent Conventions

SteadKey is a hardware security key and password manager targeting **YubiKey 5C / 5.8 compatibility** on **ESP32-S3** (recommended, with touch support) and **RP2350** boards.

- **USB**: Standard security key workflows including FIDO2 / WebAuthn passkeys, U2F, OATH TOTP codes, PIV, OpenPGP, and dual USB OTP slots, compatible Yubico Authenticator / `ykman` management capabilities depending on enabled applications and hardware tests, plus five-press USB Web Management (WebHID, temporarily re-enumerating as `SteadKey Management`, `0x1209:0x0004`) for vault records and encrypted backup/restore.
- **Bluetooth (BLE)**: Direct BLE FIDO2 passkey authentication on **Windows** (macOS uses USB only), plus the optional SteadKey web management interface over Web Bluetooth (sharing the same private protocol as USB Web Management). Private management features are not exposed through Yubico clients.
- **Dual-stack boards**: Share a single business implementation across USB and BLE rather than duplicating logic per transport or client. See [firmware layer design](docs/design/steadkey%20layer%20design.md).

## Documentation Entry Points

Start at the [documentation index](docs/README.md) for current architecture notes, board manuals, and regression guides. Script ownership is documented in [tools/README.md](tools/README.md). Do not duplicate pinouts, partition layouts, or board-specific implementation details in this file.

## Build, Signing, and Installation

- **Firmware**: Select the board, flash capacity, and profile according to [firmware-build.md](docs/design/platforms/firmware-build.md). Daily devices run verified, silent `production` builds; use `development` when logs are needed; keep test fixtures in isolated build directories. Never flash unsigned images or test fixtures to daily hardware.
- **Web deployment**: After changing web pages or static runtime assets, publish to the static hosting target according to [Web deployment notes](docs/design/steadkey-client-operations.md#web-管理页部署) and verify HTTP status and MIME types. Firmware-only changes do not trigger web deployment.

## Implementation & Verification

- Follow [project invariants](docs/design/invariant.md) and confirmed requirements. If a conflict arises, explain the impact and wait for confirmation; never alter invariants or test expectations to mask an implementation issue.
- Define expected behavior first and reuse existing regression suites. Default host-only regression: `python3 tools/steadkey_regression.py`. Follow the [layer design](docs/design/steadkey%20layer%20design.md) when modifying code; verify conditional builds, SDK callbacks, linker entry points, and test hooks when removing code. Keep observability instrumentation out of production builds.
- When implementing or changing behavior covered by regression scripts, add or update the corresponding host and real-board regression cases together in the same change. Do not omit or defer real-board test coverage merely because hardware is unavailable. If a regression case genuinely does not apply to one layer, state why. Writing real-board regression cases does not authorize running them; execution remains subject to the hardware gates below.
- See the [regression index](docs/README.md#s3-双栈回归入口) for hardware and client entry points. Keep host, real USB/BLE, and real client results distinct — never substitute one for another. Neither default nor `--all` runs may clear pairings, wipe vaults, fill capacity, run note-count stress tests, or loop benchmarks; those run only when explicitly selected on an approved isolated board.
- Hardware tests preserve the vault, device pairings, client registrations, and browser permissions by default. Only clean explicitly approved targets and scopes; never reset the computer's entire Bluetooth pairing list. Use test credentials PIN `1111` and password `111111a` when creating new test items — never real credentials.

## Real-Hardware Gates for Irreversible Changes

- Device and protection pipelines have no default steps, and default regressions never touch physical hardware. Permanent provisioning on either board requires explicit `apply`, protection items, and target serial number. Flashing, entering ROM mode, rebooting, state-changing regressions, and provisioning each require explicit steps, target parameters, and prior approval.
- Treat flashing, allowing an image to boot, and permanent provisioning as separate approvals. Any permanent eFuse/OTP write requires explicit approval confirming the target board, exact bits, and target values; flashing firmware never authorizes burning permanent bits.
- Before first booting an image that touches permanent bits, audit the full boot chain (ROM, second-stage bootloader, pre-`app_main` SDK init, first boot, and normal reboot) on an approved isolated board using virtual eFuses or simulated writes to verify no unauthorized burn occurs. Verify ESP32 Secure Download and Secure Boot separately. Never probe first-boot behavior on daily hardware. During testing, automatic reset may be triggered when conditions allow without asking the user to press RESET manually; otherwise ask the user to release BOOT and briefly press RESET, then run a read-only startup check after confirmation.
- Save readable security status and key-slot purposes before flashing. Leave the board in ROM after flashing to verify signatures, layout, and bootable images; boot normally and re-check readable state only after approval. Stop immediately on any unexpected change or unverified gate. See the board manuals for exact flashing procedures and readback limitations.
