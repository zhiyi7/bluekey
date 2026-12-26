# Yubico Client Compatibility Configuration

[English](yubico-compatibility.md) · [简体中文](yubico-compatibility.zh-CN.md)

> **Warning (Personal Testing Only — Commercial Use Prohibited)**
>
> The USB VID/PID, version number, and product strings listed below belong to Yubico AB. **These values are strictly for personal interoperability testing in an isolated local environment and must not be used in any commercial product, publicly released firmware, or distributed hardware.** For public releases or commercial products, use your own legally assigned USB VID/PID or an open-source testing ID.

## Why a Separate Configuration Is Required

The open-source repository defaults to the test identity in [protocol/usb-identity.json](../../protocol/usb-identity.json) (`0x1209` / `SteadKey`) and does not embed any third-party vendor USB identifiers in source code or default firmware builds.

Certain third-party clients (such as Yubico Authenticator / `ykman`) infer device capabilities from USB VID/PID, PC/SC reader names, and firmware version fields. To test interoperability with these clients on your **personal test board**, point the `STEADKEY_USB_IDENTITY_CONFIG` environment variable to a **private JSON file kept outside the repository**.

## Personal Testing Example

Save this file outside the repository, for example at `~/.config/steadkey/usb-identity.json`:

```json
{
  "vid": "0x1050",
  "pid_fido": "0x0402",
  "pid_fido_ccid": "0x0406",
  "pid_otp_fido_ccid": "0x0407",
  "bcd_device": "0x0580",
  "manufacturer": "Yubico",
  "product_fido": "SteadKey FIDO Security Key",
  "product_fido_ccid": "YubiKey FIDO+CCID",
  "product_otp_fido_ccid": "YubiKey OTP+FIDO+CCID",
  "ccid_fixture_name": "SteadKey CCID Fixture"
}
```

## Using It for Builds and Regression Tests

Both firmware builds (ESP32-S3 / RP2350) and Python tools/regression scripts read the same environment variable:

```bash
export STEADKEY_USB_IDENTITY_CONFIG="$HOME/.config/steadkey/usb-identity.json"
```

You can also pass it explicitly to CMake:

```bash
-DSTEADKEY_USB_IDENTITY_CONFIG="$HOME/.config/steadkey/usb-identity.json"
```

When this variable is unset, all firmware builds and scripts fall back to the repository's default open-source configuration in `protocol/usb-identity.json`.

---

Back to: [README](../../README.md) · [Security](../../SECURITY.md)
