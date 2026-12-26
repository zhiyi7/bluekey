# Yubico 客户端兼容配置说明

[English](yubico-compatibility.md) · [简体中文](yubico-compatibility.zh-CN.md)

> **警告（仅限个人测试，禁止商业使用）**
>
> 本文档列出的 USB VID/PID、版本号和产品字符串归 Yubico AB 所有。**这些值仅限个人在本地隔离环境中进行互操作性测试使用，严禁用于任何商业产品、公开发布的固件或对外分发的硬件设备。** 如需公开发布或商业化，请使用自己合法申请的 USB VID/PID 或开源社区分配的测试 ID。

## 为什么需要单独配置

开源仓库默认使用 [protocol/usb-identity.json](../../protocol/usb-identity.json) 中的开源测试身份（`0x1209` / `SteadKey`），不在源码或默认固件中内置任何第三方厂商的 USB 描述符。

某些第三方客户端（如 Yubico Authenticator / `ykman`）会依据 USB VID/PID、PC/SC 读卡器名称和版本号推断设备能力。如果你希望在**个人测试设备**上验证这类客户端的互操作性，可以通过环境变量 `STEADKEY_USB_IDENTITY_CONFIG` 指向一个**不提交到仓库的私有 JSON 文件**。

## 个人测试配置示例

将该文件保存到仓库外部，例如 `~/.config/steadkey/usb-identity.json`：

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

## 构建与回归时使用

固件构建（ESP32-S3 / RP2350）和 Python 工具／回归脚本读取同一个环境变量：

```bash
export STEADKEY_USB_IDENTITY_CONFIG="$HOME/.config/steadkey/usb-identity.json"
```

也可以在 CMake 构建时显式传入：

```bash
-DSTEADKEY_USB_IDENTITY_CONFIG="$HOME/.config/steadkey/usb-identity.json"
```

未设置该环境变量时，所有固件与脚本一律使用仓库内的开源默认配置 `protocol/usb-identity.json`。

---

返回：[项目说明（中文）](../../README.zh-CN.md) · [安全说明（中文）](../../SECURITY.zh-CN.md)
