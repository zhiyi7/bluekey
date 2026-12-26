# SteadKey

[English](README.md) · [简体中文](README.zh-CN.md)

**兼容 YubiKey 5C 的开源硬件安全密钥，日常使用体验接近 YubiKey 5C。**

把一块常见的开发板变成你的随身安全密钥：插上 USB 即可使用通行密钥（Passkey）、U2F、动态验证码（TOTP）、PIV / OpenPGP 智能卡与双 USB OTP 槽；在 **Windows 上还可以直接连接蓝牙当 Passkey 用**。

- **优先推荐 ESP32-S3 SuperMini**：原生支持电容触摸确认，手感与日常体验最接近 YubiKey 5C，同时提供 USB 与蓝牙（BLE）双栈能力。
- **手头有 RP2350-Zero 也可以直接用**：同样支持完整的 USB 安全密钥功能，一根 USB 数据线 + 板载按键即可开始。

---

## 快速体验

打开 **[SteadKey 在线入口](https://steadkey-flasher.zhiyi-25c.workers.dev)**（建议使用 Chrome / Edge 等 Chromium 浏览器），可直接进入以下两个网页工具：

- **[网页管理（蓝牙 / USB）](https://steadkey-flasher.zhiyi-25c.workers.dev/manage/)**：快速五击 `BOOT` 打开管理窗口，通过 Web Bluetooth（ESP32-S3）或 WebHID USB（`SteadKey Management`，支持 ESP32-S3 与 RP2350-Zero）连接，管理通行密钥、TOTP 验证码、登录信息、支付卡、安全笔记、快捷输入（蓝牙）、灯效、PIN 设置与加密备份（支持中英双语）。
- **[在线网页刷机工具（USB）](https://steadkey-flasher.zhiyi-25c.workers.dev/flash/)**：无需安装工具链即可在浏览器内刷入固件：

1. 选择开发板与 Flash 容量：**ESP32-S3 SuperMini（4 MiB / 8 MiB）** 或 **RP2350-Zero（2 MiB / 4 MiB）**。
2. 将开发板进入下载模式：
   - **ESP32-S3**：按住 `BOOT` → 短按 `RESET` → 松开 `BOOT`，通过 Web Serial 选择设备。全新板或从其他固件迁入时选「**首次全分区刷写**」，已有对应 SteadKey 分区布局、只想升级固件并保留数据时选「**仅刷应用固件**」。
   - **RP2350-Zero**：按住 `BOOTSEL` 插入 USB，出现 `RP2350` 盘符后直接在网页选择盘符写入（或下载 `.uf2` 文件手动拖入）。
3. 刷写完成后按页面提示复位或重新连接即可体验；也支持「本地导入」自编译的 `.bin` / `.uf2` 镜像文件。

> **安全提醒**：在线刷机工具现提供**社区签名版**与**无签名测试版**两种公开构建：
> - **社区签名版**：由 GitHub Actions 从本开源仓库自动编译，使用独立社区密钥对签名（公钥公开在 [`steadkey-web-flasher/keys/`](https://github.com/zhiyi7/steadkey-web-flasher/tree/main/keys)），浏览器在刷写前会校验 SHA-256。可用于核验来源与完整性，并兼容 Secure Boot / bootkey 验证；但仍需信任 CI 构建链路，且不会自动开启硬件级保护。
> - **无签名测试版**：仅限在未开启硬件保护的开发板上体验和测试，**不提供任何安全性或来源真实性保证**，切勿存放真实凭据。
>
> 工具不会烧写任何 eFuse / OTP 永久安全位，并会自动拒绝已启用 Secure Boot 或 Flash Encryption 的设备。若希望零第三方信任用于正式日用，请自行编译、签名并开启硬件级保护（见下方[快速开始](#快速开始)）。

## 核心亮点

- **协议与算法支持全面**：
  - **FIDO2 / WebAuthn**（`FIDO_2_0`、`FIDO_2_1`，USB 支持至 `FIDO_2_3`）：ES256（`-7`）、ESP256（`-9`）、EdDSA（`-8`）、Ed25519（`-19`）、ES384（`-35`），支持 `credProtect`、`hmac-secret`、`hmac-secret-mc` 扩展（USB 另支持 `credBlob`、`largeBlobKey`、`minPinLength`）。
  - **U2F（CTAP1）** 与 **OATH（TOTP）**（USB）。
  - **PIV** 智能卡（USB CCID）：支持 RSA-2048/3072/4096、P-256、P-384、Ed25519、X25519，支持密钥生成与导入、签名与 ECDH、证书证明及可配置 PIN/PUK 重试次数。
  - **OpenPGP** 智能卡（USB CCID）：支持 RSA-2048/3072/4096、P-256、P-384、P-521、Ed25519（签名、认证）和 X25519（解密），支持密钥生成与导入、UIF 触摸策略与 KDF-DO 派生 PIN。
    - ECDSA 签名和认证时，P-384 接受 48 或 64 字节摘要，P-521 仅接受 64 字节摘要。两条曲线都可使用 SHA-512，均拒绝 SHA-256。
  - **双 USB OTP 槽**：静态密码与 HMAC 挑战响应，支持 6 字节访问码保护。
- **兼容 YubiKey 5C，体验自然接近**：围绕 YubiKey 5C / 5.8 的常用协议与操作流程设计，日常登录与管理顺手自然。
- **支持 Yubico Authenticator / `ykman` 管理**：按[兼容配置说明](docs/design/yubico-compatibility.zh-CN.md)完成本地配置后，可直接使用常见的第三方客户端管理验证码、智能卡与应用开关（与 Yubico 无关联，仅限个人互操作测试）。
- **支持触摸确认（ESP32-S3）**：轻触电极即可完成物理确认，日常登录与 YubiKey 5C 同样顺手；未接电极时也可直接使用板载 `BOOT` 键。
- **Windows 蓝牙直连 Passkey**：在 Windows 上可直接通过 BLE 配对使用通行密钥，摆脱线缆束缚。
- **逐条加密**：敏感记录采用 **AES-256-GCM** 逐条认证加密。需要主 PIN 保护的记录，其加密密钥由 PIN 与设备根密钥共同派生。
- **正式使用推荐开启硬件级防护**：仅在测试和试用阶段不烧写永久保护位；正式日用时**推荐开启** **Secure Boot**、**eFuse HMAC（ESP32-S3）** 或 **受保护 OTP 页（RP2350）** 作为硬件根密钥，并关闭调试接口。
- **完全开源、透明可控**：固件、协议定义与回归测试全部开源。无需云端账号，凭据由设备本地加密存储，不依赖第三方云服务，可按需进行本地加密备份。

## 平台与连接方式

| 平台 | 通行密钥（Passkey）连接 | 说明 |
| --- | --- | --- |
| **Windows** | **支持蓝牙（BLE）直连**，也支持 USB | 可直接配对蓝牙当 Passkey 使用，也支持有线 USB |
| **macOS** | **仅支持 USB 连线** | macOS 当前不支持蓝牙连接，插上 USB 即可稳定使用通行密钥、验证码与智能卡功能 |
| **Linux / 其他** | USB（蓝牙视系统 BLE FIDO 支持而定） | 标准 USB FIDO2 / U2F / CCID 接口 |

## 与 YubiKey 5C 功能对比

| 功能 | YubiKey 5C | ESP32-S3 SuperMini（推荐） | RP2350-Zero（备选） |
| --- | --- | --- | --- |
| FIDO2 / WebAuthn 通行密钥 | USB | USB、蓝牙（BLE，Windows 直连） | USB |
| U2F 二次验证 | USB | USB | USB |
| OATH 动态验证码（TOTP） | USB | USB | USB |
| PIV、OpenPGP 智能卡 | USB CCID | USB CCID | USB CCID |
| 双 USB OTP 槽 | 静态密码、挑战响应 | 静态密码、HMAC 挑战响应 | 静态密码、HMAC 挑战响应 |
| 网页管理 | 无（桌面 / 命令行工具） | 蓝牙（Web Bluetooth）、USB（WebHID） | USB（WebHID） |
| 触摸确认 | 内置金属触点 | 支持（外接触摸电极，也可使用 `BOOT` 键） | 板载 `BOOT` 键 |
| NFC | 无 | 无 | 无 |
| 硬件根密钥与启动保护 | 专用安全芯片 | 推荐开启：eFuse HMAC + Secure Boot + 禁用 JTAG | 推荐开启：OTP 受保护页 + Secure Boot + 禁用 SWD |
| 开源与可审计 | 闭源 | 开源（Apache-2.0） | 开源（Apache-2.0） |

> 仓库默认使用 [protocol/usb-identity.json](protocol/usb-identity.json) 中的开源测试身份；如需与 Yubico Authenticator / `ykman` 等第三方客户端进行本地互操作测试，请参阅 [Yubico 兼容配置说明](docs/design/yubico-compatibility.zh-CN.md)。

## 安全设计一览

- **逐条加密**：每条敏感记录均使用 **AES-256-GCM**（独立随机 nonce + 认证标签）加密存储在 LittleFS 中。需要主 PIN 保护的记录，其加密密钥由 PIN 与设备根密钥共同派生（PBKDF2-HMAC-SHA-256）。OATH、智能卡和其他应用采用各自的访问控制与密钥保护机制。
- **抗暴力破解冷却**：连续输错 PIN 时，**错得越多等待时间越长**，断电或重启也清不掉。
- **应用隔离**：OATH 动态验证码支持独立密码；关键密钥操作与认证请求均需物理按键确认。
- **正式使用推荐开启硬件级防护**：测试和试用时可以先不开硬件防护，方便随时重刷和调试；正式日用推荐开启 Secure Boot、eFuse HMAC / 受保护 OTP 页并关闭调试接口。

详见 [安全架构与数据保护](SECURITY.zh-CN.md)。

## 硬件选择

| 开发板 | 说明 |
| --- | --- |
| **优先：[NoLogo ESP32-S3 SuperMini](docs/design/platforms/esp32-s3/README.md)** | 支持触摸确认、原生 USB 与蓝牙双栈，4 MiB（默认）或 8 MiB Flash，带 GPIO0 `BOOT` 键和 GPIO48 状态灯 |
| **备选：[Waveshare RP2350-Zero](docs/design/platforms/rp2350/steadkey-production-protection-design.md)** | 手头已有时可直接作为纯 USB 安全密钥使用，2 或 4 MiB 外置 Flash；如计划启用芯片级物理保护，优先选择 A4 步进芯片 |

基础使用**无需焊接**，直接用板载 `BOOT` 键即可完成确认；ESP32-S3 外接一根触摸电极（默认 GPIO7）即可获得接近 YubiKey 5C 的轻触体验。另备一根支持数据传输的 USB 线即可开始。

## 快速开始

### 1. 编译、签名与刷入开发板

1. 按[固件构建与 SDK 配置](docs/design/platforms/firmware-build.md#首次构建)准备工具链，编译并用你自己的密钥签名和验签（S3 编译需要公钥，无板测试无需密钥）。
2. 按 [ESP32-S3 手册](docs/design/platforms/esp32-s3/README.md)或 [RP2350 手册](docs/design/platforms/rp2350/steadkey-production-protection-design.md)刷入固件并启动。**日常体验无需烧写 eFuse / OTP 永久保护位**，可随时重新刷写升级。
3. 在网站上注册一枚通行密钥，即可体验接近 YubiKey 5C 的一键登录流程（Windows 上还可直接通过蓝牙配对 ESP32-S3 作为 Passkey）。

### 2. 运行无板回归测试

```sh
python3 tools/steadkey_regression.py
```

默认运行五组无板回归（固件分层、协议绑定、Python、Web、主机 C）。更多实机测试入口见[文档索引](docs/README.md#s3-双栈回归入口)。

---

[文档索引](docs/README.md) · [分层设计](docs/design/steadkey%20layer%20design.md) · [安全说明](SECURITY.zh-CN.md) · [协作约定](AGENTS.md)

SteadKey 自有代码采用 [Apache License 2.0](LICENSE) 开源许可，第三方组件沿用各自原有许可。SteadKey 为独立开源项目，与 Yubico AB 及其他厂商无隶属关系，文中商标归各自所有者所有，仅用于说明兼容性与功能目标。项目尚未经过第三方正式安全审计，重要账户建议保留备用安全密钥或离线恢复码。
