# SteadKey 文档

项目定位、协作和实机操作门槛见 [AGENTS.md](../AGENTS.md)。

- [首次构建](design/platforms/firmware-build.md#首次构建)
- [存储安全与恢复边界](../SECURITY.zh-CN.md)

## 设计

- [项目不变量](design/invariant.md)
- [固件数据流与分层设计](design/steadkey%20layer%20design.md)，含记录、OATH 和恢复边界。

## 客户端算法兼容性

- FIDO2 的 USB 和 BLE GetInfo 均列出 ES384（COSE `-35`）。常驻和非驻留凭据均使用 P-384 公钥和 SHA-384 验签。
- OpenPGP 的 P-384 和 P-521 均支持签名、认证（ECDSA）和解密（ECDH）。签名和认证命令接收原始摘要。P-384 接受 48 或 64 字节，P-521 仅接受 64 字节。长度不符时返回 `0x6700`。客户端可统一选用 SHA-512，或在 P-384 上选用 SHA-384。
- [RFC 9580 §5.2.3.2](https://www.rfc-editor.org/rfc/rfc9580.html#section-5.2.3.2) 要求 OpenPGP ECDSA 签名的摘要长度在 P-384 上至少为 384 位，在 P-521 上至少为 512 位。给 SHA-256 摘要补零无法满足该要求。SteadKey 对认证命令沿用签名的长度检查。

## 构建和操作

- [固件构建与 SDK 配置](design/platforms/firmware-build.md)，含[三条流水线的命令与参数快查](design/platforms/firmware-build.md#命令与参数快查)、签名和网页 USB 刷机。
- [ESP32 Flash 布局](design/platforms/esp32-flash-layout.md)
- [ESP32-S3](design/platforms/esp32-s3/README.md) · [RP2350-Zero](design/platforms/rp2350/steadkey-production-protection-design.md)
- [Web 客户端（蓝牙 / USB）](design/steadkey-client-operations.md)

## S3 双栈回归入口

统一入口是 `python3 tools/steadkey_regression.py`。默认不访问实机，`--list` 只列分组。指定实机时，用 **外层** `--only <组名> -- <该组参数>`，一次只选一组。下面的参数放在 `--` **后面**；例如：

```sh
# 查看内层参数，不访问设备
python3 tools/steadkey_regression.py --only usb-fido -- --help
# 受控试验：目标为用户明确指定的隔离板，执行注册与签名
python3 tools/steadkey_regression.py --only usb-fido -- --serial '<测试板应用序列号>' --touch
```

**普通实机回归也可能改设备。** 写测试凭据、改回设置、暂时关开无线和重启都算实机操作，只在目标板和测试范围获准后运行。各驱动的 `--all` 不是双栈全量，不会清配对、不擦数据、不写满库、不批量计数笔记、不循环测性能；此类用例只能在获准的隔离板上用内层 `--only` 单独选择。单篇笔记字节边界不是容量测试。区分本机、实体 USB／BLE 和真实客户端结果，产品预期以[不变量](design/invariant.md)及对应设计为准。

### 不接板

| 外层 `--only` | 测什么 |
| --- | --- |
| `boundaries,bindings,python,web` | 固件边界、协议绑定、Python 和 Web 回归 |
| `host` | 主机 C 回归：包括备份恢复、换 PIN、FIDO 高级选项 |
| `rp-oath-host,rp-ccid-host,rp-security-host` | RP2350 的 OATH、CCID、安全专项；后两项需要已准备的 Pico SDK 依赖 |
| `s3-profiles` | 临时构建并对比 4／8 MiB 生产静默版与日志版配置 |

### 指定测试板或客户端

下表中 `<USB>` 是**应用态** USB 序列号，`<BLE>` 是同一块板在本机的 BLE 标识，不是广播名称。需要 PIN 时用隔离测试板的临时 PIN，提示输入时不写进命令、文档或日志。

| 外层组名 | 常用内层参数（放在 `--` 后） | 范围与影响 |
| --- | --- | --- |
| `s3-fido-dual` | `--serial <USB> --peer <BLE>` | 跨 USB／BLE 注册验签和 Windows 风格预探测；不是 Windows 系统实测。 |
| `s3-dual` | `--serial <USB> --peer <BLE> --fixture --only settings`；可另选 `radio`、`keyboard` | 会改设置、切换无线或验证按键；`keyboard` 必须给可独占的 Linux 输入设备 `--input-event <路径>`。 |
| `oath-dual` | `--serial <USB> --peer <BLE> --manual --quiet` | 同一测试板的 BLE／USB 解锁和验证码账户互查。 |
| `ble-board` | `--peer <BLE> --manual --quiet --all`；不用手按则指定 `--port <夹具串口>` | 现有配对的 BLE 管理、FIDO、条目增删及笔记边界；内层 `--list` 可查看具体分组。 |
| `ble-protocol` | `--existing-link SteadKey --peer <BLE> --manual --quiet --all` | 已配对链路，可另加 `--check-pin-entry`、`--check-fido`、`--check-management`；使用硬件夹具时用 `--port` 替代 `--manual`。旧的清库流程只限隔离板，须单独选内层 `--only erase-data --allow-new-pairing`，仍须指定目标。 |
| `ble-items` | `--peer <BLE> --manual --quiet --all` | 条目 CRUD；`--only capacity\|note-count\|note-performance\|endurance` 各自另跑且必须加 `--disposable-fixture`。新配对或初始化 PIN 也必须加此标志。 |
| `ble-reset` | `--peer <BLE> --port <夹具串口> --all` | 默认只测取消。实际清除用 `--only clear-bonds\|erase-data\|erase-device\|disconnect-erase-data`，必须再加 `--disposable-fixture`。 |
| `backup-dual` | `--source-peer <源 BLE> --target-peer <目标 BLE> --target-usb-serial <目标 USB> --disposable-fixtures` | 两块独立测试板，实际进行备份和恢复；软件模拟用 `--only host`。 |
| `usb-fido` | `--serial <USB> --touch`；另选 `--selection-only`、`--pin-cache-touch`、`--ed25519-touch`、`--rfc9864-touch`、`--full-touch` 或独立的 `--u2f-touch` | USB CTAP2、PIN、签名（含 `-8` Ed25519、`hmac-secret-mc`、`-9` ESP256、`-19` Ed25519 常驻/非驻留及负例）及 U2F；所有启用的按键项均**统一排在最前面**执行，无按键项随后自动完成；注册和签名测试会改变测试数据。 |
| `usb-management` | `--serial <USB> --disposable-fixture`；可收窄到 `--only config\|otp` | 使用原版 YubiKit 验证应用开关、OTP 槽编程和交换；不重置应用。 |
| `usb-web` | `--serial <USB>`；可选 `--test-items`、`--no-login` | 五击进入 `SteadKey Management`（`0x1209:0x0004`），验证 `carrier=1` 拒绝、`carrier=2` P-256 + ML-KEM-768 握手、`ctap.forward` 与 BLE 专属操作限制、PIN 入口/登录确认、`device.info`、`settings` 读写恢复、按 `item.capabilities` 校验条目能力及 `CLOSE` 恢复日常 USB；`--test-items` 增加已启用类别的多分片读写删（额外 1 次短按）。脚本自检用 `--self-test`（不接板，不传序列号）。 |
| `usb-cards` | `--serial <USB>`；可加 `--only ccid\|oath\|piv\|openpgp`（四选一） | S3 和 RP2350 共用；通过 PC/SC 和管理序列号定位，不比较板型、PID、固定 ATR 或预置账户。默认只读：CCID 通信及已启用的 OATH、PIV、OpenPGP；禁用项报告未覆盖。脚本自检用 `--self-test`（不接板，不传序列号）。 |
| `usb-cards` 写入用例 | `--serial <USB> --only <用例> --apply` | 仅获准的隔离板。`oath-account` 临时账户新增、计算、改名、删除；`piv-key` 在空 9E 生成 P-256、签名、删除；`piv-25519` 在空 9E/9D/82 验证 Ed25519/X25519/P-256 生成、导入、签名/ECDH、移动、`0xF9` 证明及拒绝导入私钥；`piv-rsa-p384` 在空 9E/9D 验证 P-384 与 RSA 2048/3072/4096 生成/带符号 CRT 导入、签名/ECDH 与 `0xF9` 证明；`piv-touch` 在空 9E 验证 Ed25519 `TOUCH_POLICY.ALWAYS`（1 次按键）；`piv-retries` 验证 `SET PIN RETRIES`（`0xFA`，注意会重置 PIN/PUK 为默认值）；`openpgp-init-sign` 在空签名槽生成并验证签名（保留测试键）；`openpgp-25519` 在空 AUT/DEC 槽验证 Ed25519/X25519 生成、导入（`0xDB`）、认证/ECDH 与 UIF 读写并恢复为空 P-256；`openpgp-rsa` 在空 SIG/DEC/AUT 槽验证 RSA 2048/3072/4096 导入、签名/认证/解密（含 40% 长度边界）与 RSA-2048 生成并恢复为空 P-256；`openpgp-kdf` 验证 KDF（`0xF9`，SHA-256/SHA-512）、隐藏 PIN 哈希、改 PIN 与重置码并恢复关闭（注意切换会重置 OpenPGP PIN 为默认值）；`openpgp-touch` 在空 AUT 槽验证 Ed25519 `UIF=On/Cached`（2 次按键）并恢复；`ykman-cli` 调用 `ykman` 验证 PIV ED25519/X25519 与 OpenPGP `set-touch`。按键项（`piv-touch`、`openpgp-touch`）先跑。未加 `--apply` 只显示计划，不连接设备。 |

### 实体 BOOT / RESET 自动化

S3 双栈日用固件的原生 USB 是 USB-OTG（FIDO／键盘／CCID），不是 USB Serial/JTAG 串口。它不提供远程代按接口。隔离测试可接一个独立的两路常开干接点夹具（例如使用 [Numato 串口命令集](https://docs.numato.com/docs/2-channel-usb-powered-relay-module/) 的机械继电器），分别跨接测试板的 BOOT 和 RESET 按钮触点，不接继电器供电到板上，也不使用日用设备。也可制作外部机械压键夹具，不改板子。断开夹具供电时，两路触点应保持开路。

FIDO 双向、OATH 双向和 S3 双栈设备脚本接受 `--fixture-port` 与 `--fixture-id`，用于明确指定外部夹具，而不是 S3 的 USB 接口。脚本先核对夹具 ID、空闲触点状态和目标设备身份；按键或复位后仍核对实际设备响应。夹具端口不出现或身份不符时不继续。首次接好夹具先用隔离板确认通道对应关系。实体 Windows/macOS 客户端验收仍要选择正确的凭据提供方。
