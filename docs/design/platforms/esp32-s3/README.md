# ESP32-S3 SuperMini

此板型按 [NoLogo ESP32S3SuperMini](https://wiki.nologo.tech/product/esp32/esp32s3/esp32s3supermini/esp32S3SuperMini.html) 的 [4 MiB 板级原理图](https://wiki.nologo.tech/assets/img/esp32/esp32s3supermini/1.png) 定义。名称相似但引脚或 Flash 不同的板子不应直接使用该配置。

- BOOT 是 GPIO0，RESET 接 EN。主按键是可选的外接电容键，不是板载按键。GPIO19／20 是原生 USB 数据线；GPIO3 的 VBUS 检测电路不纳入按钮或灯效。
- GPIO48 同时连接 WS2812 RGB 和一颗离散指示灯，不能把两颗灯当作两个独立输出。板型配置为一个可控的板载状态像素，无需外接灯。WS2812 是 SteadKey 的状态输出：默认所有成功（含配对成功和凭据写入）闪绿，所有失败（含配对超时和 PIN 锁定）闪红。BLE 配对中闪蓝；等待按键沿用 RP2350 的红绿交替，其余操作保持原有灯效。只有一个像素时一次只显示一种效果，错误和待确认优先，不叠色；效果的熄灯间隔保持不变。离散 LED 不单独驱动；充电指示由充电芯片控制。
- CPU 动态频率为 80–240 MHz，不固定在最高档。
- 日用构建默认同时启用 BLE 和 USB。BLE 可协商 2M PHY，但必须保留与对端协商失败时的兼容回退。原生 USB OTG 为 Full-Speed；不是 ROM 下载串口，也不提供 RP2350 的软件 BOOTSEL 命令。布局以 [ESP32 Flash 布局](../esp32-flash-layout.md)为准。
- **BOOT（GPIO0）**通常只负责管理。五击打开 60 秒网页管理窗口（同时支持 BLE 蓝牙管理与 USB WebHID 管理）；连接 USB 时会暂时重新枚举为 `SteadKey Management`（`0x1209:0x0004`），管理期间标准 USB 功能暂停，退出、锁定、断开或超时后恢复。长按 5 秒在管理窗口外进入蓝牙配对，在窗口内关闭蓝牙。蓝牙关闭时，五击会重新开启并打开管理窗口，长按会重新开启并进入配对。
- **主按键**是唯一启用触摸扫描的 GPIO，出厂默认 GPIO7，可改选 GPIO1、2、4～14 或关闭。未连 USB 主机时，主按键单击、双击、三击、按满 3 秒触发网页设置的蓝牙快捷输入；关闭主按键则蓝牙快捷输入停用。连上 USB 主机后，只使用独立的 USB OTP 槽：单击触发槽 1，按满 3 秒触发槽 2，槽空或忙时也不回落到蓝牙。
- 没有主按键且 USB 已连接时，BOOT 兼管 USB OTP 两槽。此时长按只触发 USB 槽 2，拔掉 USB 后才恢复 BOOT 的 5 秒蓝牙手势。等待确认时（包括认证、管理操作和蓝牙配对数字核对），短按主按键或 BOOT 都有效。进入配对仍是 BOOT 的专用手势。
- 未选作主按键的候选脚关闭触摸、数字输入输出、中断及上下拉。GPIO3 是启动配置脚，不作触摸；GPIO14 在背面。电极不接电源或地，启用时不要触摸，以便测空闲基线。
- 无线切换保留到下次开机，不删配对。关无线后蓝牙不广播、不接受连接；开无线只启动蓝牙，不启动 Wi‑Fi。USB 不重新枚举。成功切换后蓝灯：开启三短一长，关闭一长三短；短亮 300 ms，长亮 1,500 ms，亮灯之间间隔 500 ms。切换、状态保存或随机数重新播种失败时闪红。
- 关闭无线后仍须能为随机数服务播种，不为取熵重开无线。只在确认硬件熵源工作时采样，采集与控制器启停互斥，冷启动先播种再启动凭据服务。硬件熵取不到时走板级回退；已有设备根发生故障，不当作无根转用 SHA-256。

## 构建与刷写

按 [命令与参数快查](../firmware-build.md#命令与参数快查)选择 S3 4 MiB 的生产静默版或日志版。日常流水线无默认步骤；`web-flash` 只验证产物并给出路径，真正刷写须在获准后独立发起。正常日用使用签名的双栈镜像；8 MiB 是另选容量的工程构建，不是 4 MiB 板的替代镜像。

首次安装或切换容量布局时使用配套的签名引导程序、分区表和签名应用。确认分区表为目标容量的[当前布局](../esp32-flash-layout.md)（包括 Vault 的 LittleFS 子类型）后，日常只更新应用，保留 Vault 和系统 NVS 中的配对；4 MiB 的应用起址为 `0x010000`。已启用 Secure Boot 或配置了硬件根的板使用经过核对的开发工具，不走网页刷写。安全下载下 ROM 可能不提供镜像读回校验；记录写入和安全状态。刷写和安全状态复核完成后，由操作者松开 BOOT、只短按一次 RESET 退出下载模式；工具和网页不会尝试 USB 自动复位。手动启动后用 `python3 tools/steadkey_device.py --board esp32-s3 --only startup-check --application-serial <8 位应用序列号>` 只读检查应用 USB 枚举和 FIDO2 GetInfo。不把仅 ROM 写入成功当成已正常启动。

USB 和 BLE 的认证会话独立；移除 USB 只撤销 USB 连接，不清 BLE 配对。

未启用上述保护且网页可以核对板端布局时，见 [USB 刷机与救援](../firmware-build.md#esp32-网页-usb-刷机与救援)；实机操作前遵守 [AGENTS.md 的实机门槛](../../../../AGENTS.md#real-hardware-gates-for-irreversible-changes)。

## 一次性永久保护

**只有用户明确要求「给这块板开启保护」并确认具体设备与写入范围，才可单独运行经过核对的开发工具或开通脚本。** 新板安装、日常构建、签名、刷写、升级、首次开机和测试，都不会调用实机开通脚本或写入永久 eFuse。普通固件的应用和引导程序均禁止自动开通；已开启的签名校验仍照常执行。

从仓库根目录运行 `python3 tools/steadkey_protection.py --board esp32-s3` 并显式选步骤及项目。预览用 `--only plan --protection <项目>`，不接板。支持以下项目，可重复传 `--protection` 或逗号分隔；按表中顺序执行。**正式量产全套推荐显式传入 `hmac-root,secure-boot,disable-jtag,secure-download`**：

| 项目 | 目标状态 |
| --- | --- |
| `hmac-root` | 第一槽 `KEY0` 写入独立随机根，设为 `HMAC_UP`；仅保护该槽的读写和用途字段。必须在开启 Secure Boot 前进行。 |
| `secure-boot` | 开启 Secure Boot V2；`KEY1` 保存签名公钥摘要 `SECURE_BOOT_DIGEST0`，可读、写保护。不会自动撤销其他摘要槽。 |
| `disable-jtag` | **默认不隐式烧写**，须显式传入。只烧写 `DIS_PAD_JTAG=1` 和 `DIS_USB_JTAG=1`，不写 `SOFT_DIS_JTAG`、`STRAP_JTAG_SEL`、`DIS_USB_SERIAL_JTAG`、`WR_DIS` 或其他 eFuse；若 `DIS_USB_SERIAL_JTAG` 已置位或不可读则拒绝（避免触发 ESP32-S3 ROM 启动 bug）。可重复执行：已全部禁用时不写入任何 eFuse，部分禁用时只补写缺失的那一位。须在 `secure-download` 之前执行。 |
| `secure-download` | 开启 ROM 安全下载，不永久关闭下载入口。须最后执行；重进 ROM 后不能再从这个接口烧写 eFuse。**防漏保护**：若板上 `DIS_PAD_JTAG` 或 `DIS_USB_JTAG` 仍为 `0`（或不可读）且未同时选择 `disable-jtag`，脚本会拒绝执行；如确实需要保留 JTAG，须显式追加 `--keep-jtag`。 |
| 其余密钥槽 | 除验签摘要占用的 `KEY1`，`KEY2`–`KEY5` 留空、不锁。不开全局 `RD_DIS` 写锁，也不顺带开启 Flash Encryption 或配置其他永久保护；JTAG 不会隐式修改，仅显式传 `disable-jtag` 时禁用。 |

实机开通追加 `--only apply --protection <项目> --serial <12位十六进制出厂MAC> --port <ROM串口> --confirm-irreversible-otp-burn`。序列号使用无分隔符的出厂 MAC，不是应用 USB 序列号。先人工让目标板进入**普通 ROM 下载模式**；脚本在同一连接核对芯片和 MAC，不代按、不自动重启。选择 `hmac-root` 或 `secure-boot` 时还须加 `--flash-mib 4` 或 `--flash-mib 8`。先通过独立刷写流程写入该容量的 production 签名引导、分区表和应用；开通脚本只读核对这些 Flash 字节，不代刷。开通硬件根要求 Vault 分区为空；若已有数据，不擦除、不迁移。脚本不弹交互确认；只有显式提供上面的不可逆确认参数才会执行。中途失败可能已写入部分永久位，不要自动重跑或重启，先核对实际状态。

选择 `hmac-root` 时，先读六个槽的用途和保护状态，不输出密钥内容。发现任何已符合 SteadKey eFuse 条件的 `HMAC_UP`（槽不可读、不可写，且用途锁定），或者其他已占用／无法确认空白的非公钥槽，整个命令会在写任何 eFuse 前报错并列出槽号及状态。不会覆盖、改用空槽或修改 Vault 绑定，没有强制换槽参数。已有根、只需开通其他保护时，核对后从本次 `--protection` 清单去掉 `hmac-root`。已进入 Secure Download 无法检查这些字段时，脚本直接拒绝。

开通前先核对目标设备、现有安全状态和签名产物，完成 [实机门槛](../../../../AGENTS.md#real-hardware-gates-for-irreversible-changes)。若板上状态不符合预期，不自动挑其他槽或扩大写入范围。芯片的摘要槽与读保护约束见[乐鑫 Secure Boot V2 说明](https://docs.espressif.com/projects/esp-idf/en/release-v6.1/esp32s3/security/secure-boot-v2.html)。
