# RP2350 正式保护与安全存储方案

## 1. 目标与定位

本方案面向 Waveshare RP2350-Zero （基线为 Pico SDK 2.2.0、2 或 4 MiB 外部 QSPI Flash、纯 USB 形态）。

- **一次性开通不是常规步骤。** 只有用户明确要求给这块 RP2350 板开启保护、确认目标设备和写入范围后，才可单独执行 OTP 开通工具。安装、普通构建、签名、刷写、升级、首次开机和测试都不会调用该工具，也不会烧写永久位。RP2350 没有运行时换成硬件根的流程；已开通的设备仍可用受信任密钥签名后，通过 BOOTSEL（UF2）或 `picotool` 更新。
- **USB OTP 槽触发**：短按 BOOT 输出槽 1 的静态密码；按住 BOOT 满 3 秒输出槽 2，不用等松开。
- **网页管理（USB WebHID）**：快速五击 BOOT 打开 60 秒管理窗口，USB 暂时重新枚举为独立的 `SteadKey Management`（`0x1209:0x0004`），可通过浏览器 USB 连接管理通行密钥、TOTP、登录信息、支付卡、安全笔记与加密备份。管理期间标准 USB 功能暂停；退出、锁定、断开或空闲/窗口超时后自动恢复日常 USB 配置。USB 通道不提供蓝牙键盘绑定或专用客户端中继。
- **单槽布局 + 免按键自动线刷**：保留现有单槽 Flash 布局（前 1 MiB 主固件 + 后 1 或 3 MiB LittleFS Vault 与智能卡存储），不做 A/B 固件槽或 TBYB；这与 Vault 换密的 A/B 数据区无关。保留 BOOTSEL USB（MSD + PICOBOOT）及应用内 CTAPHID 自动切 BOOTSEL 命令（`0x50`），实现全自动免按键线刷。
- **记录保护与跨平台复用**：用户秘密和设置通过公共记录层认证加密，不要求所有非秘密元数据保密。RP2350 和 ESP32-S3 的 Vault 均使用 LittleFS；记录选钥和 OATH 独立密码保护见[存储与恢复边界](../../steadkey%20layer%20design.md#26-存储与恢复边界)。

## 2. 硬件安全边界

RP2350 没有 ESP32-S3 的 `HMAC_UP` 不可读硬件 HMAC 外设。本方案采用**单安全域 + 片内 OTP 私密页锁**：

- **防外部 Flash 离线提取**：设备根仅存于片内 OTP，外部 QSPI Flash 不存放设备根，也不存放任何明文凭据或私钥。
- **防 BOOTSEL / SWD / 未签名代码提取**：硬件根所在 OTP 页锁死 `LOCK_BL = INACCESSIBLE`、`LOCK_NS = INACCESSIBLE`、`LOCK_S = READ_ONLY`；同时启用 `SECURE_BOOT_ENABLE`，按是否保留 SWD 决定 `DEBUG_DISABLE`／`SECURE_DEBUG_DISABLE`，并禁用 `BOOTSEL_EXEC2` 与 SRAM/Scratch 启动绕过。
- **步进要求**：正式防物理提取设备建议使用 **RP2350 A4 步进**（修复了 A2 的 E10/E15/E20/E21 等 BootROM 与故障注入勘误）。硬件根页分配在 Page 48–51，**严禁使用 Page 62/63**（规避 A2 的 E15 权限勘误）。

## 3. OTP 布局与最小不可逆清单

以下仅是已获单板开通授权时的目标配置，不是构建、刷写或测试步骤：

| 区域 / 寄存器 | 正式目标值 | 作用 |
| --- | --- | --- |
| **硬件根页（Page 48，对应 `block = 0`）** | 行 `0x0c00..0x0c0f` 存 32 字节随机根（ECC 16 rows），行 `0x0c10` 存有效标记 `0xB10E`（ECC）；预留 Page 48–51 对应 `block = 0..3` | 禁止由 BootROM／非安全域读出。验证后立即锁 `PAGE48_LOCK1`：`LOCK_BL=0x3 (INACCESSIBLE)`、`LOCK_NS=0x3 (INACCESSIBLE)`、`LOCK_S=0x1 (READ_ONLY)` |
| **签名公钥摘要（`BOOTKEY0`）** | `0x0080..0x008f`（Page 2）写入 `secp256k1` 公钥 SHA-256（ECC 16 rows） | 烧写后锁 `PAGE2_LOCK1`：`LOCK_BL=0x1 (READ_ONLY)`、`LOCK_S=0x1 (READ_ONLY)` |
| **`BOOT_FLAGS1`** | `KEY_VALID = 0x1`、`KEY_INVALID = 0xe` | 仅启用 `BOOTKEY0`，显式作废未用的 `BOOTKEY1..3` |
| **`BOOT_FLAGS0`** | `DISABLE_SRAM_WINDOW_BOOT = 1`、`DISABLE_XIP_ACCESS_ON_SRAM_ENTRY = 1`、`DISABLE_BOOTSEL_UART_BOOT = 1`、`DISABLE_BOOTSEL_EXEC2 = 1` | 堵死 SRAM/RAM-exec 绕过；**保持 `DISABLE_BOOTSEL_USB_MSD_IFC = 0`、`DISABLE_BOOTSEL_USB_PICOBOOT_IFC = 0`、`DISABLE_WATCHDOG_SCRATCH = 0`、`DISABLE_POWER_SCRATCH = 0`、`ROLLBACK_REQUIRED = 0`**，保留免按键软件切 BOOTSEL、U 盘拖 UF2、线刷和版本回退自由 |
| **`CRIT1`** | `BOOT_ARCH = 0`、`SECURE_BOOT_ENABLE = 1`、`GLITCH_DETECTOR_ENABLE = 1`（`DEBUG_DISABLE` / `SECURE_DEBUG_DISABLE` 按开通授权决定） | 强制 BootROM 验签（同时硬件禁用 RISC-V）、开启片上故障检测；可按需保留 SWD 调试 |

## 4. 设备标识与跨平台智能卡加密存储

### 片内设备标识（`device_id_v1`）

设备标识固定取片内出厂 Chip ID 的低 6 字节，按小端字节序编码，不使用可换的外部 Flash 标识。读取失败不生成替代 ID。

### 公共层智能卡认证加密

PIV、OpenPGP、U2F 和 YubiOTP 的敏感对象使用各自范围的认证加密，经公共记录层落盘。USB 管理配置属于设备设置，不属于卡密钥。Record 和 Vault 的选钥与加解密边界见[固件分层设计](../../steadkey%20layer%20design.md#25-查找和密钥的边界)。不兼容旧存储格式。硬件根或软件根按设备绑定选择，业务秘密不明文落盘。

## 5. 签名材料与自动化构建

入口总表见 [固件构建与 SDK 配置](../firmware-build.md)。本板使用 Pico SDK 的 Release 配置，不加载 ESP-IDF 的 `sdkconfig.defaults`；所有带夹具的构建必须用不同的输出目录。

- 签名使用项目的 secp256k1 密钥；验签公钥和签名私钥分别通过 `STEADKEY_RP2350_SIGNING_PUBKEY`、`STEADKEY_RP2350_SIGNING_KEY` 指定（私钥支持文件路径或 `-` 走 `stdin` 管道，详见[签名密钥配置](../firmware-build.md#签名密钥配置)），私钥不进入固件也不提交到仓库。
- 日常入口是 `tools/steadkey_device.py --board rp2350`。无默认步骤。若要依次检查 SDK、读配置、编译、签名和验签，显式传 `--only sdk-check,config,build,sign,verify`，该序列不接板。[命令与参数快查](../firmware-build.md#命令与参数快查)列出所有日常步骤。默认使用 `firmware/build/rp2350-deps/` 下已准备的 SDK 和工具；macOS 使用既有本地工具链时见下方环境准备。
  - **只编译**：`--only build`。夹具用对应的 `--ccid-fixture`、`--oath-fixture`、`--piv-fixture` 或 `--openpgp-fixture`，并指定单独的 `--build-dir`。追加 `--disable-usb-bootsel` 可移除应用内切 BOOTSEL 命令。
  - **签名和验签**：`--only sign,verify`。重编后旧签名清单失效；签名工具生成的临时摘要描述文件只在宿主机校验，不发送给板子。
  - **只读板信息**：`--only device-info --serial <16位ROM序列号>`，验证 ROM 身份和 Flash 容量。
  - **刷写并重启**：`--only flash,reboot --serial <16位ROM序列号> --application-serial <8位应用序列号>`。已在 BOOTSEL 时省略应用序列号。刷写会核对签名产物、前后只读 OTP 和 Flash 写入，保留后 1 或 3 MiB Vault；省略 `reboot` 则留在 BOOTSEL；可以单独 `--only reboot --serial <16位ROM序列号>` 用 PICOBOOT 重启，`--application-serial` 可验证启动。确认仍留在 BOOTSEL 时才松开 BOOT 并按 RESET。
  - **单独清库**：`--only erase-data --serial <16位ROM序列号> --confirm-erase-user-data`，只擦后 1 或 3 MiB，核对读回，不改应用或 OTP，不重启。
- **回归**：`python3 tools/steadkey_regression.py --only rp-oath-host,rp-ccid-host,rp-security-host`；PIV、OpenPGP、OTP 槽和 U2F 报文用 `--only host`。实机 USB 网页管理用 `--only usb-web -- --serial <应用序列号>`，实机 U2F 注册与签名用 `--only usb-fido -- --serial <应用序列号> --u2f-touch`。

### macOS 已有本地工具链：构建和无板验收

从仓库根目录执行。首次安装 SDK 源码及子模块仍使用 `--only sdk-install`；工具链已准备好时不必重新安装。RP2350 构建同时涉及 ARM 目标编译及宿主机工具的编译，宿主机的 CMake、Ninja、Python 和 macOS SDK 也必须可用。下面是使用既有 `firmware/build/rp2350-deps/` 布局的命令；系统安装的工具可按总表使用，无须建立相同目录。

```sh
deps="$PWD/firmware/build/rp2350-deps"
py="$deps/venv/bin/python3"
export PATH="$deps/arm/bin:$deps/venv/bin:$deps/picotool-build/picotool:$PATH"
# 仅在宿主机默认 SDK 与当前链接器不兼容时选择已安装的兼容 SDK。
# macOS 27.3 / CLT 26.5 的已验证组合：
export SDKROOT=/Library/Developer/CommandLineTools/SDKs/MacOSX26.5.sdk
test -d "$SDKROOT"
cmake --version
ninja --version
"$py" -c 'import jsonschema'
"$deps/picotool-native/picotool" help seal
"$py" tools/steadkey_device.py --board rp2350 --flash-mib 4 \
  --picotool "$deps/picotool-native/picotool" --only sdk-check,build
"$py" tools/steadkey_regression.py \
  --only boundaries,bindings,python,web,host,rp-oath-host,rp-ccid-host,rp-security-host
```

只验收编译而不发布产物时，给构建入口加 `--build-dir <独立输出目录>`；2 MiB 板改用 `--flash-mib 2`。上面的步骤不签名、不刷写、不接触设备或 OTP。需要签名及验签时才另外按前文选择步骤。

常见本机环境问题的固定处理：

- 仓库重命名或移动后，venv 的 CMake 等启动脚本可能还引用旧路径（bad interpreter）。修复或重新生成 venv 的入口脚本，再用 `cmake --version` 验证；仅需临时绕过 CMake 启动脚本时，也可把 `$("$py" -c 'import cmake; print(cmake.CMAKE_BIN_DIR)')` 放在 PATH 前面。不必重建整个 SDK 或试多个 Python 路径。
- `picotoolConfig.cmake` 引用的 `picotoolTargets.cmake` 缺失时，Pico SDK 的 CMake 查找不能使用只有 CLI 的目录。让包含完整 CMake 导出配置的 `picotool-build/picotool` 优先于 CLI 目录；保留支持签名和 USB 的 `picotool-native/picotool` 给设备脚本的 `--picotool`，两者用途不同。
- 宿主机编译 pioasm 等工具出现 `tapi error: malformed file` 时，检查选用的 macOS SDK 与链接器是否匹配。只为此次命令指定兼容的 `SDKROOT`，不要改变系统默认 SDK。上面的 26.5 路径是已验证的 CLT SDK；若本机未安装，应选实际存在的兼容 SDK。
- TF-PSA-Crypto 的安全专项需要 `jsonschema`；用同一个已装依赖的 venv Python 启动脚本（CMake 由脚本显式收到该 Python 路径），不要用其他 Python 路径反复重试。缺依赖则在该环境安装，再跑失败组。
- 正常成功只核对步骤退出码和必要产物；失败时阅读对应失败日志的首个根因，修正后只重跑失败步骤。完整构建由脚本负责，每次从新临时目录开始。

## 6. 实机开通门槛

这是独立的不可逆操作，不属于上面的常规入口。`python3 tools/steadkey_protection.py --board rp2350 --only plan --protection plan-a` 只生成计划，不写板；同一入口的 `--only apply --protection plan-a` 只有在本次明确获准为指定板开通保护后才能单独执行，要求 `--serial <16 位 ROM 序列号>` 和 `--confirm-irreversible-otp-burn`，不可与其他步骤合跑。开通后的只读快照可用 `--snapshot-after <新文件>` 保存；`--keep-swd`（保留调试）和 `--resume-provision`（续跑中断的开通）不是日常选项，须另行核对对应范围。测试用模拟 OTP 即可；出现未开通的板也不自动补写。

硬件根只使用固定的 OTP Page 48。Page 48 已有根时默认拒绝；只有原先的 `--resume-provision` 能在满足校验时继续同一页，不重写根。Page 49–51 如已有数据或锁定、Page 48 有无关数据、其他启动公钥槽已占用，或现有启动密钥标志与该保护配置不兼容，脚本都在写入前拒绝，不尝试其他页。既有签名策略不变：Page 2 由四个启动公钥槽共用，验证 `BOOTKEY1..3` 为空后才锁 Page 2，并按原策略作废它们；这些不是硬件根槽。

遵循 [AGENTS.md](../../../../AGENTS.md#real-hardware-gates-for-irreversible-changes)：

1. 所有 OTP 读写、页锁、硬件根 HMAC、卡应用记录的认证加密和防篡改逻辑须先在宿主机模拟回归中全部通过。
2. 首次对专用测试板执行一次性 OTP 开通前，须获明确授权，先保存只读 OTP 快照，确认当前已签名镜像可正常验证且可独立启动，仅由独立开通工具按其校验顺序执行，不照文档手动安排写入顺序。工具会比对写入前后的 OTP 快照；随后按实机门槛核对正常启动和仍可读取的安全状态。
