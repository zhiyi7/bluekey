# 固件构建与 SDK 配置

日常刷板用 **production 静默版**。需要串口日志或时序观测时用 **development**；诊断、模拟和验收夹具另建目录，不能交付为日用固件。配置选项不改变板上的 eFuse、OTP 或已绑定的设备根。

## 首次构建

以下命令在源码根目录的 Bash 或 Zsh 运行。先完成无板检查，再按手上的板型选择一条编译路径。全程无需连接设备或开通硬件保护。无板回归无需签名材料，S3 正常编译需要公钥，只有签名时才需要私钥。首次下载依赖需要联网。

### 1. 准备环境并运行无板回归

安装 Git、Python 3.11 或更新版本、[uv](https://docs.astral.sh/uv/)、Node.js（建议 24 LTS）和 Docker，启动 Docker 引擎。默认回归的 Host C 组使用 ESP-IDF 镜像，即使只开发 RP2350 也需要它。Python 依赖由 uv 准备，Web 测试直接使用仓库中已有的资源。

```sh
git --version
python3 --version
uv --version
node --version
docker info
docker pull espressif/idf:v6.1.1
python3 tools/bluekey_regression.py
```

退出码 0 表示五组检查通过。若暂时没有 Docker，可运行 `python3 tools/bluekey_regression.py --only boundaries,bindings,python,web`，这会跳过 Host C。仅体验网页可运行 `python3 -B web/server.py`，打开 <http://127.0.0.1:8766/>。

### 2. 准备构建公钥

**RP2350 只编译时可跳过本节。** S3 在编译二级启动器时固定 RSA-3072 公钥的 Secure Boot V2 摘要。已有密钥时，设置 `BLUEKEY_S3_SIGNING_PUBKEY` 指向公钥 PEM，跳过生成步骤。只负责构建的人只需取得公钥。

以下仅用于首次建立自己的签名身份。已启用 Secure Boot 的设备需要原先受信任的密钥，请勿换用新生成的密钥。先安装 OpenSSL。下面会在用户主目录新建独立密钥目录，记下输出的路径，并在同一终端仅执行一次所选板型的生成命令。任一步失败都应停止。

```sh
umask 077
keydir=$(mktemp -d "$HOME/bluekey-signing.XXXXXXXX") && printf '%s\n' "$keydir"
```

首次为 S3 生成 RSA-3072 密钥时执行以下命令。若只为 RP2350 准备签名目录，直接跳到下一节。

```sh
export BLUEKEY_S3_SIGNING_KEY="${keydir:?}/s3.pem"
export BLUEKEY_S3_SIGNING_PUBKEY="${keydir:?}/s3.pub.pem"
openssl genrsa -out "$BLUEKEY_S3_SIGNING_KEY" 3072
openssl pkey -in "$BLUEKEY_S3_SIGNING_KEY" -pubout -out "$BLUEKEY_S3_SIGNING_PUBKEY"
```

### 3. 编译目标板

两种板型都可在含 `build` 的命令中加 `--firmware-version 1.2.3`，或在环境中设置 `BLUEKEY_FIRMWARE_VERSION`。命令行优先，未指定时显示 `dev`。版本长度为 1 至 31 个 ASCII 字符，以字母或数字开头，其余字符可用字母、数字和 `.+_-`。单独签名沿用编译时写入的版本。GitHub Actions 从 `vX.Y.Z` 标签去掉开头的 `v`，两种板型使用同一版本。

**ESP32-S3** 使用容器工具链。下面以 4 MiB 为例，8 MiB 板将容量参数改为 8。若后续要签名，两个步骤的容量和 profile 要保持一致。若仅需编译无签名版本（不需要公钥，跳过 Secure Boot V2 签名检查，输出到独立的 `*-unsigned` 目录），追加 `--unsigned`：

```sh
# 首次联网准备 espsecure，后续构建与签名使用同一 uv 缓存
uv tool run --from 'esptool==5.7.0' espsecure --help
python3 tools/bluekey_device.py --board esp32-s3 --only sdk-install
python3 tools/bluekey_device.py --board esp32-s3 --flash-mib 4 --profile production --only sdk-check,build
# 无签名编译与检查（不读取公钥、不强制检查签名）
python3 tools/bluekey_device.py --board esp32-s3 --flash-mib 4 --profile production --unsigned --only sdk-check,build,verify
```

**RP2350-Zero** 使用宿主机工具链。默认 4 MiB，2 MiB 板在构建、签名、验签和设备操作时均加 `--flash-mib 2`，默认输出到 `firmware/build/rp2350-zero-2m`。安装含 C/C++ 标准库的 Arm GNU Toolchain（arm-none-eabi）、CMake 和 Ninja，加入 PATH。准备带 Mbed TLS 的 [picotool](https://github.com/raspberrypi/picotool)，`picotool help seal` 应能显示签名子命令。SDK 安装步骤只下载源码和子模块。

```sh
arm-none-eabi-gcc --version
cmake --version
ninja --version
picotool help seal
python3 tools/bluekey_device.py --board rp2350 --only sdk-install
python3 tools/bluekey_device.py --board rp2350 --only sdk-check,build
```

到这里已完成源码编译。构建产物在 `firmware/build/` 下，**不要将未签名产物刷入设备**。

### 4. 可选的本地签名与验签

ESP32-S3 沿用编译时的公钥，另通过 `BLUEKEY_S3_SIGNING_KEY` 指定配套私钥或标准输入。更换公钥必须重新执行 `build`，不能直接重签旧启动器。

```sh
python3 tools/bluekey_device.py --board esp32-s3 --flash-mib 4 --profile production --only sign,verify
```

RP2350 使用 secp256k1。

```sh
export BLUEKEY_RP2350_SIGNING_KEY="${keydir:?}/rp2350.pem"
export BLUEKEY_RP2350_SIGNING_PUBKEY="${keydir:?}/rp2350.pub.pem"
openssl ecparam -name secp256k1 -genkey -noout -out "$BLUEKEY_RP2350_SIGNING_KEY"
openssl ec -in "$BLUEKEY_RP2350_SIGNING_KEY" -pubout -out "$BLUEKEY_RP2350_SIGNING_PUBKEY"
python3 tools/bluekey_device.py --board rp2350 --only sign,verify
```

示例在宿主机生成明文私钥。请离线加密备份并限制访问，后续构建只需重新设置对应环境变量，不要重复生成密钥。也可按[签名密钥配置](#签名密钥配置)从标准输入传入。验签通过只说明本机产物通过检查，设备尚未刷写，也没有写入任何永久位。继续前请阅读[安全边界](../../../SECURITY.zh-CN.md)和对应板型手册。

## 固件目录怎么分

- `firmware/boards/` 放实体板的构建入口和板型差异。分区选型、GPIO、灯效、USB／无线调度留在板型，不因接口同名而合并。
- `firmware/platform/` 放共用实现：ESP-IDF 平台适配、TinyUSB 驱动、跨平台共用的存储封装等。`firmware/cmake/` 管理配置选择和共用构建规则；构建、回归和分区检查脚本都在根目录的 [`tools/`](../../../tools/README.md)，不是固件源码。
- `firmware/fixtures/` 放主机测试、板级诊断和观测代码。生产构建的测试隔离和 ESP32 永久写入门控检查照常执行。

## 命令与参数快查

以下从仓库根目录运行。设备与保护脚本**没有默认步骤**。不选步骤直接报错，回归默认只跑无板组。只想查用法用 `--help`，列回归组用 `--list`，预览保护用 `--only plan --protection <项目>`。没有通用 `--dry-run`；已选择的构建、签名和本地回归仍会写本机产物。

| 用途 | 命令 | 不带步骤参数时 |
| --- | --- | --- |
| 固件及设备 | `python3 tools/bluekey_device.py --board esp32-s3`（RP2350 用 `--board rp2350`） | 拒绝执行，须给 `--only` |
| 回归 | `python3 tools/bluekey_regression.py` | `boundaries,bindings,python,web,host`，全程无板 |
| 一次性保护 | `python3 tools/bluekey_protection.py --board esp32-s3`（RP2350 用 `--board rp2350`） | 拒绝执行，须选 `plan`、只读 `snapshot`（仅 RP2350）或 `apply` |

设备和回归的外层 `--only` 选步骤，`--except` 从本次选择中排除（回归可排除默认组），均可用逗号分隔或重复传。保护脚本必须且只能选择一个步骤，不接受 `--except`。实际执行顺序由流水线决定。**会动实机的步骤必须显式选中，并明确提供目标和该步骤所需确认。** 传设备标识本身不会启用实机步骤。不能用 `--all` 跑所有实机套件；个别回归驱动的 `--all` 只选择该驱动内的有限集合，详见[回归命令快查](../../README.md#s3-双栈回归入口)。

**输出约定：** 日常无板回归和固件的 SDK 检查、构建、签名与验签成功时不打印例行日志，也不创建日志文件，以退出码判断结果。命令失败时只在终端报关键错误；构建与无板回归的失败诊断按组写入 `*-failure.log`，不保存编译进度或逐项成功记录。配置查询、设备信息、命令列表、刷写与实机回归提示仍按用途显示。

### 日常流水线

将以下参数附在 `python3 tools/bluekey_device.py --board <板型>` 后。S3 的 `config,build,sign,verify,clean,web-flash` 均须明确加 `--flash-mib` 和 `--profile`；RP2350 支持 `--flash-mib 2` 或 `--flash-mib 4`，固定为 Release，不接收 `--profile`。日常只在宿主机完成的完整流程显式写 `--only sdk-check,config,build,sign,verify`。

| 要做什么 | 参数 | 实际影响 |
| --- | --- | --- |
| 安装或检查 SDK | `--only sdk-install` 或 `--only sdk-check` | 安装才会联网准备 SDK；不接板。首次编译仍可能下载构建依赖。 |
| 查配置、只编译、只签名并验签 | `--only config`、`--only build` 或 `--only sign,verify` | 只在本机操作；签名使用当次构建产物。 |
| S3 容量／日志／无签名 | `--flash-mib 4\|8`、`--profile production\|development`、`--unsigned` | 容量和构建用途都无默认；`--unsigned` 仅限 S3，关闭 Secure Boot 并跳过签名检查（输出到 `*-unsigned` 目录，不可与 `sign` 同用）。这些参数本身不接板。 |
| RP2350 SDK／输出位置 | `--pico-sdk`、`--psa-crypto`、`--littlefs`、`--toolchain-bin`、`--picotool`、`--build-dir` 后跟对应路径 | 可覆盖默认路径；[RP2350 夹具构建](rp2350/bluekey-production-protection-design.md#5-签名材料与自动化构建)必须选独立输出目录。 |
| 清本地构建 | `--only clean --confirm-clean-build` | 只删所选板的已知输出目录；不删 SDK、不清板上数据。 |
| S3 读取 ROM 信息 | `--only device-info --port <ROM 串口>` | 只读安全摘要；不重置、不加载 stub。 |
| S3 手动复位后的启动核对 | `--only startup-check --application-serial <8 位应用序列号>` | 只读检查目标的 USB FIDO2 GetInfo，不发起重启。不支持 S3 的 `--only reboot`。 |
| S3 准备网页刷机 | `--only web-flash` | 重新验签并打印应用路径，不写板。实际更新或擦除须另外发起，见[网页 USB 刷机](#esp32-网页-usb-刷机与救援)。受保护板走[独立开发流程](esp32-s3/README.md#构建与刷写)。 |
| RP2350 读取 ROM 信息 | `--only device-info --serial <16 位 ROM 序列号>` | 核对已处于 BOOTSEL 的目标和 Flash 容量，只读。 |
| RP2350 进入 BOOTSEL | `--only enter-rom --serial <ROM 序列号> --application-serial <8 位应用序列号>` | 切换目标板执行模式；从应用态自动切换需要执行脚本的 Python 环境装有 `fido2`。 |
| RP2350 刷写／重启 | `--only flash,reboot --serial <ROM 序列号>` | 实际写应用且之后才重启；运行态起步时另给 `--application-serial`。只选 `flash` 会留在 BOOTSEL；只选 `reboot` 可用 picotool 的 PICOBOOT 命令重启已在 BOOTSEL 的目标；可加 `--application-serial` 验证 FIDO2 启动。 |
| RP2350 板上清库 | `--only erase-data --serial <ROM 序列号> --confirm-erase-user-data` | 实际擦除 Vault。单独执行，不与刷写混跑。 |

S3 刷写完成并核对安全状态后，关闭占用串口的网页或工具，提示操作者松开 BOOT、只短按一次 RESET。等操作者确认后，才用 `startup-check` 查看是否正常启动；它需要预先准备 uv 的 `fido2>=2,<3` 缓存。RP2350 仍可显式选择 `reboot`，并用 `--application-serial` 检查重启后同一序列号的 FIDO2 GetInfo。

### 回归与永久保护

- 回归各组的完整命令、驱动参数和影响见[回归命令快查](../../README.md#s3-双栈回归入口)。`s3-profiles` 在临时目录构建并对比 4／8 MiB 日志与静默配置，不覆盖日用产物。
- 一次性保护先运行 `--only plan --protection <项目>`，可加 `--output <新文件>`。S3 项目为 `hmac-root`、`secure-boot`、`disable-jtag`（显式可选、幂等，须在 `secure-download` 之前执行）、`secure-download`（可逗号分隔或重复）；正式量产 S3 全套推荐显式传入 `hmac-root,secure-boot,disable-jtag,secure-download`。S3 若选择 `secure-download` 但未同时选择 `disable-jtag`，且板上 `DIS_PAD_JTAG` 或 `DIS_USB_JTAG` 仍未置位（或不可读），脚本会报错拒绝，除非显式追加 `--keep-jtag`（与 RP2350 的 `--keep-swd` 语义一致）。RP2350 显式选择整套 `plan-a`。RP2350 另有只读 `--only snapshot --serial <ROM 序列号> --output <新文件>`；输出可能含敏感数据，不提交或分享。真正生效，两种板都要求 `--only apply --protection <项目> --serial <目标> --confirm-irreversible-otp-burn`。还须满足 [S3 开通门槛](esp32-s3/README.md#一次性永久保护)或 [RP2350 开通门槛](rp2350/bluekey-production-protection-design.md#6-实机开通门槛)。这一步不刷普通固件。S3 发现已有硬件根时，含 `hmac-root` 的命令会报错退出且不换槽；如仅开通其他保护，单独选择对应项目。S3 已禁用 JTAG（`DIS_PAD_JTAG=1` 且 `DIS_USB_JTAG=1`）时重复执行 `disable-jtag` 不会写入任何 eFuse，直接执行 `secure-download` 也不再要求 `--keep-jtag`。RP2350 只允许固定根页和符合原 Plan A 的同页续跑。

## ESP32：入口和产物

S3 SuperMini 默认是 4 MiB 双栈。4 MiB 构建目录为 `firmware/build/s3-supermini-factory-4m-quiet` 或 `s3-supermini-factory-4m-development`；8 MiB 目录对应 `s3-supermini-8m-quiet` 或 `s3-supermini-8m-development`。

S3 和 RP2350 的日常 `--only build` 都在新的临时目录全量编译，不复用对象，不重装 SDK。S3 校验镜像中的版本和 UTC 构建时间；RP2350 校验镜像中的 UTC 构建日期。编译失败时保留上一份本地产物。网页中的凭据格式是固件定义的数据格式号，不随构建或签名变化。

建议一次执行 `--only build,sign,verify`。编译结束后不保留对象、构建缓存或编译日志。单独选 `build` 时只留下后续签名所需的输入；签名并验签成功后也删除这些输入。最终保留可刷镜像及与镜像配套的校验清单：S3 为签名应用、签名启动器、分区表和 `bluekey-flash.json`；RP2350 为签名 BIN、UF2 和 `bluekey-rp2350-sign.json`。之后仍可独立验签或刷写，不需要 ELF、编译对象或 SDK 配置缓存。构建成功会移除该目标上次的构建失败日志。

ESP32 的已验签产物是 `bluekey.signed.bin`、`bootloader/bootloader.signed.bin` 和对应的 `bluekey-flash.json`。产物和清单须来自**同一次成功的构建和签名**；只执行 `idf.py build` 不会刷新现有的签名文件。构建过程检查实际分区表、应用和启动器禁止自动永久写入的门控，以及生产版与测试代码的隔离。刷写与运行验收仍是单独步骤，按 [S3 板型说明](esp32-s3/README.md#构建与刷写)及[永久变更门槛](../../../AGENTS.md#real-hardware-gates-for-irreversible-changes)执行。不能直接使用通用的 `idf.py flash`。

### 容器与宿主机准备

ESP32 编译用乐鑫的[官方 ESP-IDF 镜像](https://docs.espressif.com/projects/esp-idf/en/v6.1/esp32/api-guides/tools/idf-docker-image.html)，固定标签 `espressif/idf:v6.1.1`。OrbStack 提供 Docker 运行环境，不提供 SDK。仓库没有自制 Dockerfile，也不需要 `docker build`。先启动 OrbStack 或 Docker Desktop；首次联网准备：

```sh
docker info
docker pull espressif/idf:v6.1.1
docker image inspect espressif/idf:v6.1.1 >/dev/null
```

脚本用 `--pull=never`，缺镜像时不会自动下载。编译容器把宿主机的 `firmware/` 挂到 `/project`，把根目录的 `tools/` 只读挂到 `/tools`，让 CMake 能调用分区、启动保护和发布隔离检查；编译结果直接落在宿主机的 `firmware/build/`。首次在空构建目录编译时，TinyUSB 等构建依赖可能还需联网下载；已有 SDK 镜像不等于构建依赖已经齐全。S3 的 Vault 还使用与 RP2350 共用的 LittleFS 2.11.3 源码。首次在宿主机运行 `python3 tools/bluekey_device.py --board esp32-s3 --only sdk-install` 准备镜像和锁定版本的 LittleFS；已有依赖可用 `--only sdk-check` 核对。

宿主机运行 Python 入口。正式签名和验签也在宿主机，需要 OpenSSL 以及通过 uv 跑的 `esptool==5.7.0`（提供 `espsecure`）；签名脚本不内置密钥解密逻辑，只直接读取明文私钥 PEM（文件路径，或设 `-` 从 `stdin` 管道传入）和独立指定的公钥文件。S3 构建时由宿主机调用 `espsecure digest-sbv2-public-key`，只把 32 字节摘要写入临时构建目录，SDK 容器不需要挂载密钥文件。签名前核对启动器中的摘要，验签时再次核对签名块与启动器。无板 `s3-profiles` 只用临时随机摘要对比配置，不签名、不发布。

### 签名密钥配置

四个密钥文件分别通过独立环境变量指定，不强制固定目录或文件名；未设置时各自回退到 `keys/secure-boot/` 下的默认文件名（该目录已被 `.gitignore` 忽略，不得提交到仓库）：

| 环境变量 | 用途 | 默认路径 |
|---|---|---|
| `BLUEKEY_S3_SIGNING_KEY` | ESP32-S3 签名私钥 PEM（或 `-` 表示从 `stdin` 读取） | `keys/secure-boot/bluekey-secure-boot.pem` |
| `BLUEKEY_S3_SIGNING_PUBKEY` | ESP32-S3 构建、签名和验签公钥 PEM（RSA-3072） | `keys/secure-boot/bluekey-secure-boot.pub.pem` |
| `BLUEKEY_RP2350_SIGNING_KEY` | RP2350 签名私钥 PEM（或 `-` 表示从 `stdin` 读取） | `keys/secure-boot/bluekey-rp2350-secure-boot.pem` |
| `BLUEKEY_RP2350_SIGNING_PUBKEY` | RP2350 验签公钥 PEM | `keys/secure-boot/bluekey-rp2350-secure-boot.pub.pem` |

如果私钥以加密方式离线保管，可以在宿主机自行解密后通过管道传入，避免明文私钥落盘：

```sh
# 示例：从标准输入读取 ESP32-S3 私钥 PEM 并签名
<你的解密命令> | BLUEKEY_S3_SIGNING_KEY=- \
  BLUEKEY_S3_SIGNING_PUBKEY=/path/to/s3.pub.pem \
  python3 tools/bluekey_device.py --board esp32-s3 --flash-mib 4 --profile production --only sign,verify
```

### UV 缓存不可写

先用 `uv cache dir` 确认正在用哪个目录。默认缓存不可写时，用 [`UV_CACHE_DIR`](https://docs.astral.sh/uv/concepts/cache/) 指向当前用户可写的临时目录。建议用环境变量，这样 Python 脚本再调用 uv 时也会继承：

```sh
export UV_CACHE_DIR="$(mktemp -d /tmp/bluekey-uv.XXXXXX)"
uv cache dir
# 安全的无设备示例：脚本自带依赖声明，不访问实机。
python3 -B tools/bluekey_regression.py --only python
```

每次用 `mktemp` 会得到空缓存。ESP32 构建和签名脚本对 `espsecure` 固定使用 `--offline`，所以换了空缓存后，先在**同一个目录**联网准备工具，再确认离线可用：

```sh
uv tool run --from 'esptool==5.7.0' espsecure --help
uv tool run --offline --from 'esptool==5.7.0' espsecure --help
```

没有网络时，改用已有依赖的可写缓存，或在联网时先填充这个缓存；仅设空目录不会让离线安装成功。不要用 `sudo` 或 `--no-cache` 试图解决离线缺包。若报错明确指向临时文件目录而非 uv cache，再单独把 `TMPDIR` 设到可写目录；两者不是一回事。

## ESP32：选哪个配置

建议使用上面的构建入口自动生成摘要。手工调用 `idf.py` 时，先在仓库根目录用同一 RSA-3072 公钥生成摘要，每次更换公钥都要重新生成。已有同版本本机 ESP-IDF 环境可在生成后进入 `firmware/`，跳过 Docker 命令。

```sh
mkdir -p firmware/build/manual-s3-production
uv tool run --offline --from 'esptool==5.7.0' espsecure digest-sbv2-public-key \
  --keyfile "${BLUEKEY_S3_SIGNING_PUBKEY:?}" --output firmware/build/manual-s3-production/bluekey-sbv2.bin
docker run --rm --pull=never -it \
  -v "$PWD/protocol/usb-identity.json:/protocol/usb-identity.json:ro" \
  -v "$PWD/firmware:/project" -v "$PWD/tools:/tools:ro" \
  -w /project espressif/idf:v6.1.1 bash
```

例如手工调试 S3 生产配置，不签名、不刷板。这个手工目录独立于日用产物，`idf.py` 不负责清理（无签名编译可改传 `-DBLUEKEY_UNSIGNED=ON`，此时无需准备 `bluekey-sbv2.bin`）：

```sh
idf.py -B build/manual-s3-production -DBLUEKEY_BOARD=esp32-s3 \
  -DBLUEKEY_FLASH_MIB=4 -DBLUEKEY_PROFILE=production \
  -DBLUEKEY_ALLOW_TEST_FIRMWARE=OFF build
```

| `BLUEKEY_PROFILE` | 基线之外加载的文件 | 使用要求 |
| --- | --- | --- |
| `production` | `sdkconfig.quiet.defaults` | 应用和二级启动器无日志，应用主／备用控制台和 NimBLE 日志关闭，无诊断或计时插装 |
| `development` | `sdkconfig.observability.defaults` | 串口日志及计时；签名、启动保护、传输默认值、布局和应用优化与生产一致 |
| `ble-regression` | `sdkconfig.observability.defaults` + `sdkconfig.ble-regression.defaults` | S3 专用，`build/ble-regression`，使用独立 BLE 身份 |
| `reset-regression` | `sdkconfig.observability.defaults` + `sdkconfig.reset-regression.defaults` | S3 专用，`build/reset-regression`，仅夹具保留配对 |

三个夹具配置必须显式加 `-DBLUEKEY_ALLOW_TEST_FIRMWARE=ON`，且各用各自的构建目录。物理插桩、单栈等实验另开清楚命名的目录；不设 `BLUEKEY_PROFILE`，显式指定本实验的 `SDKCONFIG`、所需 `SDKCONFIG_DEFAULTS`、板型和布局。不用实验配置覆盖日用目录。

配置来源只有三部分：板型与容量生成的 `bluekey-layout.defaults`、仓库的 `sdkconfig.defaults`（公共基线）、所选配置对应的覆盖文件。公共应用优化为 `-O2`，二级启动器使用 SDK 的体积优化。板型、布局和产品传输默认值不靠残留的本机配置决定。受管构建在临时目录生成 `sdkconfig.single-app` 和 `config/sdkconfig.h`，用于本次验证，不作为正式产物保留。输入变化或有人手改生成配置时，构建自动按受管配置重新生成；旧的 `firmware/sdkconfig` 不参与。SDK 升级或跨环境迁移时用新的构建目录，不能把旧缓存当作配置源。

BLE 基线保留现行配对行为：启用 LE Secure Connections、禁用旧式配对；不启用 NimBLE 额外严格模式，避免破坏现有配对。

## RP2350-Zero：独立构建

RP2350 使用 Pico SDK 2.2.0、TF-PSA-Crypto 1.0.0、LittleFS 2.11.3，与 ESP-IDF 配置无关。`firmware/boards/rp2350-zero/sdkconfig.h` 和 `tools/regression/vault_host/include/sdkconfig.h` 是公共源码所需的兼容头，不是可选择的 ESP32 配置。日用构建使用 `python3 tools/bluekey_device.py --board rp2350 --only build`，默认输出到 `firmware/build/rp2350-zero`，然后按 [RP2350 构建、签名和板级说明](rp2350/bluekey-production-protection-design.md#5-签名材料与自动化构建)签名或验收。`--only sdk-install` 下载锁定版本的 SDK 源码及子模块，不覆盖现有目录；ARM GCC、CMake、Ninja 和支持签名的 picotool 仍须预装。专用卡应用／CCID 夹具或不同 BOOTSEL 策略使用另一构建目录。

## ESP32 网页 USB 刷机与救援

桌面 Chrome／Edge 通过 Web Serial 连接设备的 ESP ROM，不需要主固件能运行。在 BlueKey 管理页打开「USB 刷机与救援」，选正确的 Flash 容量。网页没有芯片准入名单，已知旧布局仍按原容量核对；这不恢复旧板型的构建支持。先按住 BOOT、短按 RESET、再松开 BOOT，手动进入下载模式；写入中断后在确认布局不变的前提下，可重新进入 ROM，用同一签名镜像重刷应用。

- **刷写主固件**：选择本地签名应用，网页核对镜像目标与设备是否匹配，并检查布局和签名后只写应用分区，保留 Vault、设置、配对、引导和分区表。地址以 [ESP32 Flash 布局](esp32-flash-layout.md)为准。
- **手动启动**：刷写或擦除完成且安全状态复核通过后，网页关闭串口并提示松开 BOOT、短按 RESET。不通过 USB 发送复位；写入完成不等于启动通过。
- **清空设备数据**：这是独立的破坏性操作，须明确授权；网页这项操作会同时擦除已核对的系统 NVS（含板端配对）和 LittleFS Vault（含用户记录与 BlueKey 设置），不改当前应用、分区表、引导或永久位。只清 Vault 时不能用网页的整套清空数据操作。
- **适用限制**：网页拒绝已开 Secure Boot、已有已编程密钥用途、已启用 Flash Encryption 或无法核对板上分区表的设备。首次安装、旧布局迁移和受保护的设备走相应板型的已核对开发流程。安全下载模式不一定能读回校验；ROM 接受写入和应用正常启动分别确认，不能用生产静默版没有串口日志来判定启动失败。

网页的 esptool-js 已打包入仓；只有更新该依赖时才需在 `web/flash` 重建：

```sh
npm ci
./node_modules/.bin/esbuild esptool-js --bundle --format=esm --outfile=esptool.mjs
cp node_modules/esptool-js/LICENSE esptool-LICENSE
```

## ESP32 设备根与永久保护

- 构建、签名、刷写、升级、普通启动和测试均不触发实机永久保护开通。只有明确授权给指定板开通后，才单独使用开发工具。具体配置与门槛见 [S3 一次性永久保护](esp32-s3/README.md#一次性永久保护)和 [RP2350 实机开通门槛](rp2350/bluekey-production-protection-design.md#6-实机开通门槛)。签名私钥不进入固件。
- 已有 Vault 只使用原来认证绑定的根；根不可用时保留数据。新库优先选通过探测且已读写保护的 `HMAC_UP` 根槽，否则使用软件根。单槽保护不等于全局 eFuse 锁。换设备根用当前格式的备份／恢复，不用烧写硬件位来改变现有 Vault 的根。
