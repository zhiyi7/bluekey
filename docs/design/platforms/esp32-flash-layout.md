# ESP32 Flash 布局

S3 的用户记录和 BlueKey 设置加密后存入 LittleFS Vault（分区名 `vault`，类型 `data`，子类型 `littlefs`）。独立的系统 `nvs` 分区保留给 ESP-IDF 系统数据，例如射频校准和 NimBLE 配对，不存 Vault 记录。

## 4 MiB ESP32-S3

| 区域 | 起址 | 长度 | 内容 |
| --- | ---: | ---: | --- |
| 二级引导程序预留 | `0x000000` | 60 KiB | 已签名的 ESP-IDF 启动器 |
| 分区表 | `0x00F000` | 4 KiB | 固定布局 |
| `main` | `0x010000` | 1536 KiB | 唯一应用，类型 `app`、子类型 `factory` |
| `nvs` | `0x190000` | 48 KiB | ESP-IDF 系统数据与板端配对 |
| `vault` | `0x19C000` | 2448 KiB | LittleFS Vault，至 Flash 末尾 |

没有 `otadata`、独立 `phy_init` 或备用应用。射频初始化数据随固件编译。当前 Secure Boot V2 的 64 KiB 对齐及 4 KiB 签名扇区规则不变，这个分区最多容纳 1476 KiB 的签名镜像。

首次安装须使用配套的签名引导程序、分区表和签名应用。相同容量和地址的板若只有 Vault 子类型未更新，须同步分区表并单独授权初始化 Vault；旧 Vault 数据不能就地沿用，系统 `nvs` 无需擦除。非空且无法挂载的 Vault 不会被固件自动格式化。确认布局和 Vault 子类型都正确后，日常更新只写应用分区，不重写分区表或清数据。

## 8 MiB ESP32-S3

分区表位于 `0x010000`，系统 NVS 为 `0x011000`（48 KiB），`ota_0` 为 `0x020000`（1536 KiB），`vault` 从 `0x1A0000` 至 Flash 末尾，LittleFS Vault 容量为 6528 KiB。物理分区容量不等于客户端显示的可用容量。

[网页 USB 刷机与救援](firmware-build.md#esp32-网页-usb-刷机与救援) · [ESP32 设备根与永久保护](firmware-build.md#esp32-设备根与永久保护)
