# SteadKey Web 管理页

## Web 管理页部署

服务端只托管 `web/` 下的静态前端（推荐部署到 Cloudflare Pages 或任意支持 HTTPS 与正确 `.mjs` MIME 类型的静态托管平台）。首次更换 HTTPS 域名时，Chrome／Edge 需重新授权设备，旧域名和本地预览地址 `http://127.0.0.1:8766/` 的浏览器授权不会迁移。

发布时只包含 `web/` 的运行时文件，不发布测试文件（`*.test.*`）、依赖目录、固件或密钥：

- `/*.html`、`/*.css`、`/*.js`、`/*.mjs`、`/*.png`

发布后确认首页和修改过的资源均返回 HTTP 200；至少检查 `byte-format.mjs` 返回 JavaScript MIME（`application/javascript`），否则浏览器会拒绝执行模块。页面显示旧版本时先强制刷新，不必清除设备授权。

内置的 `web/flash` 刷机页已移除。线上管理页与刷机工具共用同一个 Cloudflare Worker 入口（`https://steadkey.zhiyi-25c.workers.dev`）：

- 入口页：`/`（含「进入管理」与「Web Flasher」两个入口按钮）
- 网页管理页（蓝牙 / USB）：`/manage/`（[SteadKey Web Manager](https://steadkey.zhiyi-25c.workers.dev/manage/)），由 `steadkey-web-flasher` 的 GitHub Actions 在 `web/**` 更新并推送到 `main` 时通过 `repository_dispatch` 自动拉取并部署，不在刷机仓库提交重复副本
- 在线刷机页：`/flash/`（[SteadKey Web Flasher](https://steadkey.zhiyi-25c.workers.dev/flash/)）

管理页支持中英双语，默认按浏览器语言显示，可通过右上角按钮切换并记忆在 `localStorage["steadkey.lang"]`（与入口页及刷机页共用）。

## 本机网页管理与排查

```bash
python3 -B web/server.py
```

在桌面版 Chrome 或 Edge 打开 [本机 SteadKey 管理页](http://127.0.0.1:8766/)。快速短按 BOOT 五次打开管理窗口（60 秒），灯闪后点击「进入管理」，选择对应通道并按页面提示输入 PIN：

- **蓝牙连接（Web Bluetooth，仅 ESP32-S3）**：使用 `carrier=1`。若蓝牙已关闭，五击会自动开启蓝牙并打开管理窗口；期间再长按 BOOT 5 秒可关闭蓝牙。
- **USB 连接（WebHID，支持 ESP32-S3 与 RP2350）**：使用 `carrier=2`。五击后 USB 暂时重新枚举为独立的 `SteadKey Management`（`0x1209:0x0004`），在浏览器弹窗中选择该设备即可连接。管理期间标准 USB 功能（FIDO、CCID、OTP）暂停；退出、锁定、断开连接或空闲/窗口超时（60 秒）后自动恢复日常 USB 配置。USB 通道不提供蓝牙键盘绑定或专用客户端中继。

**锁定与换 PIN**：蓝牙管理锁定后保留连接，重新五击 BOOT 并输入 PIN 解锁；USB 管理锁定后会主动断开并恢复日常 USB 功能，再次管理需重新五击 BOOT。网页换 PIN 成功后，板端自动开启新的 60 秒管理窗口，页面返回 PIN 输入界面；输入新 PIN 并短按确认后重新登录。S3 的按键和灯效见[板级操作手册](platforms/esp32-s3/README.md)，RP2350 见[RP2350 手册](platforms/rp2350/steadkey-production-protection-design.md)。已有服务时通过 `lsof -nP -iTCP:8766 -sTCP:LISTEN` 查到它，保存网页文件后刷新即可。修改 `web/server.py` 时才需要重启服务，可在原终端按 `Ctrl+C` 后重新执行启动命令。

**验证码**：Web 与 USB Yubico 客户端使用同一份 TOTP，各自可以独立解锁；网页计算验证码不返回种子。

**主按键**的可用选项和快捷输入槽位由板型能力决定。主按键负责快捷输入，BOOT 负责管理；等待确认时两键都可用。板型接线见 [S3 按键选项](platforms/esp32-s3/README.md)。

**已配对设备**列表来自板子当前的 BLE 绑定。删除某个绑定后会立即断开对应连接；删除当前电脑后，按该板型提供的配对流程重新连接。删除绑定不会清除通行密钥、PIN 或快捷文本。

**重置范围**：清用户数据也清主 PIN，保留设置、蓝牙配对和客户端登记；重置设置保留 PIN、用户条目和客户端登记，但清蓝牙配对；抹除全部同时清用户数据、设置、配对和客户端登记；使用软件根的设备会换新软件根，不改永久硬件保护。USB FIDO 重置清 FIDO2、U2F 和主 PIN，不清 OATH 等独立应用；有登录信息、支付卡、安全笔记或快捷条目时会拒绝，不顺带删除这些条目。

**配置备份**导出的是设备名称、按键及灯效等可导出的设置，不是整板设置快照，不含用户条目、PIN 或配对。网页导出 v4 JSON；导入按目标板能力校验，先预览再保存。符合灯效迁移条件的 v3 文件会用目标板默认值补齐新增灯效项，其他不支持的版本会被拒绝。

**删除通行密钥**需要两次确认，删除后不可撤销。

- 页面还是旧版本时，在该管理页用 `⌘⇧R` 强制刷新。蓝牙连接选错板子时，去 Chrome 的该站点权限撤销蓝牙设备授权，或在该页面开发者工具的 Application → Local Storage 删除 `steadkey.bluetoothDeviceId` 后刷新并重新选板。USB 连接需使用数据线与桌面版 Chrome／Edge，在弹窗中选择 `SteadKey Management`；若提示管理窗口已关闭或请求被拒，重新五击 BOOT 再连接。站点需保持 `http://127.0.0.1:8766/`，换成 `localhost` 会使用另一套站点授权。

### 数据备份与恢复

FIDO2 注册和断言的签名计数字段固定为 0，不写入设备存储或备份。曾以非零计数使用过的通行密钥应在网站重新注册。U2F 不受此变更影响。

网页只能直接导入 SteadKey v10 归档。若持有更名前的 BlueKey v10 备份（`.bluekey`），请保留原文件，先用[离线转换工具](../../tools/utilities/convert_bluekey_backup.py)生成 `.steadkey` 文件。导入前请查看工具对 `hmac-secret` 和 `largeBlobs` 的迁移警告。更早版本的归档不受支持。

- **范围**：加密 `.steadkey` 文件包含驻留通行密钥、FIDO2 `largeBlobs` 共享数组（空数组省略，恢复时拒绝覆盖已有非空数组）、TOTP、快捷条目、登录信息、支付卡和受支持的安全笔记。不包含非驻留凭据的设备级密钥、U2F、PIV、OpenPGP、USB OTP 槽、设备根、PIN、OATH 密码、设置、配对或客户端登记。它不是整板克隆；目标板不支持归档中某类条目时，导入可能在该条目处停止。
- **导出**：在已解锁的网页管理会话中设置独立备份密码并按键确认。密码至少 12 个字符，不超过 1,024 个 UTF-8 字节。有受密码保护的 TOTP 条目时，另用来源板的 OATH 密码授权。普通备份遇到读取错误会停止；勾选「恢复导出」也只跳过可定位且无法验证的坏记录，并列出遗漏，不会跳过缺少授权或其他读取故障。
- **导入**：网页只接受当前 v10 归档（最多 8 MiB），用原备份密码验证完整文件后才开始写入；备份含 TOTP 且目标已设 OATH 密码时，另需目标板的 OATH 密码。板端要求已解锁、可写、未在换主 PIN；开始前按键确认。空库是指备份覆盖的条目及其附属记录在两组都为空，不要求清除目标 PIN、设置、配对、客户端登记、OATH 密码或不属于归档范围的 USB 卡应用。
- **提交与中断**：恢复逐条提交，不覆盖、不整体回滚，也不续传。中断后已写入的条目会保留；先查看目标板，确认要从头恢复才清理相关数据，不能直接重放。收不到最后的确认时，重新连接后检查目标板；网页不会查询结果或自动重新开始恢复。
