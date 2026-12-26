# SteadKey 工具目录

从仓库根目录运行。日常命令和参数见[流水线快查](../docs/design/platforms/firmware-build.md#命令与参数快查)，不必直接执行内部脚本。

| 路径 | 谁调用、做什么 |
| --- | --- |
| `steadkey_device.py` | 日常设备入口：SDK、构建、签名、验签、设备信息和明确选择的设备操作。 |
| `steadkey_regression.py` | 回归入口。其分组实现在 `regression/`，包括 USB／BLE／客户端驱动、Python 和 Web 测试、主机 C 测试及夹具。实机组须从入口单独指定，不要拿内部驱动绕过参数门槛。 |
| `steadkey_protection.py` | 独立的一次性保护入口。硬件开通实现保留在这个文件，日常设备入口不调用它。 |
| `steadkey_shared/` | 多个入口共享的 Python 参数解析、宿主执行、Docker、板型、签名和验签实现，不是 CLI。 |
| `build_checks/` | 固件 CMake 或产物校验调用：查分区、禁止自动开通硬件保护、检查发布产物隔离。 |
| `generators/` | 维护者用的协议绑定和公共后缀表生成器。回归 `bindings` 调用协议生成器的只读检查。 |
| `utilities/` | 独立小工具，例如离线 RFC 6238 TOTP 计算（`totp_rfc6238.py`）和旧版 BlueKey v10 备份转 SteadKey v10 工具（`convert_bluekey_backup.py`），不属于三条流水线。 |

容器构建继续把整个 `tools/` 只读挂在 `/tools`；不要只挂某个子目录。测试用的本地 C 工程与桩在 `regression/`，不参与生产固件链接。
