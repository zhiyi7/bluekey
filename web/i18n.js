const STORAGE_KEY = "steadkey.lang";
const SUPPORTED_LOCALES = new Set(["zh", "en"]);

function normalizeLocale(value) {
    if (typeof value !== "string") return null;
    const lower = value.trim().toLowerCase();
    if (lower.startsWith("zh")) return "zh";
    if (lower.startsWith("en")) return "en";
    return null;
}

export function detectLocale(
    nav = typeof document === "undefined" ? undefined : (typeof navigator === "undefined" ? undefined : navigator),
    storage = typeof localStorage === "undefined" ? undefined : localStorage
) {
    try {
        const saved = storage?.getItem?.(STORAGE_KEY);
        if (saved && SUPPORTED_LOCALES.has(saved)) return saved;
    } catch {
        // Ignore storage errors (private mode / restricted environments).
    }
    if (!nav) return "zh";
    const candidates = [];
    if (Array.isArray(nav.languages) && nav.languages.length) {
        candidates.push(...nav.languages);
    }
    if (typeof nav.language === "string" && nav.language) {
        candidates.push(nav.language);
    }
    if (!candidates.length) return "zh";
    for (const candidate of candidates) {
        if (typeof candidate !== "string" || !candidate.trim()) continue;
        return candidate.trim().toLowerCase().startsWith("zh") ? "zh" : "en";
    }
    return "en";
}

let currentLocale = detectLocale();
const listeners = new Set();

export function getLocale() {
    return currentLocale;
}

export function isEnglish(locale = currentLocale) {
    return locale === "en";
}

export function setLocale(locale, { persist = true, storage = typeof localStorage === "undefined" ? undefined : localStorage } = {}) {
    const next = normalizeLocale(locale) ?? "en";
    if (persist) {
        try {
            storage?.setItem?.(STORAGE_KEY, next);
        } catch {
            // Ignore storage errors.
        }
    }
    const changed = next !== currentLocale;
    currentLocale = next;
    if (typeof document !== "undefined") {
        applyDomTranslations(document, next);
    }
    if (changed) {
        for (const listener of listeners) listener(next);
    }
    return currentLocale;
}

export function toggleLocale() {
    return setLocale(currentLocale === "zh" ? "en" : "zh");
}

export function onLocaleChange(listener) {
    listeners.add(listener);
    return () => listeners.delete(listener);
}

export function t(zh, en, locale = currentLocale) {
    return locale === "en" ? en : zh;
}

export const TRANSLATIONS = Object.freeze({
    zh: Object.freeze({
        "page.title.home": "SteadKey · 硬件安全密钥",
        "brand.sub.home": "硬件安全密钥",
        "topbar.device.title": "设备连接状态",
        "topbar.device.offline": "尚未连接",
        "topbar.lock": "锁定",
        "topbar.lock.aria": "锁定界面",
        "topbar.disconnect": "断开",
        "topbar.disconnect.aria": "断开连接",
        "topbar.lang.label": "EN",
        "topbar.lang.aria": "Switch to English",
        "topbar.lang.title": "Switch to English",

        "welcome.title": "常用手势",
        "welcome.g1.dt": "快速五击 BOOT",
        "welcome.g1.dd": "打开网页管理窗口，灯闪后点「进入管理」。",
        "welcome.g2.dt": "长按 BOOT 5 秒（ESP32-S3）",
        "welcome.g2.dd": "管理窗口外进入蓝牙配对，窗口内关闭蓝牙。",
        "welcome.g3.dt": "等待确认时短按",
        "welcome.g3.dd": "BOOT 或已配置的主按键都可以确认。",
        "welcome.g4.dt": "主按键快捷输入",
        "welcome.g4.dd": "未连 USB 时，单击、双击、三击或长按 3 秒可通过蓝牙发送已配置的文本。",
        "welcome.g5.dt": "USB 槽位",
        "welcome.g5.dd": "主按键短按触发槽 1，长按 3 秒触发槽 2；未设主按键则用 BOOT。",
        "welcome.cta.manage": "进入管理",
        "welcome.cta.flash": "Web Flasher",
        "welcome.f1.title": "通行密钥",
        "welcome.f1.desc": "支持 USB Passkey 注册和登录；ESP32-S3 在 Windows 上还可直接通过蓝牙无线使用。",
        "welcome.f2.title": "本地验证码",
        "welcome.f2.desc": "TOTP 在设备内计算，种子不会离开 SteadKey，网页只显示当前验证码。",
        "welcome.f3.title": "快捷输入",
        "welcome.f3.desc": "把按键手势变成常用文本，以蓝牙键盘发送到电脑。",
        "welcome.f4.title": "全加密存储",
        "welcome.f4.desc": "通行密钥、验证码种子和快捷文本都保存在设备的加密存储里。",
        "welcome.f5.title": "高安全性",
        "welcome.f5.desc": "支持安全启动、Flash 加密、PIN 和实体按键确认，敏感操作必须由你按下设备。",
        "welcome.f6.title": "Windows 与 Mac",
        "welcome.f6.desc": "支持桌面 Chrome / Edge 通过 USB 管理设备（ESP32-S3 另支持蓝牙）；Windows 支持原生蓝牙 FIDO2，macOS 使用 USB。",

        "lock.eyebrow": "设备已连接",
        "lock.title": "输入设备 PIN",
        "lock.desc": "解锁这次管理会话。PIN 只在这台电脑和 SteadKey 之间使用。",
        "lock.steps.aria": "设置流程",
        "lock.step1": "设置 PIN",
        "lock.step2": "短按确认",
        "lock.step3": "开始使用",
        "lock.unlock.label": "设备 PIN",
        "lock.unlock.placeholder": "输入 SteadKey 上的 PIN",
        "lock.unlock.reveal": "显示 PIN",
        "lock.unlock.submit": "解锁管理",
        "lock.unlock.note": "输错次数过多时设备会暂时锁定。管理会话在断开连接或复位后结束。",
        "lock.setup.new.label": "新设备 PIN",
        "lock.setup.new.placeholder": "至少 4 个字符",
        "lock.setup.new.reveal": "显示新 PIN",
        "lock.setup.new.rules": "至少 4 个字符，UTF-8 最多 63 字节",
        "lock.setup.repeat.label": "再次输入新 PIN",
        "lock.setup.repeat.placeholder": "再输入一次",
        "lock.setup.repeat.reveal": "显示确认 PIN",
        "lock.setup.submit": "设置 PIN 并继续",
        "lock.setup.note": "设置后请在设备上短按确认键，完成这次登录。",

        "nav.aria": "管理导航",
        "nav.group.device": "设备",
        "nav.device": "设备管理",
        "nav.lights": "自定义灯效",
        "nav.pin": "PIN 与安全",
        "nav.group.data": "数据",
        "nav.passkeys": "通行密钥",
        "nav.totp": "验证码",
        "nav.logins": "登录信息",
        "nav.cards": "支付卡",
        "nav.notes": "安全笔记",
        "nav.shortcuts": "快捷输入",
        "nav.group.maintenance": "维护",
        "nav.backup": "备份与恢复",
        "nav.reset": "清除数据",
        "nav.session.unlocked": "管理会话已解锁",

        "device.eyebrow": "设备",
        "device.title": "设备管理",
        "device.basic.title": "基本信息",
        "device.basic.desc": "支持蓝牙的设备会将名称同步到蓝牙广播，也会显示在系统的蓝牙设置里。",
        "device.name.label": "设备名称",
        "device.name.placeholder": "例如：我的 SteadKey",
        "device.name.hint": "最多 24 个 UTF-8 字节。",
        "device.click.label": "连击间隔",
        "device.click.unit": "毫秒",
        "device.click.hint": "两次按键之间超过这个时间，就不再算连击。",
        "device.key.label": "键盘报告间隔",
        "device.key.unit": "毫秒",
        "device.key.hint": "快捷输入发送每个字符之间的等待时间。",
        "device.confirm.label": "主按键",
        "device.confirm.hint": "尚未取得设备能力。",
        "device.save": "保存设置",
        "device.info.title": "设备信息",
        "device.info.desc": "只读信息，来自 SteadKey 当前运行状态。",
        "device.bonds.title": "已配对设备",
        "device.bonds.desc": "删除后该设备下次需要重新配对；删除当前连接的设备会立即断开。",

        "lights.eyebrow": "设备",
        "lights.title": "自定义灯效",
        "lights.hint": "修改只在点「保存灯效」后写入设备；「恢复默认」会直接写回。",
        "lights.reset": "恢复默认",
        "lights.save": "保存灯效",

        "pin.eyebrow": "安全",
        "pin.title": "PIN 与安全",
        "pin.cache.title": "Passkey PIN 缓存时间",
        "pin.cache.desc": "从通过 Passkey 的 PIN 验证时起计时。缓存期内尽可能不再需要输入 PIN；超过指定时间后，使用 Passkey 时需要再次输入 PIN。网页管理在连接期间保持解锁，也可以手动锁定。",
        "pin.cache.aria": "PIN 缓存时间",
        "pin.cache.none": "不缓存",
        "pin.cache.session": "直到断开连接",
        "pin.cache.custom": "自定义",
        "pin.cache.seconds": "缓存秒数",
        "pin.cache.save": "保存缓存设置",
        "pin.change.title": "更改 PIN",
        "pin.change.desc": "保存后当前管理会话会结束，需要用新 PIN 重新解锁。",
        "pin.change.old": "当前 PIN",
        "pin.change.old.reveal": "显示当前 PIN",
        "pin.change.new": "新 PIN",
        "pin.change.new.reveal": "显示新 PIN",
        "pin.change.new.hint": "至少 4 个字符，UTF-8 最多 63 字节。",
        "pin.change.repeat": "再次输入新 PIN",
        "pin.change.repeat.reveal": "显示确认 PIN",
        "pin.change.submit": "更改 PIN",
        "pin.about.title": "PIN 是怎么用的",
        "pin.about.li1": "解锁管理会话，也能在浏览器要求时用于设备身份验证。",
        "pin.about.li2": "设备只保存验证记录，不会保存 PIN 原文。",
        "pin.about.li3": "复位会锁定凭据存储，PIN 和配对记录都会保留。",
        "pin.about.li4": "忘记 PIN 后可从加密备份恢复数据，请保存备份文件和密码。",
        "pin.about.note": "PIN 走的是标准设备验证流程。网页不会把它保存到浏览器或写入磁盘。",

        "passkey.eyebrow": "数据",
        "passkey.title": "通行密钥",
        "passkey.refresh": "刷新列表",
        "passkey.card.title": "设备上的通行密钥",
        "passkey.card.desc": "这里只显示设备上已有的记录。",
        "passkey.empty.title": "尚未读取",
        "passkey.empty.desc": "打开此页面后会从设备读取已保存的通行密钥。",

        "totp.eyebrow": "数据",
        "totp.title": "验证码",
        "totp.password.btn": "验证码密码",
        "totp.refresh": "刷新",
        "totp.add": "添加验证码",
        "totp.unlock.title": "输入验证码密码",
        "totp.unlock.desc": "此设备的验证码已设置独立密码（与 Yubico Authenticator / ykman 共用）。",
        "totp.unlock.label": "验证码密码",
        "totp.unlock.placeholder": "输入验证码密码",
        "totp.unlock.reveal": "显示密码",
        "totp.unlock.submit": "解锁验证码",
        "totp.card.title": "当前验证码",
        "totp.card.desc": "默认无密码，进入页面直接显示；设置了密码需先验证。标记「需要按键」的条目点击后短按设备键查看。",
        "totp.empty.title": "尚未读取",
        "totp.empty.desc": "打开此页面后会自动读取设备上的验证码。",
        "totp.note.prefix": "支持 Base32 种子和 ",
        "totp.note.suffix": " 链接。粘贴链接可自动填写发行者、标题和验证码参数。",

        "item.eyebrow": "数据",
        "item.create": "新建",
        "item.refresh": "刷新",
        "item.revoke": "关闭本类授权",
        "item.grant.note": "每个分类分别由设备按键授权。当前固件只保留一个条目分类的查看令牌，因此切换分类可能使前一类授权失效。网页保留每类独立令牌并按设备响应处理；同时持有多类有效授权需要板端支持令牌并存。",
        "item.search.label": "在已授权目录中搜索",
        "item.summary.hint": "列表只包含摘要",
        "item.detail.aria": "条目详情",
        "item.back": "返回列表",
        "item.dialog.close": "关闭",

        "shortcut.eyebrow": "数据",
        "shortcut.title": "快捷输入",
        "shortcut.receiver.title": "键盘接收端",
        "shortcut.receiver.desc": "快捷输入只会发送到绑定的这台电脑。",
        "shortcut.bind.none": "未绑定",
        "shortcut.receiver.help": "绑定后，SteadKey 会以蓝牙键盘身份连接这台电脑。退出网页管理后，在文本编辑器里测试。",
        "shortcut.bind.btn": "绑定此电脑",
        "shortcut.list.title": "已添加的动作",
        "shortcut.list.desc": "每行是一个按键组合和它要发送的文本，改完点这一行的保存。",
        "shortcut.add": "添加动作",
        "shortcut.empty.title": "正在读取",
        "shortcut.empty.desc": "正在从设备读取所有已保存的快捷动作。",
        "shortcut.note": "没连 USB 时，主按键的单击、双击、三击和长按可向绑定电脑发送蓝牙快捷文本。USB 已连接时只使用独立的 Yubico 短按和长按槽，不回落到蓝牙；没有主按键时用 BOOT 触发 USB 槽。等待确认时两键都可用。",

        "backup.eyebrow": "维护",
        "backup.title": "备份与恢复",
        "backup.config.title": "配置备份和恢复",
        "backup.config.desc": "配置包括设备名称、连击间隔、键盘报告间隔、主按键、10 组灯效和 PIN 缓存时间；不包含通行密钥、验证码种子、快捷输入文本、PIN 和蓝牙配对。",
        "backup.config.export.title": "导出配置",
        "backup.config.export.desc": "下载 JSON 文件，方便在另一台 SteadKey 或重装后复制外观与按键设置。",
        "backup.config.export.btn": "导出配置",
        "backup.config.import.title": "导入配置",
        "backup.config.import.desc": "选择文件后会先填入表单预览，点「保存设置」或「保存灯效」才会写入。",
        "backup.config.import.pick": "选择配置文件",
        "backup.data.title": "数据备份和恢复",
        "backup.data.desc": "数据包括通行密钥、验证码种子、快捷输入文本、登录凭据、支付卡和安全笔记；不包含设备名称、灯效、按键设置、PIN、蓝牙配对以及硬件绑定的 USB 卡应用。",
        "backup.export.title": "导出加密备份",
        "backup.export.desc": "设置独立的备份密码后，下载由设备加密的文件。",
        "backup.export.password": "备份密码",
        "backup.export.password.hint": "至少 12 个字符。恢复备份时需要这条密码。",
        "backup.export.confirm": "确认备份密码",
        "backup.export.recovery": "跳过损坏记录（仅导出完好数据，并在下方列出遗漏）",
        "backup.export.omissions": "遗漏的记录",
        "backup.oath.label": "验证码密码（可选）",
        "backup.oath.hint": "仅在验证码设了独立密码时填写。",
        "backup.export.btn": "导出加密备份",
        "backup.restore.title": "从备份恢复",
        "backup.restore.desc": "只能恢复到用户数据为空的 SteadKey。不会覆盖已有条目，原 PIN、设置和蓝牙配对都会保留。",
        "backup.restore.file.label": "加密备份文件",
        "backup.restore.file.pick": "选择 .steadkey 文件",
        "backup.restore.password": "备份密码",
        "backup.restore.confirm": "我确认目标设备没有用户条目，准备导入这份备份。",
        "backup.restore.btn": "恢复备份",
        "backup.note": "备份通过验证后，设备逐条导入。若导入中断，已写入的条目会保留。请妥善保存备份密码。",
        "backup.exclusions.title": "以下项目不会包含在数据备份中，请按对应方式处理：",
        "backup.exclusions.cards": "PIV / OpenPGP 智能卡密钥与证书：按硬件安全规范私钥不可从设备导出，请在新设备上重新生成，或由 CA / 离线主密钥重新下发。",
        "backup.exclusions.u2f": "FIDO U2F 注册与计数器：U2F 绑定单台物理硬件及单调计数器，无法克隆迁移，请在对应网站将新设备重新添加为安全密钥。",
        "backup.exclusions.usbotp": "USB OTP 槽位配置（静态密码 / HMAC 挑战应答）：槽位内容经协议只写不可读且不包含在备份中，请使用 ykman 或配置工具重新写入新设备。",
        "backup.exclusions.device": "设备 PIN、验证码访问密码、蓝牙配对与外观/按键设置：各设备独立维护，需在新设备上单独设置；名称、按键与灯效可通过上方的「配置备份和恢复」迁移。",

        "reset.eyebrow": "维护",
        "reset.title": "清除数据",
        "reset.resume.btn": "继续未完成的清除…",
        "reset.note": "所有清除操作均需两步确认：先输入指定确认文字，再短按 SteadKey 上的确认键。按下设备确认键前可随时取消，不会改动任何数据。",

        "dialog.close": "关闭",
        "dialog.cancel": "取消",
        "dialog.confirm": "确认",

        "manage.title": "进入管理模式",
        "manage.desc": "先打开 SteadKey 的管理入口，再通过浏览器连接。连接后即可管理这台设备。",
        "manage.s1.title": "快速五击 BOOT",
        "manage.s1.desc": "指示灯闪烁后，USB 会暂时切换到管理模式，退出或超时后恢复。ESP32-S3 会自动开启蓝牙。",
        "manage.s2.title": "指示灯闪烁时连接设备",
        "manage.s2.desc": "ESP32-S3 支持蓝牙或 USB 连接；RP2350 需使用 USB 数据线。",
        "manage.s2.btn": "蓝牙连接",
        "manage.s2.usb": "USB 连接",
        "manage.s3.title": "在弹窗里选择 SteadKey",
        "manage.s3.desc": "USB 请选择 SteadKey Management。已授权的蓝牙设备可能直接连接。",
        "manage.s4.title": "输入 PIN 并短按确认",
        "manage.s4.desc": "首次使用会先设置 PIN；输入后短按设备确认登录。",
        "manage.note.prefix": "首次通过蓝牙连接时，非管理窗口期间长按 BOOT 5 秒即可进入系统配对（若蓝牙已关闭会自动开启）；带蓝牙开关的设备在管理窗口期间长按 BOOT 5 秒可关闭蓝牙。请使用桌面版 Chrome 或 Edge。命令行管理 FIDO 可用 ",
        "manage.note.suffix": "。",

        "totp.dialog.title": "添加验证码",
        "totp.dialog.desc": "输入 Base32 种子或粘贴 otpauth:// 链接。",
        "totp.dialog.issuer": "发行者（可选）",
        "totp.dialog.issuer.placeholder": "例如 GitHub",
        "totp.dialog.label": "标题",
        "totp.dialog.label.placeholder": "例如账号或邮箱",
        "totp.dialog.seed": "Base32 种子或 otpauth:// 链接",
        "totp.dialog.seed.reveal": "显示种子",
        "totp.dialog.algorithm": "算法",
        "totp.dialog.digits": "位数",
        "totp.dialog.period": "周期",
        "totp.dialog.period.unit": "秒",
        "totp.dialog.touch": "需要按键确认（查看验证码时需短按设备键）",
        "totp.dialog.save": "添加验证码",

        "totp.pw.title": "验证码密码",
        "totp.pw.desc": "与 Yubico Authenticator / ykman 共用同一套独立验证码密码，默认不设置密码。",
        "totp.pw.new": "新验证码密码",
        "totp.pw.new.placeholder": "输入新密码",
        "totp.pw.reveal": "显示密码",
        "totp.pw.confirm": "确认新密码",
        "totp.pw.confirm.placeholder": "再次输入新密码",
        "totp.pw.remove": "移除密码",
        "totp.pw.save": "保存密码",

        "shortcut.dialog.title": "添加快捷动作",
        "shortcut.dialog.desc": "只会列出还没有使用的按键组合。",
        "shortcut.dialog.slot": "按键组合",
        "shortcut.dialog.text": "要发送的文本",
        "shortcut.dialog.text.placeholder": "例如：SteadKey Works",
        "shortcut.dialog.text.hint": "仅支持可打印 ASCII 字符",
        "shortcut.dialog.save": "添加动作",

        "confirm.title": "确认操作",

        "reset.dialog.title": "确认清除",
        "reset.dialog.desc": "输入下方确认文字后，还需在设备上短按确认键才会执行。",
        "reset.dialog.label": "确认文字",
        "reset.dialog.prompt": "请输入：",
        "reset.dialog.placeholder": "在此输入上方显示的确认文字",
        "reset.dialog.hint": "不区分大小写，空格可省略。",
        "reset.dialog.submit": "下一步：在设备上按键确认",

        "pin.progress.aria": "正在加密",
        "pin.progress.title": "正在重新加密",
        "pin.progress.desc": "修改 PIN 需要重新加密设备上的凭据和验证码种子，请耐心等待。",
        "pin.progress.warning": "不要断电，也不要刷新页面。",
    }),
    en: Object.freeze({
        "page.title.home": "SteadKey · Hardware Security Key",
        "brand.sub.home": "Hardware Security Key",
        "topbar.device.title": "Device connection status",
        "topbar.device.offline": "Not connected",
        "topbar.lock": "Lock",
        "topbar.lock.aria": "Lock interface",
        "topbar.disconnect": "Disconnect",
        "topbar.disconnect.aria": "Disconnect device",
        "topbar.lang.label": "中文",
        "topbar.lang.aria": "切换到中文",
        "topbar.lang.title": "切换到中文",

        "welcome.title": "Common Gestures",
        "welcome.g1.dt": "Press BOOT five times quickly",
        "welcome.g1.dd": "Open the web management window, then click “Manage Device” when the LED blinks.",
        "welcome.g2.dt": "Hold BOOT for 5 seconds (ESP32-S3)",
        "welcome.g2.dd": "Enter BLE pairing outside the management window, or turn off BLE inside it.",
        "welcome.g3.dt": "Short press on prompt",
        "welcome.g3.dd": "Either BOOT or your configured main button can confirm.",
        "welcome.g4.dt": "Main button shortcuts",
        "welcome.g4.dd": "When USB is unplugged, single, double, triple click, or hold 3s sends configured text over BLE.",
        "welcome.g5.dt": "USB OTP slots",
        "welcome.g5.dd": "Main button short press triggers Slot 1, hold 3s triggers Slot 2; BOOT is used if no main button is set.",
        "welcome.cta.manage": "Manage Device",
        "welcome.cta.flash": "Web Flasher",
        "welcome.f1.title": "Passkeys",
        "welcome.f1.desc": "Register and sign in with passkeys over USB; ESP32-S3 also supports direct Bluetooth passkeys on Windows.",
        "welcome.f2.title": "On-Device TOTP",
        "welcome.f2.desc": "TOTP codes are computed inside SteadKey. Seeds never leave the device; the page only displays current codes.",
        "welcome.f3.title": "Quick Text Input",
        "welcome.f3.desc": "Turn button gestures into saved text snippets typed to your computer as a Bluetooth keyboard.",
        "welcome.f4.title": "Encrypted Storage",
        "welcome.f4.desc": "Passkeys, TOTP seeds, and shortcut snippets are kept in encrypted on-device storage.",
        "welcome.f5.title": "Hardware Security",
        "welcome.f5.desc": "Supports Secure Boot, Flash Encryption, PIN, and physical button confirmation for sensitive actions.",
        "welcome.f6.title": "Windows & Mac",
        "welcome.f6.desc": "Manage over USB in desktop Chrome or Edge (ESP32-S3 also supports Bluetooth); Windows supports native BLE FIDO2, while macOS uses USB.",

        "lock.eyebrow": "Device connected",
        "lock.title": "Enter device PIN",
        "lock.desc": "Unlock this management session. Your PIN is used only between this computer and SteadKey.",
        "lock.steps.aria": "Setup steps",
        "lock.step1": "Set PIN",
        "lock.step2": "Press to confirm",
        "lock.step3": "Ready to use",
        "lock.unlock.label": "Device PIN",
        "lock.unlock.placeholder": "Enter the PIN on your SteadKey",
        "lock.unlock.reveal": "Show PIN",
        "lock.unlock.submit": "Unlock",
        "lock.unlock.note": "Too many wrong attempts will temporarily lock the device. The session ends on disconnect or reset.",
        "lock.setup.new.label": "New device PIN",
        "lock.setup.new.placeholder": "At least 4 characters",
        "lock.setup.new.reveal": "Show new PIN",
        "lock.setup.new.rules": "At least 4 characters, up to 63 UTF-8 bytes",
        "lock.setup.repeat.label": "Repeat new PIN",
        "lock.setup.repeat.placeholder": "Enter it again",
        "lock.setup.repeat.reveal": "Show confirm PIN",
        "lock.setup.submit": "Set PIN and continue",
        "lock.setup.note": "After setting the PIN, short-press the confirm button on SteadKey to finish signing in.",

        "nav.aria": "Management navigation",
        "nav.group.device": "Device",
        "nav.device": "Device",
        "nav.lights": "LED Effects",
        "nav.pin": "PIN & Security",
        "nav.group.data": "Data",
        "nav.passkeys": "Passkeys",
        "nav.totp": "TOTP Codes",
        "nav.logins": "Logins",
        "nav.cards": "Cards",
        "nav.notes": "Secure Notes",
        "nav.shortcuts": "Shortcuts",
        "nav.group.maintenance": "Maintenance",
        "nav.backup": "Backup & Restore",
        "nav.reset": "Clear Data",
        "nav.session.unlocked": "Session unlocked",

        "device.eyebrow": "Device",
        "device.title": "Device Management",
        "device.basic.title": "General",
        "device.basic.desc": "On Bluetooth-enabled boards, the device name syncs to Bluetooth advertising and appears in system Bluetooth settings.",
        "device.name.label": "Device Name",
        "device.name.placeholder": "e.g., My SteadKey",
        "device.name.hint": "Up to 24 UTF-8 bytes.",
        "device.click.label": "Multi-click interval",
        "device.click.unit": "ms",
        "device.click.hint": "Presses spaced farther apart than this are not counted as a multi-click.",
        "device.key.label": "Keyboard report interval",
        "device.key.unit": "ms",
        "device.key.hint": "Delay between characters sent by Bluetooth shortcut typing.",
        "device.confirm.label": "Main button",
        "device.confirm.hint": "Device capabilities not loaded yet.",
        "device.save": "Save settings",
        "device.info.title": "Device Info",
        "device.info.desc": "Read-only status reported by SteadKey.",
        "device.bonds.title": "Paired Devices",
        "device.bonds.desc": "Removing a pairing requires re-pairing next time. Removing the active device disconnects immediately.",

        "lights.eyebrow": "Device",
        "lights.title": "LED Effects",
        "lights.hint": "Changes are written only after clicking “Save Effects”. “Restore Defaults” writes immediately.",
        "lights.reset": "Restore Defaults",
        "lights.save": "Save Effects",

        "pin.eyebrow": "Security",
        "pin.title": "PIN & Security",
        "pin.cache.title": "Passkey PIN cache duration",
        "pin.cache.desc": "Measured from the last successful passkey PIN verification. During the cache window, SteadKey avoids prompting for the PIN again where possible. Web management stays unlocked while connected, or can be locked manually.",
        "pin.cache.aria": "PIN cache duration",
        "pin.cache.none": "Do not cache",
        "pin.cache.session": "Until disconnected",
        "pin.cache.custom": "Custom",
        "pin.cache.seconds": "Cache seconds",
        "pin.cache.save": "Save cache setting",
        "pin.change.title": "Change PIN",
        "pin.change.desc": "Saving ends the current session. Unlock again with the new PIN.",
        "pin.change.old": "Current PIN",
        "pin.change.old.reveal": "Show current PIN",
        "pin.change.new": "New PIN",
        "pin.change.new.reveal": "Show new PIN",
        "pin.change.new.hint": "At least 4 characters, up to 63 UTF-8 bytes.",
        "pin.change.repeat": "Repeat new PIN",
        "pin.change.repeat.reveal": "Show confirm PIN",
        "pin.change.submit": "Change PIN",
        "pin.about.title": "How PIN works",
        "pin.about.li1": "Unlocks the management session and authenticates the device when requested by the browser.",
        "pin.about.li2": "The device stores only verification records, never the plaintext PIN.",
        "pin.about.li3": "Resetting locks the vault while keeping your PIN and Bluetooth pairings.",
        "pin.about.li4": "If you forget your PIN, you can restore from an encrypted backup. Keep the file and password safe.",
        "pin.about.note": "PIN verification uses the standard device flow. The web page never saves it to the browser or disk.",

        "passkey.eyebrow": "Data",
        "passkey.title": "Passkeys",
        "passkey.refresh": "Refresh",
        "passkey.card.title": "Stored passkeys",
        "passkey.card.desc": "Displays only the passkeys currently stored on the device.",
        "passkey.empty.title": "Not loaded",
        "passkey.empty.desc": "Saved passkeys are read from the device when you open this page.",

        "totp.eyebrow": "Data",
        "totp.title": "TOTP Codes",
        "totp.password.btn": "TOTP Password",
        "totp.refresh": "Refresh",
        "totp.add": "Add TOTP",
        "totp.unlock.title": "Enter TOTP password",
        "totp.unlock.desc": "This device has a separate TOTP password (shared with Yubico Authenticator / ykman).",
        "totp.unlock.label": "TOTP password",
        "totp.unlock.placeholder": "Enter TOTP password",
        "totp.unlock.reveal": "Show password",
        "totp.unlock.submit": "Unlock TOTP",
        "totp.card.title": "Current codes",
        "totp.card.desc": "No password is set by default. If set, unlock first. Entries marked “Touch required” need a short press on the device to reveal.",
        "totp.empty.title": "Not loaded",
        "totp.empty.desc": "Saved TOTP codes are loaded automatically when you open this page.",
        "totp.note.prefix": "Supports Base32 secrets and ",
        "totp.note.suffix": " links. Paste a link to fill issuer, label, and parameters automatically.",

        "item.eyebrow": "Data",
        "item.create": "New",
        "item.refresh": "Refresh",
        "item.revoke": "Revoke category access",
        "item.grant.note": "Each category requires a physical button confirmation. Current firmware keeps only one category view token at a time, so switching categories may invalidate the previous grant. The web app tracks tokens separately per category and handles device responses accordingly.",
        "item.search.label": "Search authorized directory",
        "item.summary.hint": "List shows summaries only",
        "item.detail.aria": "Item details",
        "item.back": "Back to list",
        "item.dialog.close": "Close",

        "shortcut.eyebrow": "Data",
        "shortcut.title": "Shortcuts",
        "shortcut.receiver.title": "Keyboard receiver",
        "shortcut.receiver.desc": "Shortcut text is sent only to the bound computer.",
        "shortcut.bind.none": "Not bound",
        "shortcut.receiver.help": "Once bound, SteadKey connects to this computer as a Bluetooth keyboard. Exit web management to test in a text editor.",
        "shortcut.bind.btn": "Bind this computer",
        "shortcut.list.title": "Saved actions",
        "shortcut.list.desc": "Each row maps a button gesture to the text it types. Click Save on that row after editing.",
        "shortcut.add": "Add action",
        "shortcut.empty.title": "Loading",
        "shortcut.empty.desc": "Reading saved shortcut actions from the device.",
        "shortcut.note": "When USB is unplugged, single, double, triple press, and hold on the main button send BLE shortcut text to the bound computer. When USB is connected, only the standalone Yubico short/long press slots are used (with BOOT if no main button is set). Either button confirms prompts.",

        "backup.eyebrow": "Maintenance",
        "backup.title": "Backup & Restore",
        "backup.config.title": "Configuration backup & restore",
        "backup.config.desc": "Includes device name, multi-click interval, keyboard report interval, main button, 10 LED effects, and PIN cache duration. Excludes passkeys, TOTP seeds, shortcut text, PIN, and Bluetooth pairings.",
        "backup.config.export.title": "Export config",
        "backup.config.export.desc": "Download a JSON file to copy LED and button settings to another SteadKey or after re-flashing.",
        "backup.config.export.btn": "Export config",
        "backup.config.import.title": "Import config",
        "backup.config.import.desc": "Selecting a file previews values in the form first. Click “Save settings” or “Save Effects” to write them.",
        "backup.config.import.pick": "Choose config file",
        "backup.data.title": "Data backup & restore",
        "backup.data.desc": "Includes passkeys, TOTP seeds, shortcut text, logins, payment cards, and secure notes. Excludes device name, LED effects, button settings, PIN, Bluetooth pairings, and hardware-bound USB card apps.",
        "backup.export.title": "Export encrypted backup",
        "backup.export.desc": "Set a dedicated backup password to download an archive encrypted by the device.",
        "backup.export.password": "Backup password",
        "backup.export.password.hint": "At least 12 characters. Required when restoring this backup.",
        "backup.export.confirm": "Confirm backup password",
        "backup.export.recovery": "Skip corrupted records (export only valid entries and list omissions below)",
        "backup.export.omissions": "Omitted records",
        "backup.oath.label": "TOTP password (optional)",
        "backup.oath.hint": "Only needed if a separate TOTP password is set.",
        "backup.export.btn": "Export encrypted backup",
        "backup.restore.title": "Restore from backup",
        "backup.restore.desc": "Restores only into a SteadKey with empty user data. Existing entries are never overwritten; current PIN, settings, and Bluetooth pairings are kept.",
        "backup.restore.file.label": "Encrypted backup file",
        "backup.restore.file.pick": "Choose .steadkey file",
        "backup.restore.password": "Backup password",
        "backup.restore.confirm": "I confirm the target device has no user entries and I want to import this backup.",
        "backup.restore.btn": "Restore backup",
        "backup.note": "After verifying the backup, the device imports entries one by one. If interrupted, already written entries remain. Store your backup password safely.",
        "backup.exclusions.title": "The following items are not included in data backups. Handle them as follows:",
        "backup.exclusions.cards": "PIV / OpenPGP smart card keys and certificates: By hardware security standards, private keys cannot be exported. Generate new keys on the target device or re-provision them from your CA or offline master key.",
        "backup.exclusions.u2f": "FIDO U2F registrations and counters: U2F is bound to a single physical key and monotonic counter and cannot be cloned. Re-register the new device with those websites or services.",
        "backup.exclusions.usbotp": "USB OTP slot configurations (static password / HMAC challenge-response): Slot contents are write-only over the protocol and excluded from backups. Re-program the slots on the new device using ykman or your provisioning tool.",
        "backup.exclusions.device": "Device PIN, TOTP password, Bluetooth pairings, and appearance/button settings: Managed independently per device and must be set up separately. Name, button, and LED settings can be migrated via Configuration Backup above.",

        "reset.eyebrow": "Maintenance",
        "reset.title": "Clear Data",
        "reset.resume.btn": "Resume unfinished reset…",
        "reset.note": "All reset operations require two steps: type the confirmation text, then short-press the confirm button on SteadKey. You can cancel anytime before pressing the button.",

        "dialog.close": "Close",
        "dialog.cancel": "Cancel",
        "dialog.confirm": "Confirm",

        "manage.title": "Enter Management Mode",
        "manage.desc": "Open SteadKey’s management window first, then connect from the browser to manage this device.",
        "manage.s1.title": "Press BOOT five times quickly",
        "manage.s1.desc": "When the LED blinks, USB temporarily switches to management mode until exit or timeout. ESP32-S3 also turns on Bluetooth.",
        "manage.s2.title": "Connect while the LED is blinking",
        "manage.s2.desc": "ESP32-S3 supports Bluetooth or USB; RP2350 requires a USB data cable.",
        "manage.s2.btn": "Bluetooth",
        "manage.s2.usb": "USB",
        "manage.s3.title": "Select SteadKey in the prompt",
        "manage.s3.desc": "For USB, choose SteadKey Management. Authorized Bluetooth devices may connect automatically.",
        "manage.s4.title": "Enter PIN and short-press to confirm",
        "manage.s4.desc": "First-time setup asks you to create a PIN, then short-press the device to confirm sign-in.",
        "manage.note.prefix": "For first-time Bluetooth pairing, hold BOOT for 5 seconds outside the management window (Bluetooth turns on automatically if off). On boards with a radio switch, hold BOOT for 5 seconds inside the window to turn Bluetooth off. Use desktop Chrome or Edge. For command-line FIDO management, use ",
        "manage.note.suffix": ".",

        "totp.dialog.title": "Add TOTP Code",
        "totp.dialog.desc": "Enter a Base32 secret or paste an otpauth:// link.",
        "totp.dialog.issuer": "Issuer (optional)",
        "totp.dialog.issuer.placeholder": "e.g. GitHub",
        "totp.dialog.label": "Label",
        "totp.dialog.label.placeholder": "e.g. account or email",
        "totp.dialog.seed": "Base32 secret or otpauth:// link",
        "totp.dialog.seed.reveal": "Show secret",
        "totp.dialog.algorithm": "Algorithm",
        "totp.dialog.digits": "Digits",
        "totp.dialog.period": "Period",
        "totp.dialog.period.unit": "sec",
        "totp.dialog.touch": "Require button press (short-press device to view code)",
        "totp.dialog.save": "Add TOTP",

        "totp.pw.title": "TOTP Password",
        "totp.pw.desc": "Shared with Yubico Authenticator / ykman. No password is set by default.",
        "totp.pw.new": "New TOTP password",
        "totp.pw.new.placeholder": "Enter new password",
        "totp.pw.reveal": "Show password",
        "totp.pw.confirm": "Confirm new password",
        "totp.pw.confirm.placeholder": "Enter new password again",
        "totp.pw.remove": "Remove password",
        "totp.pw.save": "Save password",

        "shortcut.dialog.title": "Add Shortcut Action",
        "shortcut.dialog.desc": "Only unused button gestures are listed.",
        "shortcut.dialog.slot": "Button gesture",
        "shortcut.dialog.text": "Text to send",
        "shortcut.dialog.text.placeholder": "e.g., SteadKey Works",
        "shortcut.dialog.text.hint": "Printable ASCII characters only",
        "shortcut.dialog.save": "Add action",

        "confirm.title": "Confirm Action",

        "reset.dialog.title": "Confirm Reset",
        "reset.dialog.desc": "After typing the confirmation text below, short-press the confirm button on SteadKey to execute.",
        "reset.dialog.label": "Confirmation text",
        "reset.dialog.prompt": "Type: ",
        "reset.dialog.placeholder": "Enter the confirmation text shown above",
        "reset.dialog.hint": "Case-insensitive; spaces optional.",
        "reset.dialog.submit": "Next: press confirm on device",

        "pin.progress.aria": "Encrypting",
        "pin.progress.title": "Re-encrypting",
        "pin.progress.desc": "Changing the PIN re-encrypts credentials and TOTP seeds on the device. Please wait.",
        "pin.progress.warning": "Do not unplug or refresh this page.",
    }),
});

export function msg(key, locale = currentLocale) {
    return TRANSLATIONS[locale]?.[key] ?? TRANSLATIONS.zh[key] ?? key;
}

export function applyDomTranslations(root = document, locale = currentLocale) {
    if (!root) return;
    if (root.documentElement) {
        root.documentElement.lang = locale === "en" ? "en" : "zh-CN";
    }
    const lookup = (key) => msg(key, locale);
    for (const el of root.querySelectorAll("[data-i18n]")) {
        el.textContent = lookup(el.dataset.i18n);
    }
    for (const el of root.querySelectorAll("[data-i18n-placeholder]")) {
        el.placeholder = lookup(el.dataset.i18nPlaceholder);
    }
    for (const el of root.querySelectorAll("[data-i18n-aria-label]")) {
        el.setAttribute("aria-label", lookup(el.dataset.i18nAriaLabel));
    }
    for (const el of root.querySelectorAll("[data-i18n-title]")) {
        el.title = lookup(el.dataset.i18nTitle);
    }
}
