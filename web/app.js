import { hexBytes } from "./byte-format.mjs";
import { UsbBoard } from "./usb.js";
import { Board, bytes, text, fields, join, pinBytes, pinConfirmationArguments, unlock, setPIN, changePIN, isPINConfigured } from "./transport.js";
import { BLUEKEY_STATUS_CODE, BlueKeyOp, BlueKeyBusinessOperation, BlueKeyPinOperation } from "./bluekey_protocol.generated.js";
import { BoardKeyPrompt } from "./board-prompt.js";
import { ItemClient, ItemManager } from "./items.js";
import {
    lightOrder, lightStepLimit, unavailablePin, supportsLightColor, validLightSequences,
    decodeLightTimings, encodeLightTimings, decodeBoardCapabilities, validConfirmPin,
    boardShortcutSlots, shortcutGestureLabel,
} from "./board-settings.js";
import {
    DEVICE_RESET_OPTIONS, getDeviceResetOption, getLocalizedDeviceResetOption, formatDeviceResetConfirmation,
    parseDeviceResetChallenge, parseDeviceResetStatus, deviceResetStageLabel,
    waitForDeviceResetExecution,
} from "./device-reset.js";
import {
    applyDomTranslations, getLocale, isEnglish, msg, onLocaleChange, t, toggleLocale,
} from "./i18n.js";

const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => Array.from(root.querySelectorAll(selector));

function syncMaintenanceNavLabel() {
    const label = $$("#workspace nav .nav-label")[2];
    if (label) label.textContent = msg("nav.group.maintenance");
}

applyDomTranslations(document);
syncMaintenanceNavLabel();

const settings = $("#settings");
const pinCacheForm = $("#pin-cache");
const pinCacheKey = 17;
const pinCacheDefaultSeconds = 300;
const pinCacheMaxSeconds = 2147483647;
let boardCapabilities = null;
let activeConfirmPin;
let lightsEditable = false;
let importedLights = false;
let shortcutSlots = [];

let lastDeviceInfo = null;
let lastBound = false;
let lastBonds = [];
let lastLightSequences = null;
let deviceState = "offline";

function applyBoardSettings(data) {
    boardCapabilities = decodeBoardCapabilities(data?.get(18));
    const confirm = data?.get(16);
    activeConfirmPin = validConfirmPin(boardCapabilities, confirm) ? confirm : undefined;
    const select = settings.elements.confirm;
    const choices = [unavailablePin, ...(boardCapabilities?.confirmPins ?? [])];
    select.replaceChildren(...(activeConfirmPin === undefined ? [new Option(t("不可用", "Unavailable"), "")]
        : choices.map((pin) => new Option(pin === unavailablePin ? t("不设置", "None") :
            `GPIO${pin}`, String(pin)))));
    select.disabled = activeConfirmPin === undefined || choices.length === 1;
    if (activeConfirmPin !== undefined) select.value = String(activeConfirmPin);
    $("#confirm-hint").textContent = activeConfirmPin === undefined
        ? t("未取得此设备的确认键能力，保留现有设置。", "Could not load button capabilities; keeping existing setting.")
        : choices.length === 1
            ? t("此设备没有可配置的主按键。", "This device has no configurable main button.")
            : t(
                "主按键用于快捷输入和 USB OTP 槽位。关闭主按键后，USB 槽由 BOOT 触发，蓝牙快捷输入停用。等待确认时，两键均可用。",
                "The main button triggers shortcuts and USB OTP slots. When disabled, BOOT triggers USB slots and BLE shortcuts are off. Both keys confirm prompts."
            );
    shortcutSlots = boardShortcutSlots(boardCapabilities, activeConfirmPin);
    const shortcutHint = $("#shortcut-capability");
    shortcutHint.textContent = activeConfirmPin === undefined
        ? t("未取得此设备的快捷键能力。", "Could not load shortcut button capabilities.")
        : shortcutSlots.length && activeConfirmPin === unavailablePin
            ? t("设置主按键后，才可在设备上触发快捷输入。", "Configure a main button to trigger shortcuts on the device.")
            : "";
    const sequences = boardCapabilities && decodeLightTimings(data?.get(9), boardCapabilities.mask);
    lastLightSequences = sequences;
    lightsEditable = !!(boardCapabilities?.mask && sequences);
    importedLights = false;
    const lightHint = $("#light-capability");
    lightHint.textContent = !boardCapabilities
        ? t("未取得此设备的灯效能力。", "Could not load LED capabilities.")
        : !boardCapabilities.mask
            ? t("此设备没有可配置的灯色。", "This device has no configurable LED colors.")
            : !sequences
                ? t("设备当前的灯效无法读取；可恢复板载默认灯效。", "Current LED effects could not be read. You can restore defaults.")
                : "";
    lightHint.hidden = !lightHint.textContent;
    shortcutHint.hidden = !shortcutHint.textContent;
    $("#lights").hidden = !lightsEditable;
    $("#lights-form button[type=submit]").disabled = !lightsEditable;
    $("#reset-lights").disabled = !boardCapabilities?.mask;
    applyLightTimings(sequences);
    syncLightTestButtons();
}

function slotDisplayLabel(slot) {
    return shortcutGestureLabel(slot.index, getLocale()) || slot.clickLabel;
}

const toastHost = $("#toasts");
const keyPrompt = new BoardKeyPrompt();
const toastDialogs = $$("dialog");
const lights = [
    { name: "配对窗口", nameEn: "Pairing window", desc: "未开管理窗口时，长按 BOOT 5 秒进入蓝牙配对（若蓝牙已关闭会自动打开）。", descEn: "Hold BOOT for 5 seconds outside the management window to enter Bluetooth pairing (turns Bluetooth on if off).", loop: true },
    { name: "配对成功", nameEn: "Pairing succeeded", desc: "新设备完成蓝牙配对和绑定。", descEn: "A new device completed Bluetooth pairing and bonding.", loop: false },
    { name: "配对超时", nameEn: "Pairing timed out", desc: "配对窗口到期仍未完成配对。", descEn: "Pairing window expired before pairing completed.", loop: false },
    { name: "等待确认", nameEn: "Waiting for touch", desc: "有登录或注册请求正在等待按确认键。", descEn: "A sign-in or registration request is waiting for button press.", loop: true },
    { name: "操作成功", nameEn: "Success", desc: "认证通过后的提示。", descEn: "Shown after successful authentication.", loop: false },
    { name: "认证失败", nameEn: "Failure", desc: "认证请求被拒绝、PIN 错误或超时。", descEn: "Request rejected, wrong PIN, or timed out.", loop: false },
    { name: "凭据写入", nameEn: "Credential saved", desc: "新通行密钥或更新后的凭据写入完成。", descEn: "A new or updated passkey was written.", loop: false },
    { name: "管理窗口", nameEn: "Management window", desc: "快速五击 BOOT 打开管理入口时（若蓝牙已关闭会自动打开；期间长按 BOOT 5 秒可关闭蓝牙）。", descEn: "5 quick presses on BOOT open the management window (turns Bluetooth on if off; hold 5s inside to turn it off).", loop: true },
    { name: "等待输入 PIN", nameEn: "Waiting for PIN", desc: "管理页已显示 PIN 输入框。", descEn: "The web page is showing the PIN prompt.", loop: true },
    { name: "PIN 冷却", nameEn: "PIN cooldown", desc: "连续输错后暂停接受新的 PIN 尝试。", descEn: "Temporarily paused after too many failed PIN attempts.", loop: false },
];
const lightName = (event) => isEnglish() ? event.nameEn : event.name;
const lightDesc = (event) => isEnglish() ? event.descEn : event.desc;
const colors = [
    { name: "橙", nameEn: "Orange", key: "orange" },
    { name: "白", nameEn: "White", key: "white" },
    { name: "红", nameEn: "Red", key: "red" },
    { name: "绿", nameEn: "Green", key: "green" },
    { name: "蓝", nameEn: "Blue", key: "blue" },
];
const colorName = (color) => isEnglish() ? color.nameEn : color.name;
let credentialCapacity = 512;
let board, lastDevice, token, busy, chooseDevice;
let confirmation;
let totpVisit;
let visibilityEpoch = 0;
let deviceName = "";
let editingTOTP = null;
let importedPinCacheSeconds;
let lastNotice = { text: "", at: 0 };
const itemClient = new ItemClient({
    getBoard: () => board,
    getToken: () => token,
    confirmOperation: (operation, args, label, isActive) => {
        if (!board || !token) throw Error(t("请先连接并解锁 BlueKey", "Connect and unlock BlueKey first"));
        const current = board;
        const session = token;
        return current.confirm(operation, args, session, label, (challenge, action, owner, proceed) =>
            waitForBoardConfirmation(challenge, action, owner, proceed, isActive));
    },
});
const itemNavLinks = $$("#workspace nav a[data-item-nav]");
const itemKindByHash = new Map(itemNavLinks.map((link) => [link.hash, Number(link.dataset.itemNav)]));
const itemHashByKind = new Map(itemNavLinks.map((link) => [Number(link.dataset.itemNav), link.hash]));
function itemKindForHash(hash) {
    if (hash === "#item-settings") return itemNavLinks[0] ? Number(itemNavLinks[0].dataset.itemNav) : 1;
    return itemKindByHash.get(hash);
}
const itemManager = new ItemManager({
    root: $("#item-settings"),
    client: itemClient,
    getBoard: () => board,
    getToken: () => token,
    confirm: (message) => ask(t("确认操作", "Confirm"), message, t("确认", "Confirm")),
    run,
    status,
    onCapabilities: (enabledKinds) => {
        for (const link of itemNavLinks) {
            const kind = Number(link.dataset.itemNav);
            link.hidden = Boolean(enabledKinds && !enabledKinds.has(kind));
        }
    },
    onKindUnsupported: (fallbackKind) => {
        const fallbackHash = itemHashByKind.get(fallbackKind);
        if (fallbackHash && location.hash !== fallbackHash) location.hash = fallbackHash;
    },
});

const icon = (name, className = "icon") => {
    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    svg.setAttribute("class", className);
    svg.setAttribute("aria-hidden", "true");
    const use = document.createElementNS("http://www.w3.org/2000/svg", "use");
    use.setAttribute("href", "#icon-" + name);
    svg.append(use);
    return svg;
};

function element(tag, className, content) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (content !== undefined) node.textContent = content;
    return node;
}

function status(message, error = false) {
    const region = $("#status");
    if (region.textContent !== message) region.textContent = message;
    if (!error && message === lastNotice.text && Date.now() - lastNotice.at < 1200) return;
    lastNotice = { text: message, at: Date.now() };
    showToast(message, error);
}

function raiseToastLayer() {
    if (typeof toastHost.showPopover !== "function") return;
    try {
        if (toastHost.matches(":popover-open")) toastHost.hidePopover();
        toastHost.showPopover();
    } catch {
        // Older browsers keep the normal fixed-position fallback.
    }
}

function placeToastHost() {
    const target = toastDialogs.find(dialog => dialog.open) ?? document.body;
    if (toastHost.parentElement === target) return;
    try {
        if (toastHost.matches(":popover-open")) toastHost.hidePopover();
    } catch {
        // The layer will be raised again below.
    }
    target.append(toastHost);
}

function hideToastLayerIfEmpty() {
    if (toastHost.children.length || typeof toastHost.hidePopover !== "function") return;
    try {
        if (toastHost.matches(":popover-open")) toastHost.hidePopover();
    } catch {
        // Ignore a browser that already dismissed the layer.
    }
}

function dismissToast(toast) {
    toast.classList.remove("show");
    setTimeout(() => {
        toast.remove();
        hideToastLayerIfEmpty();
    }, 220);
}

function showToast(message, error) {
    while (toastHost.children.length >= 4) toastHost.firstElementChild.remove();
    const toast = element("div", error ? "toast toast-error" : "toast");
    const body = element("span", "", message);
    const close = element("button", "toast-close");
    close.type = "button";
    close.setAttribute("aria-label", t("关闭提示", "Dismiss"));
    close.append(icon("x"));
    toast.append(icon(error ? "alert" : "info"), body, close);
    toastHost.append(toast);
    placeToastHost();
    raiseToastLayer();
    requestAnimationFrame(() => toast.classList.add("show"));
    const timer = setTimeout(() => dismissToast(toast), error ? 8000 : 3800);
    close.addEventListener("click", () => {
        clearTimeout(timer);
        dismissToast(toast);
    });
}

// Keep notifications above (and clickable inside) whichever modal is open.
for (const dialog of toastDialogs) {
    dialog.addEventListener("toggle", () => {
        if (dialog.open) {
            if (toastHost.children.length) {
                placeToastHost();
                raiseToastLayer();
            }
        } else if (toastHost.parentElement === dialog) {
            const hadToasts = toastHost.children.length > 0;
            try {
                if (toastHost.matches(":popover-open")) toastHost.hidePopover();
            } catch {
                // The layer will be raised again below when needed.
            }
            document.body.append(toastHost);
            if (hadToasts) raiseToastLayer();
        }
    });
}

function setDevice(label, state) {
    deviceState = state;
    $("#device").textContent = label;
    $("#device-pill").dataset.state = state;
}

function connectedDeviceName() {
    return (deviceName || "BlueKey") + (board instanceof UsbBoard ? " · USB" : t(" · 蓝牙", " · BLE"));
}

function deviceStatusLabel() {
    if (!board) return deviceState === "connecting" ? t("正在连接…", "Connecting…") : t("尚未连接", "Not connected");
    const base = connectedDeviceName();
    return token
        ? (isEnglish() ? `${base} · Unlocked` : `${base} · 已解锁`)
        : (isEnglish() ? `${base} · Connected` : `${base} · 已连接`);
}

function render() {
    const connected = Boolean(board);
    const unlocked = Boolean(token);
    $("#welcome").hidden = connected;
    $("#lock-view").hidden = !connected || unlocked;
    $("#workspace").hidden = !unlocked;
    $("#lock").hidden = !unlocked;
    $("#disconnect").hidden = !connected;
    $(".brand-sub").textContent = connected
        ? t("本机管理台", "Local Manager")
        : t("硬件安全密钥", "Hardware Security Key");
    document.title = connected
        ? t("BlueKey 管理", "BlueKey Manager")
        : t("BlueKey · 硬件安全密钥", "BlueKey · Hardware Security Key");
    setDevice(deviceStatusLabel(), connected ? (unlocked ? "online" : "locked") : deviceState);
    const firstSetup = board?.vaultPhase === 3;
    const unavailable = board?.vaultPhase === 4;
    $("#unlock").hidden = firstSetup || unavailable;
    $("#setup-pin").hidden = !firstSetup;
    $("#setup-steps").hidden = !firstSetup;
    $("#lock-eyebrow").textContent = firstSetup
        ? t("首次使用", "First-time setup")
        : unavailable
            ? t("需要检查", "Needs attention")
            : t("设备已连接", "Device connected");
    $(".lock-icon use").setAttribute("href", firstSetup ? "#icon-key" : unavailable ? "#icon-alert" : "#icon-lock");
    $("#pin-title").textContent = firstSetup
        ? t("创建你的设备 PIN", "Create your device PIN")
        : unavailable
            ? t("设备存储不可用", "Device storage unavailable")
            : t("输入设备 PIN", "Enter device PIN");
    $("#pin-description").textContent = firstSetup
        ? t(
            "这台 BlueKey 还没有 PIN。请设置一个新的设备 PIN，输入两次并记住它。",
            "This BlueKey does not have a PIN yet. Create a new PIN, enter it twice, and remember it."
        )
        : unavailable
            ? t(
                "设备无法打开凭据存储。已有数据已保留，请检查设备启动日志。",
                "The device could not open credential storage. Existing data is preserved; check the boot logs."
            )
            : t(
                "解锁这次管理会话。PIN 只在这台电脑和 BlueKey 之间使用。",
                "Unlock this management session. Your PIN is used only between this computer and BlueKey."
            );
    if (connected) $("#lock-device-name").textContent = connectedDeviceName();
}

function locked() {
    leaveTOTPPage(false);
    itemManager.clearSession();
    board?.clearManagementIdentity();
    token?.fill(0);
    token = undefined;
    if (board) board.backupTransportKey = undefined;
    testingEvent = null;
    applyBoardSettings(null);
    editingTOTP = null;
    if ($("#totp-dialog").open) $("#totp-dialog").close();
    if ($("#totp-password-dialog").open) $("#totp-password-dialog").close();
    resetDialogSettle?.({ cancelled: true });
    if ($("#reset-dialog").open) $("#reset-dialog").close();
    resetExpectingDisconnect = null;
    pendingResumeReset = null;
    $("#reset-resume-banner").hidden = true;
    $("#totp-unlock-card").hidden = true;
    $("#totp-unlock-form").reset();
    for (const list of ["#passkey-list", "#totp-list"]) $(list).replaceChildren();
    shortcuts.clear();
    shortcutsLoading = true;
    renderShortcutList();
    $("#passkey-count").textContent = isEnglish()
        ? `— · up to ${credentialCapacity} total`
        : "— · 本设备共可存储 " + credentialCapacity + " 个";
    $("#totp-count").textContent = "—";
    for (const input of $$('input[data-secret], input[type="password"]')) {
        input.value = "";
        if (input.type === "text") input.type = "password";
    }
    for (const button of $$('.reveal[aria-pressed="true"]')) {
        button.setAttribute("aria-pressed", "false");
        button.setAttribute("aria-label", t("显示内容", "Show value"));
    }
    $("#new-pin-count").textContent = isEnglish() ? "0 / 63 bytes" : "0 / 63 字节";
    $("#new-pin-count").classList.remove("is-over");
    lastDeviceInfo = null;
    lastBonds = [];
    lastBound = false;
    if (board) setDevice(deviceStatusLabel(), "locked");
    render();
    if (board) requestAnimationFrame(() => $(".lock-card form:not([hidden]) input[name='pin']")?.focus());
}

function disconnected() {
    board = undefined;
    deviceName = "";
    locked();
    setDevice(t("尚未连接", "Not connected"), "offline");
}

async function run(action) {
    if (busy) {
        status(t("正在处理上一个操作，请稍候", "Previous operation is still running; please wait"));
        return;
    }
    busy = true;
    $("#progress").hidden = false;
    const buttons = $$("main button:not(:disabled), .topbar button:not(:disabled)");
    buttons.forEach(button => { button.disabled = true; });
    try { await action(); }
    catch (error) {
        status(error.message || t("操作失败", "Operation failed"), true);
        if (error.code === 54 || error.code === 48) locked();
    } finally {
        busy = false;
        $("#progress").hidden = true;
        buttons.forEach(button => { button.disabled = false; });
        syncShortcutButtons();
    }
}

function click(selector, action) {
    $(selector).addEventListener("click", () => void run(action));
}

function submit(selector, action) {
    $(selector).addEventListener("submit", (event) => {
        event.preventDefault();
        void run(() => action(event.currentTarget));
    });
}

function manage(operation, args = [], ignoreMissing = false) {
    if (!board || !token) throw Error(t("请先连接并解锁", "Connect and unlock first"));
    const name = BlueKeyBusinessOperation[operation];
    if (!name) throw Error(t("未定义的 BlueKey 管理操作", "Undefined BlueKey management operation"));
    return board.sendManagement(name, fields([1, operation], [99, token], ...args), ignoreMissing);
}

function confirmManage(operation, args, label, isActive) {
    if (!board || !token) throw Error(t("请先连接并解锁", "Connect and unlock first"));
    const name = BlueKeyBusinessOperation[operation];
    if (!name) throw Error(t("未定义的 BlueKey 管理操作", "Undefined BlueKey management operation"));
    return board.confirm(name, fields([1, operation], [99, token], ...args),
        token, label, (challenge, action, session, proceed) =>
            waitForBoardConfirmation(challenge, action, session, proceed, isActive));
}

const cancelBoardConfirmation = () => { if (confirmation) confirmation.cancelled = true; };
document.addEventListener("visibilitychange", () => {
    if (document.hidden) {
        visibilityEpoch++;
        cancelBoardConfirmation();
        itemManager.hideSensitive();
    } else if (totpVisit?.grant && totpVisit.needsList) {
        const visit = totpVisit;
        schedule(() => activeTOTPVisit(visit) && showTOTP(true));
    } else if (itemKindForHash(location.hash) !== undefined && token) {
        const kind = itemKindForHash(location.hash);
        schedule(() => itemManager.selectKind(kind));
    }
});

window.addEventListener("pagehide", () => {
    cancelBoardConfirmation();
    const current = board;
    if (!current) return;
    if (token && !current.pending) void manage(16).catch(() => {});
    current.disconnect();
    disconnected();
});

function requireVisibleTransfer(epoch) {
    if (document.hidden || epoch !== visibilityEpoch) {
        throw Error(t("页面离开前台，传输已中止。", "Page left the foreground; transfer aborted."));
    }
}

async function waitForBoardConfirmation(challenge, label, session, proceed, isActive = () => true) {
    const current = board;
    const { identityToken, managementToken } = session ?? {};
    const id = challenge.get(90);
    const remaining = challenge.get(91);
    if (!(id instanceof Uint8Array) || id.length !== 16 || !Number.isInteger(remaining) ||
        remaining < 1 || remaining > 90000) {
        throw Error(t("设备返回了无效的按键确认请求", "Device returned an invalid button confirmation request"));
    }
    const control = operation => current.send(BlueKeyPinOperation[operation],
        pinConfirmationArguments(operation, id, identityToken, managementToken));
    const waiting = { cancelled: false };
    confirmation = waiting;
    const deadline = Date.now() + remaining;
    let lastActive = Date.now();
    let continued = false;
    function checkActive() {
        const now = Date.now();
        if (waiting.cancelled || document.hidden || current !== board || !isActive() || now - lastActive > 3000) {
            throw Error(isEnglish() ? `${label} aborted. Please try again.` : label + "已中止，请重新发起");
        }
        if (now >= deadline) {
            throw Error(isEnglish() ? `${label} timed out waiting for button press. Please try again.` : label + "等待按键超时，请重新发起");
        }
        lastActive = now;
    }
    try {
        checkActive();
        keyPrompt.open({ action: label, total: remaining, onCancel: cancelBoardConfirmation });
        for (;;) {
            checkActive();
            keyPrompt.update(deadline - Date.now());
            await new Promise(resolve => setTimeout(resolve, 350));
            checkActive();
            const state = await control(11);
            checkActive();
            if (state.get(92) === true) {
                continued = true;
                keyPrompt.close();
                status(isEnglish() ? `Confirmed on device. Running: ${label}` : "设备已确认，正在" + label);
                return await proceed(id);
            }
        }
    } finally {
        confirmation = undefined;
        keyPrompt.close();
        if (!continued && current === board && current.connected) {
            await control(12).catch(() => {});
        }
    }
}

/* ---------- confirm dialog ---------- */

const confirmDialog = $("#confirm-dialog");
let confirmResolve = null;

function settleConfirm(value) {
    if (!confirmDialog.open) return;
    confirmDialog.close();
    const resolve = confirmResolve;
    confirmResolve = null;
    resolve?.(value);
}

function ask(title, message, confirmLabel = t("确认", "Confirm")) {
    $("#confirm-title").textContent = title;
    $("#confirm-text").replaceChildren(...(Array.isArray(message) ? message : [message]));
    $("#confirm-ok").textContent = confirmLabel;
    confirmDialog.showModal();
    return new Promise(resolve => { confirmResolve = resolve; });
}

$("#confirm-ok").addEventListener("click", () => settleConfirm(true));
$("#confirm-cancel").addEventListener("click", () => settleConfirm(false));
$("#confirm-x").addEventListener("click", () => settleConfirm(false));
confirmDialog.addEventListener("cancel", (event) => {
    event.preventDefault();
    settleConfirm(false);
});

/* ---------- navigation ---------- */

const navLinks = $$("#workspace nav a");
const workspacePanels = $$("#workspace .panels > section");

function panelForNavLink(link) {
    return link.dataset.itemNav ? $("#item-settings") : $(link.hash);
}

function selectPanel() {
    const matched = navLinks.find(link => link.hash === location.hash && !link.hidden);
    const legacyItem = !matched && location.hash === "#item-settings"
        ? itemNavLinks.find(link => !link.hidden) : undefined;
    const selected = matched ?? legacyItem ?? navLinks.find(link => !link.hidden) ?? navLinks[0];
    const selectedPanel = panelForNavLink(selected);
    for (const link of navLinks) {
        if (link === selected) link.setAttribute("aria-current", "page");
        else link.removeAttribute("aria-current");
    }
    for (const panel of workspacePanels) {
        panel.toggleAttribute("data-active", panel === selectedPanel);
    }
    if (selected?.dataset.itemNav) {
        itemManager.setKind(Number(selected.dataset.itemNav));
    }
}

function loadSelectedList() {
    if (!token) return;
    if (location.hash === "#passkey-settings") schedule(showPasskeys);
    if (location.hash === "#totp-settings") {
        const visit = totpVisit ??= {};
        schedule(() => activeTOTPVisit(visit) && showTOTP());
    }
    if (location.hash === "#shortcut-settings") schedule(readAllShortcuts);
    if (location.hash === "#reset-settings") schedule(refreshResetStatus);
    const itemKind = itemKindForHash(location.hash);
    if (itemKind !== undefined) schedule(() => itemManager.selectKind(itemKind));
}

function schedule(action) {
    if (busy) {
        const current = token;
        setTimeout(() => {
            if (token && token === current) schedule(action);
        }, 220);
        return;
    }
    void run(action);
}

window.addEventListener("hashchange", (event) => {
    const nextHash = new URL(event.newURL).hash;
    if (nextHash !== "#totp-settings") leaveTOTPPage();
    if (itemKindForHash(nextHash) === undefined) itemManager.hideSensitive();
    selectPanel();
    render();
    window.scrollTo(0, 0);
    loadSelectedList();
});

/* ---------- password reveal ---------- */

for (const button of $$(".reveal")) {
    button.addEventListener("click", () => {
        const input = button.closest(".input-wrap")?.querySelector("input");
        if (!input) return;
        const show = input.type === "password";
        input.type = show ? "text" : "password";
        button.setAttribute("aria-pressed", String(show));
        button.setAttribute("aria-label", show ? t("隐藏内容", "Hide value") : t("显示内容", "Show value"));
    });
}

function resetFileLabel(input) {
    const label = input?.closest(".file-field")?.querySelector(".file-name");
    if (!label) return;
    const key = label.dataset.i18n;
    label.textContent = key ? msg(key) : "";
}

for (const input of $$('input[type="file"]')) {
    const label = input.closest(".file-field")?.querySelector(".file-name");
    if (!label) continue;
    input.addEventListener("change", () => {
        const file = input.files?.[0];
        if (file) label.textContent = file.name;
        else resetFileLabel(input);
    });
}

/* ---------- lighting editor ---------- */

const lightState = lights.map(() => ({
    repeats: 0, steps: [],
    summary: null, list: null, empty: null, repeatsInput: null, add: null, defaultPreview: null,
}));

let testingEvent = null;
const lightTestButtons = [];

function syncLightTestButtons() {
    lightTestButtons.forEach((button, index) => {
        const active = testingEvent === index;
        button.disabled = !lightsEditable;
        button.textContent = active ? t("停止", "Stop") : t("测试", "Test");
        button.classList.toggle("btn-primary", active);
        button.classList.toggle("btn-quiet", !active);
    });
}

async function toggleLightTest(index) {
    if (!lightsEditable) return;
    if (testingEvent === index) {
        await manage(27);
        testingEvent = null;
    } else {
        await manage(26, [[2, lightOrder[index]]]);
        testingEvent = index;
    }
    syncLightTestButtons();
}

function lightAction(name, label, onClick, disabled = false, rotation = "") {
    const button = element("button", "icon-btn");
    button.type = "button";
    button.setAttribute("aria-label", label);
    button.title = label;
    button.disabled = disabled;
    const glyph = icon(name);
    if (rotation) glyph.classList.add(rotation);
    button.append(glyph);
    button.addEventListener("click", onClick);
    return button;
}

function syncLightSummary(index) {
    const state = lightState[index];
    state.summary.replaceChildren(...state.steps.map((step) => {
        const dot = element("span", "mini-dot c-" + colors[step.color].key);
        dot.classList.add("is-on");
        return dot;
    }));
    state.empty.hidden = state.steps.length > 0;
    state.add.disabled = !lightsEditable || state.steps.length >= lightStepLimit;
    state.repeatsInput.disabled = !lightsEditable;
    const minimum = lights[index].loop || !state.steps.length ? 0 : 1;
    if (state.repeats < minimum) state.repeats = minimum;
    state.repeatsInput.min = String(minimum);
    state.repeatsInput.value = String(state.repeats);
}

function buildLightStep(index, position) {
    const state = lightState[index];
    const step = state.steps[position];
    const row = element("div", "light-row light-step");

    const colorCell = element("div", "light-color");
    const select = document.createElement("select");
    select.className = "light-select";
    colors.forEach((color, bit) => {
        if (supportsLightColor(boardCapabilities?.mask, bit)) {
            select.append(new Option(colorName(color), String(bit), false, bit === step.color));
        }
    });
    select.setAttribute("aria-label", isEnglish()
        ? `${lightName(lights[index])} · Step ${position + 1} color`
        : `${lightName(lights[index])} · 第 ${position + 1} 步颜色`);
    const swatch = element("span", "swatch c-" + colors[step.color].key);
    select.addEventListener("change", () => {
        state.steps[position].color = Number(select.value);
        swatch.className = "swatch c-" + colors[state.steps[position].color].key;
        syncLightSummary(index);
    });
    colorCell.append(swatch, select);

    const number = (key, label, min, max) => {
        const cell = element("label", "cell-num cell-" + key);
        const input = document.createElement("input");
        input.type = "number";
        input.min = String(min);
        input.max = String(max);
        input.required = true;
        input.value = String(step[key]);
        input.setAttribute("aria-label", isEnglish()
            ? `${lightName(lights[index])} · Step ${position + 1} ${label}`
            : `${lightName(lights[index])} · 第 ${position + 1} 步${label}`);
        input.addEventListener("input", () => {
            state.steps[position][key] = Number(input.value);
        });
        cell.append(element("span", "cell-label", label), input);
        return cell;
    };

    const actions = element("div", "light-actions");
    actions.append(
        lightAction("chevron", t("上移", "Move up"), () => moveLightStep(index, position, -1), position === 0, "icon-up"),
        lightAction("chevron", t("下移", "Move down"), () => moveLightStep(index, position, 1), position === state.steps.length - 1, "icon-down"),
        lightAction("trash", t("删除这一步", "Remove step"), () => removeLightStep(index, position)),
    );

    row.append(colorCell, number("on", t("亮灯（ms）", "On (ms)"), 10, 5000), number("off", t("间隔（ms）", "Off (ms)"), 0, 5000), actions);
    return row;
}

function renderLightSteps(index) {
    const state = lightState[index];
    state.list.replaceChildren(...state.steps.map((_, position) => buildLightStep(index, position)));
    syncLightSummary(index);
}

function moveLightStep(index, position, delta) {
    const steps = lightState[index].steps;
    const target = position + delta;
    if (target < 0 || target >= steps.length) return;
    [steps[position], steps[target]] = [steps[target], steps[position]];
    renderLightSteps(index);
}

function removeLightStep(index, position) {
    lightState[index].steps.splice(position, 1);
    renderLightSteps(index);
}

function addLightStep(index) {
    const state = lightState[index];
    if (!lightsEditable || state.steps.length >= lightStepLimit) return;
    const supported = colors.map((_, color) => color).filter(color => supportsLightColor(boardCapabilities.mask, color));
    const last = state.steps.at(-1);
    const defaults = boardCapabilities.defaultLights[index].steps[0];
    state.steps.push({
        color: last ? supported[(supported.indexOf(last.color) + 1) % supported.length] : defaults?.color ?? supported[0],
        on: last?.on ?? defaults?.on ?? 130,
        off: last?.off ?? defaults?.off ?? 130,
    });
    renderLightSteps(index);
}

function buildLightEvents() {
    const host = $("#lights");
    host.replaceChildren();
    lights.forEach((event, index) => {
        const state = lightState[index];
        const group = element("section", "light-event");

        const head = element("div", "light-event-head");
        const copy = element("div");
        copy.append(element("h3", "", lightName(event)), element("p", "", lightDesc(event)));

        const side = element("div", "light-event-side");
        const summary = element("div", "light-summary");
        summary.setAttribute("aria-hidden", "true");
        const test = document.createElement("button");
        test.type = "button";
        test.className = "btn btn-quiet btn-sm";
        test.textContent = t("测试", "Test");
        test.addEventListener("click", () => void run(() => toggleLightTest(index)));
        lightTestButtons[index] = test;
        side.append(summary, test);
        head.append(copy, side);
        group.append(head);

        const table = element("div", "light-table");
        const headRow = element("div", "light-row light-head");
        for (const label of [t("颜色", "Color"), t("亮灯（ms）", "On (ms)"), t("间隔（ms）", "Off (ms)"), ""]) {
            headRow.append(element("span", "", label));
        }
        const list = element("div", "light-steps");
        const empty = element("p", "light-empty", t("这个事件目前不亮灯。点「添加一步」开始。", "No LED pattern set for this event. Click “Add step” to start."));
        table.append(headRow, list, empty);

        const foot = element("div", "light-foot");
        const repeatField = element("label", "light-repeat");
        const repeatsInput = document.createElement("input");
        repeatsInput.type = "number";
        repeatsInput.min = event.loop ? "0" : "1";
        repeatsInput.max = "99";
        repeatsInput.required = true;
        repeatsInput.value = String(state.repeats);
        repeatsInput.setAttribute("aria-label", isEnglish() ? `${lightName(event)} · Repeat count` : `${lightName(event)} · 总循环次数`);
        repeatsInput.addEventListener("input", () => {
            state.repeats = Number(repeatsInput.value);
        });
        repeatField.append(
            element("span", "", t("总循环次数", "Repeats")),
            repeatsInput,
            element("em", "", event.loop ? t("0 = 循环到状态结束", "0 = loop until state ends") : t("1–99 次", "1–99 times")),
        );
        const add = document.createElement("button");
        add.type = "button";
        add.className = "btn btn-quiet btn-sm";
        add.append(icon("plus"), document.createTextNode(t("添加一步", "Add step")));
        add.addEventListener("click", () => addLightStep(index));
        foot.append(repeatField, add);

        state.summary = summary;
        state.list = list;
        state.empty = empty;
        state.repeatsInput = repeatsInput;
        state.add = add;

        state.defaultPreview = element("p", "muted light-default");
        group.append(table, foot, state.defaultPreview);
        host.append(group);
        renderLightSteps(index);
    });
}
buildLightEvents();

function renderLightDefaultPreview(state, index) {
    const defaults = boardCapabilities?.defaultLights[index];
    state.defaultPreview.hidden = !defaults;
    if (!defaults) return;
    let summary;
    if (isEnglish()) {
        const steps = defaults.steps.map(({ color, on, off }) => `${colorName(colors[color])} ${on} ms / off ${off} ms`);
        const repeats = defaults.repeats ? `${defaults.repeats}×` : "loop until state ends";
        summary = steps.length ? `${steps.join(" → ")} (${repeats})` : "Off";
    } else {
        const steps = defaults.steps.map(({ color, on, off }) => `${colorName(colors[color])}灯 ${on} ms / 间隔 ${off} ms`);
        const repeats = defaults.repeats ? `${defaults.repeats} 次` : "循环到状态结束";
        summary = steps.length ? `${steps.join(" → ")}（${repeats}）` : "不亮灯";
    }
    state.defaultPreview.replaceChildren(
        element("span", "light-default-label", t("板载默认", "Board default")),
        element("span", "", summary),
    );
}

function applyLightTimings(sequences) {
    lightState.forEach((state, index) => {
        state.repeats = sequences?.[index].repeats ?? 0;
        state.steps = sequences?.[index].steps.map((step) => ({ ...step })) ?? [];
        renderLightSteps(index);
        renderLightDefaultPreview(state, index);
    });
}

async function readSettings() {
    await readDeviceInfo();
    const data = await manage(1);
    importedPinCacheSeconds = undefined;
    const pinCacheSeconds = data.get(pinCacheKey);
    const supportsPinCache = pinCacheSeconds !== undefined;
    $("#pin-cache-options").disabled = !supportsPinCache;
    pinCacheForm.elements.save.disabled = !supportsPinCache;
    showPinCacheSettings(pinCacheSeconds ?? pinCacheDefaultSeconds);
    const name = data.get(1);
    deviceName = name || deviceName;
    settings.elements.name.value = name;
    settings.elements.click.value = data.get(6);
    settings.elements.key.value = data.get(7);
    applyBoardSettings(data);
    const bound = Boolean(data.get(8));
    lastBound = bound;
    renderBindState();
    setDevice(deviceStatusLabel(), "online");
    await readBonds();
}

function renderBindState() {
    const bindState = $("#bind-state");
    bindState.textContent = lastBound ? t("已绑定此电脑", "Bound to this computer") : t("未绑定", "Not bound");
    bindState.className = lastBound ? "pill pill-success" : "pill";
}

function renderBonds(peers) {
    const list = $("#bond-list");
    if (!peers.length) {
        list.replaceChildren(element("p", "bond-empty", t("暂无已配对设备", "No paired devices")));
        return;
    }
    list.replaceChildren(...peers.map((peer) => {
        const address = hexBytes(peer.subarray(1), ":").toUpperCase();
        const row = element("div", "bond-row");
        const label = element("span", "bond-address", address);
        const remove = element("button", "btn btn-quiet", t("删除", "Remove"));
        remove.type = "button";
        remove.addEventListener("click", () => void run(async () => {
            if (!(await ask(
                t("删除配对", "Remove pairing"),
                isEnglish()
                    ? `Remove pairing for ${address}? That device will need to re-pair next time.`
                    : `删除 ${address} 的配对记录？该设备下次需要重新配对。`,
                t("删除", "Remove")
            ))) return;
            await manage(22, [[2, peer]]);
            status(t("已删除配对", "Pairing removed"));
            await readBonds();
        }));
        row.append(label, remove);
        return row;
    }));
}

async function readBonds() {
    if (!token) return;
    try {
        const data = await manage(21);
        lastBonds = data.get(1) ?? [];
        renderBonds(lastBonds);
    } catch (error) {
        status(error.message, true);
    }
}

function renderDeviceInfo(info) {
    if (!info) return;
    const mac = info.get(9);
    const uptime = Number(info.get(16)) || 0;
    const hours = Math.floor(uptime / 3600);
    const minutes = Math.floor((uptime % 3600) / 60);
    const seconds = uptime % 60;
    const yes = (value) => value ? t("是", "Yes") : t("否", "No");
    const formatSpace = (bytes) => {
        if (!Number.isFinite(bytes)) return "—";
        const kb = bytes / 1024;
        const human = kb >= 1024 ? (kb / 1024).toFixed(2) + " MB" : Math.round(kb) + " KB";
        return isEnglish()
            ? `${bytes.toLocaleString()} bytes (${human})`
            : `${bytes.toLocaleString()} 字节（${human}）`;
    };
    const credentialCap = Number(info.get(23));
    if (Number.isInteger(credentialCap) && credentialCap > 0) credentialCapacity = credentialCap;
    const storage = info.get(35);
    const rows = [
        [t("固件版本", "Firmware version"), info.get(1)],
        [t("凭据存储格式", "Vault format"), info.get(22)],
        [t("构建时间", "Build time"), `${info.get(2)} ${info.get(3)}`],
        [t("固件 SDK", "Firmware SDK"), info.get(4)],
        [t("芯片", "Chip"), isEnglish() ? `${info.get(5)} v${info.get(6)} · ${info.get(7)} cores` : `${info.get(5)} v${info.get(6)} · ${info.get(7)} 核`],
        ["Flash", `${info.get(8)} KB`],
        [info.get(26) ? t("蓝牙 MAC", "Bluetooth MAC") : t("设备标识", "Device ID"), hexBytes(mac, ":").toUpperCase()],
        ["Secure Boot", yes(info.get(10))],
        ["Flash Encryption", yes(info.get(11))],
        [t("存储后端", "Storage backend"), storage?.get(1) ?? t("未知", "Unknown")],
        [t("凭据加密", "Vault encryption"), t("是", "Yes")],
        [t("根密钥来源", "Root key source"), info.get(13) ? t("软件根", "Software root") : "eFuse HMAC"],
        [t("换 PIN 状态", "PIN rotation state"), rotationStatus(info)],
        [t("空闲堆", "Free heap"), isEnglish() ? `${info.get(14)} KB (min ${info.get(15)} KB)` : `${info.get(14)} KB（最低 ${info.get(15)} KB）`],
        [t("运行时间", "Uptime"), isEnglish() ? `${hours}h ${minutes}m ${seconds}s` : `${hours} 小时 ${minutes} 分 ${seconds} 秒`],
        [t("复位原因", "Reset reason"), info.get(17)],
        [t("通行密钥", "Passkeys"), isEnglish() ? `${info.get(18)} saved` : `已存 ${info.get(18)} 条`],
        [t("验证码", "TOTP codes"), info.get(19) === null ? t("暂不可读", "Locked / unreadable") : (isEnglish() ? `${info.get(19)} saved` : `已存 ${info.get(19)} 条`)],
        [t("快捷文本", "Shortcuts"), isEnglish() ? `${info.get(20)} saved` : `已存 ${info.get(20)} 条`],
        ...(info.get(26) ? [[t("已配对设备", "Paired devices"), `${info.get(21)} / ${info.get(26)}`]] : []),
        [t("凭据存储分区大小", "Vault partition size"), formatSpace(storage?.get(2) ?? info.get(29))],
        [t("已分配空间", "Allocated space"), formatSpace(storage?.get(3))],
        [t("维护预留", "Maintenance reserve"), formatSpace(storage?.get(4))],
        [t("估计可写空间", "Estimated free space"), formatSpace(storage?.get(5))],
    ];
    $("#device-info").replaceChildren(...rows.flatMap(([label, value]) => [
        element("dt", null, label),
        element("dd", null, String(value)),
    ]));
}

async function readDeviceInfo() {
    if (!token) return;
    try {
        lastDeviceInfo = await manage(20);
        renderDeviceInfo(lastDeviceInfo);
    } catch (error) {
        status(error.message, true);
    }
}

click("#export-settings", async () => {
    const data = await manage(1);
    const capabilities = decodeBoardCapabilities(data.get(18));
    const sequences = capabilities && decodeLightTimings(data.get(9), capabilities.mask);
    const configuration = {
        model: "BlueKey", version: 4, name: data.get(1),
        clickMs: data.get(6), keyMs: data.get(7),
        confirmPin: validConfirmPin(capabilities, data.get(16)) ? data.get(16) : undefined,
        pinCacheSeconds: data.get(pinCacheKey),
        lights: sequences || undefined,
    };
    const url = URL.createObjectURL(new Blob([JSON.stringify(configuration, null, 2)], { type: "application/json" }));
    const link = document.createElement("a");
    link.href = url;
    link.download = "BlueKey-config.json";
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    status(t("配置已导出", "Configuration exported"));
});

$("#import-settings").addEventListener("change", (event) => {
    const input = event.currentTarget;
    const file = input.files[0];
    input.value = "";
    if (!file) return;
    void run(async () => {
        if (file.size > 8192) throw Error(t("配置文件太大", "Configuration file is too large"));
        let data;
        try { data = JSON.parse(await file.text()); }
        catch { throw Error(t("配置文件不是有效的 JSON", "Configuration file is not valid JSON")); }
        if (data?.version === 3 && Array.isArray(data.lights) && data.lights.length === lights.length - 1) {
            if (boardCapabilities) data.lights.push(boardCapabilities.defaultLights.at(-1));
            data.version = 4;
        }
        const between = (value, min, max) => Number.isInteger(value) && value >= min && value <= max;
        if (data?.version !== 4 ||
            typeof data.name !== "string" || !data.name.trim() || bytes.encode(data.name.trim()).length > 24 ||
            !between(data.clickMs, 200, 500) || !between(data.keyMs, 8, 60) ||
            (data.pinCacheSeconds !== undefined && !between(data.pinCacheSeconds, -1, pinCacheMaxSeconds))) {
            throw Error(t("配置文件格式不正确", "Invalid configuration file format"));
        }
        if (boardCapabilities && data.confirmPin !== undefined && !validConfirmPin(boardCapabilities, data.confirmPin)) {
            throw Error(t("当前设备不支持此配置的主按键", "This device does not support the main button in this config"));
        }
        if (boardCapabilities && data.lights !== undefined && !validLightSequences(data.lights, boardCapabilities.mask)) {
            throw Error(t("当前设备不支持此配置的灯效", "This device does not support the LED effects in this config"));
        }
        settings.elements.name.value = data.name.trim();
        settings.elements.click.value = data.clickMs;
        settings.elements.key.value = data.keyMs;
        if (!settings.elements.confirm.disabled && data.confirmPin !== undefined) {
            settings.elements.confirm.value = String(data.confirmPin);
        }
        importedPinCacheSeconds = pinCacheForm.elements.save.disabled ? undefined : data.pinCacheSeconds;
        if (importedPinCacheSeconds !== undefined) showPinCacheSettings(importedPinCacheSeconds);
        importedLights = lightsEditable && data.lights !== undefined;
        if (importedLights) applyLightTimings(data.lights);
        const omitted = (data.lights !== undefined && !importedLights) ||
            (data.confirmPin !== undefined && settings.elements.confirm.disabled);
        status(omitted
            ? t(
                "已预览可修改的设置，未导入不可用的确认键或灯效；点「保存设置」写入设备",
                "Previewed supported settings (unavailable button or LED settings were skipped). Click “Save settings” to apply."
            )
            : t(
                "已预览导入的配置，点「保存设置」才会写入设备",
                "Imported configuration is previewed. Click “Save settings” to write it to the device."
            ));
    });
});

/* ---------- connection ---------- */

function pinPrompt(current) {
    if (current.vaultPhase === 4) {
        return t("设备无法打开凭据存储。已有数据已保留，请检查设备启动日志。",
            "The device could not open credential storage. Existing data is preserved; check the boot logs.");
    }
    if (current.vaultPhase === 1) {
        return t("换 PIN 尚未完成，请输入新 PIN 继续迁移",
            "PIN change is incomplete. Enter the new PIN to continue migration.");
    }
    if (current.vaultPhase === 2) {
        return t("新 PIN 已生效，请用新 PIN 解锁并重试清理",
            "The new PIN is active. Unlock with it to retry cleanup.");
    }
    if (current.vaultPhase === 3) {
        return t("请两次输入新 PIN，核对后确认首次设置。",
            "Enter your new PIN twice to confirm first-time setup.");
    }
    return t("输入 BlueKey 上的 PIN，然后短按设备键确认登录",
        "Enter your BlueKey PIN, then short-press the device button to sign in.");
}

async function showPinEntry(current) {
    await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
    if (current !== board || document.hidden) throw Error(t("请在当前页面打开 PIN 输入界面", "Open the PIN prompt in the active tab"));
    const entry = await current.send(BlueKeyOp.pin_openentry, new Map());
    const confirmationId = entry instanceof Map ? entry.get(90) : undefined;
    const remaining = entry instanceof Map ? entry.get(91) : undefined;
    const identityToken = entry instanceof Map ? entry.get(93) : undefined;
    if (!(confirmationId instanceof Uint8Array) || confirmationId.length !== 16 ||
        !Number.isInteger(remaining) || remaining < 1 || remaining > 60000 ||
        !(entry instanceof Map) || typeof entry.get(92) !== "boolean" ||
        !(identityToken instanceof Uint8Array) || identityToken.length !== 16) {
        confirmationId?.fill?.(0);
        identityToken?.fill?.(0);
        throw Error(t("设备返回了无效的 PIN 输入请求", "Device returned an invalid PIN entry request"));
    }
    if (current !== board || document.hidden) {
        confirmationId.fill(0);
        identityToken.fill(0);
        throw Error(t("PIN 输入请求已失效", "PIN entry request expired"));
    }
    const previousIdentity = current.managementIdentityToken;
    const identityChanged = previousIdentity instanceof Uint8Array &&
        (previousIdentity.length !== identityToken.length || previousIdentity.some((byte, index) => byte !== identityToken[index]));
    if (identityChanged && token) locked();
    else if (identityChanged) itemClient.clearSession();
    current.setManagementIdentityToken(identityToken);
    current.pinEntry = confirmationId.slice();
    current.pinEntryUntil = Date.now() + remaining;
    confirmationId.fill(0);
    identityToken.fill(0);
    updatePinEntryCountdown();
}

function updatePinEntryCountdown() {
    const countdown = $("#pin-entry-time");
    countdown.hidden = !board?.pinEntryUntil || Boolean(token) || Boolean(confirmation);
    if (countdown.hidden) return;
    const seconds = Math.ceil((board.pinEntryUntil - Date.now()) / 1000);
    countdown.textContent = seconds > 0
        ? (isEnglish() ? `~${seconds} s remaining for this sign-in` : `本次登录还剩约 ${seconds} 秒`)
        : t("管理窗口已结束，请重新五击 BOOT。", "Management window ended. Press BOOT 5 times to reopen.");
}

setInterval(updatePinEntryCountdown, 1000);

function rotationStatus(info) {
    const phase = info.get(31);
    const [type, slot, error] = info.get(32) ?? [];
    const label = phase === 1
        ? t("迁移中", "Migrating")
        : phase === 2
            ? t("待清理", "Pending cleanup")
            : phase === 3
                ? t("尚未设置 PIN", "PIN not set")
                : t("正常", "Normal");
    if (!error) return label;
    const types = isEnglish()
        ? ["", "Passkey", "TOTP", "Shortcut"]
        : ["", "通行密钥", "验证码", "快捷文本"];
    const errors = isEnglish()
        ? ["", "Metadata commit failed", "Record unavailable", "Copy conflict", "Write failed", "Cleanup failed", "Unsupported record version"]
        : ["", "元数据提交失败", "记录不可用", "新旧副本冲突", "写入失败", "清理失败", "记录版本不受支持"];
    const slotText = type ? (isEnglish() ? `${types[type]} slot ${slot}` : `${types[type]}槽位 ${slot}`) : "";
    return [label, slotText, errors[error]].filter(Boolean).join(isEnglish() ? ", " : "，");
}

async function connectDevice(usb) {
    if (board) return;
    const current = usb ? new UsbBoard() : new Board();
    if (!usb) current.device = lastDevice;
    current.onDisconnect = () => {
        if (current !== board) return;
        const expectedResetMessage = resetExpectingDisconnect;
        cancelBoardConfirmation();
        disconnected();
        status(expectedResetMessage || t(
            "连接已断开。请重新五击 BOOT，再连接设备。",
            "Disconnected. Press BOOT five times and reconnect."
        ));
    };
    current.onManagementSessionEnded = () => {
        if (current !== board) return;
        cancelBoardConfirmation();
        locked();
        status(t(
            "管理会话已更新。请重新打开管理窗口并解锁。",
            "Management session was replaced. Reopen the management window and unlock."
        ));
    };
    setDevice(t("正在连接…", "Connecting…"), "connecting");
    try {
        if (!usb && chooseDevice && navigator.bluetooth) await current.selectDevice();
        const name = await current.connect();
        if (current.vaultPhase === 0) {
            const configured = await isPINConfigured(current).catch(() => undefined);
            if (configured === false) current.vaultPhase = 3;
        }
        if (!usb) {
            lastDevice = current.device;
            chooseDevice = false;
        }
        board = current;
        deviceName = name || "BlueKey";
        $("#bind").closest(".card").hidden = usb;
        locked();
        if (current.vaultPhase !== 4) {
            try { await showPinEntry(current); }
            catch (error) {
                if (error.code !== 0xe2) throw error;
                status(t(
                    "已连接。请五击 BOOT 打开管理窗口。",
                    "Connected. Press BOOT 5 times to open the management window. "
                ) + pinPrompt(current));
                return;
            }
        }
        status(pinPrompt(current));
    } catch (error) {
        await current.disconnect();
        if (current === board) disconnected();
        else setDevice(t("尚未连接", "Not connected"), "offline");
        if (usb && error.name === "NotFoundError") {
            throw Error(t("未选择设备。请用数据线连接，五击 BOOT 后选择 BlueKey Management。", "No device selected. Connect a data cable, press BOOT five times, then select BlueKey Management."));
        }
        if (error.name === "NotFoundError") {
            throw Error(t(
                "没有选到 BlueKey。请快速五击 BOOT，指示灯闪烁时再选择蓝牙连接。",
                "No BlueKey selected. Press BOOT 5 times quickly and select Bluetooth while the LED blinks."
            ));
        }
        if (current.device) {
            if (!usb) chooseDevice = true;
            const stagePrefix = current.connectionStage
                ? (isEnglish() ? `${current.connectionStage} failed. ` : `${current.connectionStage}失败。 `)
                : "";
            throw Error(stagePrefix + error.message + t("。再次点击连接按钮可重新选择。", " Click the connect button again to pick a device."), { cause: error });
        }
        throw error;
    }
}

$("#manage-entry").addEventListener("click", () => $("#manage-dialog").showModal());
$("#manage-dialog-x").addEventListener("click", () => $("#manage-dialog").close());
$("#manage-dialog-cancel").addEventListener("click", () => $("#manage-dialog").close());
for (const id of ["manage-connect", "manage-usb"]) $(`#${id}`).addEventListener("click", () => {
    $("#manage-dialog").close();
    void run(async () => {
        try {
            await connectDevice(id === "manage-usb");
        } catch (error) {
            if (!board) $("#manage-dialog").showModal();
            throw error;
        }
    });
});

click("#disconnect", async () => {
    const current = board;
    if (current?.pinEntry && !token && current.managementIdentityToken instanceof Uint8Array &&
        current.managementIdentityToken.length === 16) {
        await current.send(BlueKeyOp.pin_confirm_cancel,
            pinConfirmationArguments(12, current.pinEntry, current.managementIdentityToken)).catch(() => {});
    } else if (token) {
        await manage(16).catch(() => {});
    }
    disconnected();
    await current?.disconnect();
    status(t("网页连接已断开", "Disconnected from device"));
});

async function ensurePINEntry(current) {
    if (current !== board || document.hidden) throw Error(t("请在仍连接的管理页面重新发起", "Please retry from the active connected tab"));
    if (!(current.managementIdentityToken instanceof Uint8Array) || current.managementIdentityToken.length !== 16 ||
        !(current.pinEntry instanceof Uint8Array) || current.pinEntry.length !== 16 || Date.now() >= current.pinEntryUntil) {
        await showPinEntry(current);
    }
}

async function unlockManagement(current, pin, firstSetup = false) {
    await ensurePINEntry(current);
    token = await unlock(current, pin, waitForBoardConfirmation);
    try {
        await readSettings();
    } catch (error) {
        locked();
        throw error;
    }
    render();
    const phase = (await board.sendPlain(BlueKeyOp.device_hello, new Map())).get(3);
    board.vaultPhase = phase;
    if (phase === 1 || phase === 2) {
        const info = await manage(20);
        status(rotationStatus(info) + t(
            "。当前可读取或备份健康记录。锁定后再输入新 PIN 可重试",
            ". Healthy records can be read or backed up. Lock and enter the new PIN to retry."
        ));
    } else status(firstSetup
        ? t("PIN 已设置，管理已解锁", "PIN set. Management unlocked.")
        : t("管理已解锁，可以开始设置", "Management unlocked"));
    if (location.hash === "#passkey-settings") await showPasskeys();
    if (location.hash === "#totp-settings") await showTOTP();
    if (location.hash === "#shortcut-settings") await readAllShortcuts();
    const itemKind = itemKindForHash(location.hash);
    if (itemKind !== undefined) await itemManager.selectKind(itemKind);
}

submit("#unlock", async (form) => {
    const current = board;
    if (!current || current.vaultPhase === 3 || current.vaultPhase === 4) return;
    const pin = form.elements.pin.value;
    form.reset();
    try {
        await unlockManagement(current, pin);
    } catch (error) {
        if (error.code !== 0x35 || current !== board) throw error;
        current.vaultPhase = 3;
        locked();
        status(pinPrompt(current));
    }
});

$("#setup-pin").addEventListener("input", (event) => {
    if (event.target.name !== "pin") return;
    const length = bytes.encode(event.target.value).length;
    $("#new-pin-count").textContent = isEnglish() ? `${length} / 63 bytes` : `${length} / 63 字节`;
    $("#new-pin-count").classList.toggle("is-over", length > 63);
});

submit("#setup-pin", async (form) => {
    const current = board;
    if (!current || current.vaultPhase !== 3) return;
    const pin = form.elements.pin.value;
    if (pin !== form.elements.repeat.value) {
        form.elements.repeat.select();
        throw Error(t("两次输入的新 PIN 不一致。请核对后重试。", "The two PINs do not match. Please try again."));
    }
    pinBytes(pin).fill(0);
    if (!(await ask(
        t("确认首次设置设备 PIN", "Confirm new device PIN"),
        t("这将成为这台 BlueKey 的新设备 PIN。以后解锁需要它，请确认你已核对并记住。",
            "This will become your BlueKey’s PIN. You will need it to unlock the device — make sure you remember it."),
        t("我已记住，设置新 PIN", "I remember it, set PIN")
    ))) return;
    await ensurePINEntry(current);
    form.reset();
    try {
        await setPIN(current, pin);
    } catch (error) {
        if (current === board && current.connected) {
        const info = await current.sendPlain(BlueKeyOp.device_hello, new Map()).catch(() => null);
            if (info?.get(3) !== undefined) {
                current.vaultPhase = info.get(3);
                locked();
            }
        }
        throw error;
    }
    current.vaultPhase = 0;
    render();
    status(t(
        "新 PIN 已设置，请务必记住。现在短按设备键确认登录。",
        "New PIN set. Remember it! Now short-press the device button to sign in."
    ));
    try {
        await unlockManagement(current, pin, true);
    } catch (error) {
        throw Error(t("新 PIN 已设置，请务必记住。登录未完成。 ", "New PIN set. Remember it! Sign-in did not complete. ") + error.message, { cause: error });
    }
});

/* ---------- device settings ---------- */

async function saveConfiguration(source = "device") {
    const name = settings.elements.name.value.trim();
    if (!name || bytes.encode(name).length > 24) throw Error(t("设备名称须为 1 至 24 个 UTF-8 字节", "Device name must be 1 to 24 UTF-8 bytes"));
    if (testingEvent !== null) {
        await manage(27);
        testingEvent = null;
        syncLightTestButtons();
    }
    const args = [[2, name], [7, Number(settings.elements.click.value)], [8, Number(settings.elements.key.value)]];
    if (source === "lights" || importedLights) {
        const timings = lightsEditable && encodeLightTimings(lightState, boardCapabilities.mask);
        if (!timings) throw Error(t("灯效不受此设备支持，或亮灯、间隔、循环次数超出范围", "LED effects are unsupported on this device or have out-of-range values"));
        args.push([9, timings]);
    }
    if (source === "device" && !settings.elements.confirm.disabled) {
        const raw = settings.elements.confirm.value;
        const confirmPin = raw === "" ? undefined : Number(raw);
        if (!validConfirmPin(boardCapabilities, confirmPin)) throw Error(t("此 GPIO 不能用作主按键", "This GPIO cannot be used as the main button"));
        if (confirmPin !== activeConfirmPin) args.push([16, confirmPin]);
    }
    if (source === "device" && importedPinCacheSeconds !== undefined) args.push([pinCacheKey, importedPinCacheSeconds]);
    await manage(2, args);
    await readSettings();
    return true;
}

submit("#settings", async () => {
    if (await saveConfiguration("device")) status(t("设备设置已保存", "Device settings saved"));
});

submit("#lights-form", async () => {
    if (await saveConfiguration("lights")) status(t("灯效已保存", "LED effects saved"));
});

click("#reset-lights", async () => {
    if (!boardCapabilities?.mask) return;
    if (!(await ask(
        t("恢复默认灯效", "Restore default LED effects"),
        t("会把设备上的灯效恢复为出厂默认并立即写入，当前自定义灯效将丢失。",
            "Restores factory default LED effects immediately. Your custom patterns will be lost."),
        t("恢复默认", "Restore defaults")
    ))) return;
    if (testingEvent !== null) {
        await manage(27);
        testingEvent = null;
        syncLightTestButtons();
    }
    await manage(25);
    await readSettings();
    status(t("灯效已恢复默认", "LED effects restored to defaults"));
});

/* ---------- PIN ---------- */

function syncPinCacheInput() {
    const custom = pinCacheForm.elements.mode.value === "custom";
    $("#pin-cache-custom").hidden = !custom;
    pinCacheForm.elements.seconds.disabled = !custom || $("#pin-cache-options").disabled;
}

function showPinCacheSettings(seconds) {
    pinCacheForm.elements.mode.value = seconds === 0 ? "none" : seconds === -1 ? "until-power-off" : "custom";
    pinCacheForm.elements.seconds.value = seconds > 0 ? seconds : pinCacheDefaultSeconds;
    syncPinCacheInput();
}

$("#pin-cache-options").addEventListener("change", syncPinCacheInput);

submit("#pin-cache", async (form) => {
    const mode = form.elements.mode.value;
    const seconds = mode === "none" ? 0 : mode === "until-power-off" ? -1 : form.elements.seconds.valueAsNumber;
    if (!Number.isInteger(seconds) || seconds < -1 || seconds > pinCacheMaxSeconds ||
        (mode === "custom" && seconds < 1)) throw Error(t("请输入有效的缓存秒数", "Enter a valid cache duration in seconds"));
    await manage(23, [[2, seconds]]);
    importedPinCacheSeconds = undefined;
    showPinCacheSettings(seconds);
    status(t("PIN 缓存时间已保存", "PIN cache duration saved"));
});

submit("#change", async (form) => {
    const current = board;
    const oldPin = form.elements.old.value;
    const nextPin = form.elements.new.value;
    if (nextPin !== form.elements.repeat.value) throw Error(t("两次输入的新 PIN 不一致", "The two new PINs do not match"));
    form.reset();
    const progress = $("#pin-progress");
    try {
        await changePIN(current, token, oldPin, nextPin, (challenge, label, session, proceed) =>
            waitForBoardConfirmation(challenge, label, session, id => {
                progress.hidden = false;
                return proceed(id);
            }));
    } catch (error) {
        if (error.code === 0xe1 && current === board) {
            current.vaultPhase = (await current.sendPlain(BlueKeyOp.device_hello, new Map())).get(3);
            locked();
        }
        throw error;
    } finally {
        progress.hidden = true;
    }
    if (current !== board) return;
    current.vaultPhase = 0;
    current.pinEntry = undefined;
    current.pinEntryUntil = undefined;
    locked();
    try {
        await showPinEntry(current);
    } catch (error) {
        throw Error(t("PIN 已修改。 ", "PIN changed. ") + error.message, { cause: error });
    }
    status(t(
        "PIN 已修改，管理窗口已重新打开。请输入新 PIN，再短按确认登录。",
        "PIN changed and management window reopened. Enter the new PIN and short-press to confirm."
    ));
});

/* ---------- passkeys ---------- */


function emptyState(iconName, title, detail) {
    const item = element("li", "empty");
    item.append(icon(iconName), element("strong", "", title), element("p", "", detail));
    return item;
}

function passkeyEntry(id, rp, hash, account) {
    const item = element("li", "entry");
    const badge = element("span", "entry-icon");
    badge.append(icon("key"));
    const main = element("div", "entry-main");
    const title = element("div", "entry-title");
    title.append(document.createTextNode(rp || (isEnglish() ? `Legacy credential · ${hash.slice(0, 8)}` : "旧凭据 · " + hash.slice(0, 8))));
    if (!rp) title.append(element("span", "pill pill-warn", t("仅哈希", "Hash only")));
    const details = [];
    if (!rp) details.push("ID " + hash.slice(0, 16) + "…");
    details.push(account || t("无账户名称", "No account name"));
    main.append(title, element("div", "entry-meta", details.join(" · ")));

    const actions = element("div", "entry-actions");
    const remove = element("button", "icon-btn entry-delete");
    remove.type = "button";
    remove.title = t("删除通行密钥", "Delete passkey");
    remove.setAttribute("aria-label", isEnglish()
        ? `Delete passkey for ${rp || "legacy credential"} · ${account || "no account"}`
        : "删除 " + (rp || "旧凭据") + " · " + (account || "无账户名称") + " 的通行密钥");
    remove.append(icon("trash"));
    remove.addEventListener("click", () => void run(async () => {
        const domain = rp || t("未知域名", "Unknown domain");
        const user = account || t("未命名用户", "Unnamed user");
        const em = (value) => element("strong", "confirm-em", value);
        if (!(await ask(t("删除通行密钥", "Delete passkey"), isEnglish()
            ? ["Delete passkey for ", em(user), " on ", em(domain), "? This cannot be undone and you may lose access to the site."]
            : ["您确认删除 ", em(domain), " 下的 ", em(user), " 吗？删除后不可恢复，也将失去登录网站的能力。"],
            t("确认", "Confirm")))) return;
        if (!(await ask(t("最后一次确认", "Final confirmation"), isEnglish()
            ? ["Last chance: deleting this passkey removes sign-in access for ", em(user), "."]
            : ["这是最后一次确认机会，删除后你将失去登录 ", em(user), " 用户的能力。"],
            t("我明白，我确定删除", "I understand, delete")))) return;
        await manage(24, [[2, id]]);
        await showPasskeys(true);
        status(isEnglish() ? `Deleted ${user} on ${domain}` : `已删除 ${domain} 下的 ${user}`);
    }));
    actions.append(remove);

    item.append(badge, main, actions);
    return item;
}

async function showPasskeys(quiet = false) {
    if (!quiet) status(t("正在读取通行密钥", "Loading passkeys"));
    const result = [];
    let faults = 0;
    let start = 0;
    while (start < credentialCapacity) {
        const page = await manage(17, [[2, start]]);
        const max = Number(page.get(3));
        if (Number.isInteger(max) && max > 0) credentialCapacity = max;
        for (const item of page.get(1)) {
            if (!item) continue;
            if (item.has(90)) {
                result.push(unreadableEntry(item.get(90)));
                faults++;
                continue;
            }
            const id = item.get(1);
            if (!id) continue;
            const hash = hexBytes(item.get(2));
            const rp = item.get(5);
            result.push(passkeyEntry(id, rp, hash, item.get(3)));
        }
        const next = page.get(2);
        if (!Number.isInteger(next) || next <= start || next > credentialCapacity) throw Error(t("通行密钥列表游标无效", "Invalid passkey list cursor"));
        start = next;
    }
    $("#passkey-count").textContent = listingCount(result.length - faults, faults, credentialCapacity);
    $("#passkey-list").replaceChildren(...(result.length ? result
        : [emptyState("key", t("还没有通行密钥", "No passkeys yet"),
            t("在支持通行密钥的网站上注册，记录就会出现在这里。", "Register a passkey on a supported website and it will appear here."))]));
    if (!quiet) status(faults
        ? t("已列出无法读取的通行密钥槽位", "Listed unreadable passkey slots")
        : result.length
            ? (isEnglish() ? `Loaded ${result.length} passkeys` : "已读取 " + result.length + " 个通行密钥")
            : t("设备上还没有通行密钥", "No passkeys stored on this device"));
}

click("#passkeys", showPasskeys);

function recordFault([kind, slot, code]) {
    const type = (isEnglish()
        ? { 1: "Passkey", 2: "TOTP", 3: "Shortcut", 4: "Login", 5: "Card", 6: "Secure note", 67: "Passkey", 75: "Shortcut", 84: "TOTP" }
        : { 1: "通行密钥", 2: "验证码", 3: "快捷文本", 4: "登录信息", 5: "支付卡", 6: "安全笔记", 67: "通行密钥", 75: "快捷文本", 84: "验证码" })[kind] ?? t("记录", "Record");
    const error = (isEnglish()
        ? { 228: "Authentication or format check failed", 229: "Unsupported record version" }
        : { 228: "认证或格式检查失败", 229: "记录版本不受支持" })[code] ?? t("设备存储读取失败", "Storage read failed");
    return isEnglish()
        ? `${type} ${kind >= 1 && kind <= 6 ? "#" : "slot "}${slot} · ${error}`
        : type + (kind >= 1 && kind <= 6 ? "第 " : "槽位 ") + slot + " · " + error;
}

function unreadableEntry(fault) {
    return element("li", "entry", recordFault(fault));
}

function listingCount(count, faults) {
    if (isEnglish()) return `${count} saved${faults ? ` · ${faults} unreadable` : ""}`;
    return "已存 " + count + " 条" + (faults ? " · " + faults + " 条无法读取" : "");
}

/* ---------- TOTP ---------- */

const formatCode = (value) => {
    const digits = String(value).replace(/\s+/g, "");
    if (digits.length === 6) return digits.slice(0, 3) + " " + digits.slice(3);
    if (digits.length === 8) return digits.slice(0, 4) + " " + digits.slice(4);
    return digits;
};

async function copyCode(value) {
    try {
        await navigator.clipboard.writeText(value);
        status(t("验证码已复制", "Code copied"));
    } catch {
        status(t("复制失败，请手动选择验证码", "Copy failed; select the code manually"), true);
    }
}

async function oathDeriveKey(password, oathId) {
    const baseKey = await crypto.subtle.importKey(
        "raw", bytes.encode(password), "PBKDF2", false, ["deriveBits"]
    );
    const bits = await crypto.subtle.deriveBits(
        { name: "PBKDF2", hash: "SHA-1", salt: oathId, iterations: 1000 },
        baseKey, 128
    );
    return new Uint8Array(bits);
}

async function oathHmacSha1(keyBytes, data) {
    const key = await crypto.subtle.importKey(
        "raw", keyBytes, { name: "HMAC", hash: "SHA-1" }, false, ["sign"]
    );
    return new Uint8Array(await crypto.subtle.sign("HMAC", key, data));
}

function bytesEqual(a, b) {
    if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array) || a.length !== b.length) return false;
    let diff = 0;
    for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
    return diff === 0;
}

function totpEntry(id, item) {
    const label = item.get(1) || t("未命名验证码", "Untitled TOTP");
    const issuer = item.get(6);
    const period = item.get(3) ?? 30;
    const touch = item.get(9) === true;

    const row = element("li", "entry totp-item");
    row.totpId = id;
    row.dataset.touch = touch ? "1" : "0";
    const badge = element("span", "entry-icon");
    badge.append(icon("clock"));
    const main = element("div", "entry-main");
    if (issuer) main.append(element("div", "totp-issuer", issuer));
    main.append(element("div", issuer ? "totp-title" : "totp-issuer", label));

    const side = element("div", "totp-side");
    const code = element("button", "totp-code");
    code.type = "button";
    code.setAttribute("aria-label", touch
        ? (isEnglish() ? `Press button to view code for ${label}` : "按键查看 " + label + " 的验证码")
        : (isEnglish() ? `Copy code for ${label}` : "复制 " + label + " 的验证码"));
    code.addEventListener("click", () => {
        if (totpVisit?.grant && code.dataset.code && Date.now() / 1000 < Number(code.dataset.expires)) {
            void copyCode(code.dataset.code);
            return;
        }
        if (touch && totpVisit?.grant) {
            const visit = totpVisit;
            void run(async () => {
                const updated = await confirmManage(
                    4,
                    [[98, visit.grant], [2, id], [3, Math.floor(Date.now() / 1000)]],
                    t("查看验证码", "View TOTP code"),
                    () => activeTOTPVisit(visit)
                );
                if (!activeTOTPVisit(visit) || !row.isConnected) return;
                setTOTPCode(row, updated);
                updateTOTPCountdown();
                status(t("验证码已计算，点击可复制", "Code computed. Click to copy."));
            });
        }
    });

    const timer = element("div", "totp-timer");
    const bar = document.createElement("progress");
    bar.max = period;
    bar.value = 0;
    const countdown = element("span");
    timer.append(bar, countdown);
    side.append(code, timer);

    const actions = element("div", "entry-actions");
    const edit = element("button", "btn btn-ghost");
    edit.type = "button";
    edit.append(icon("pencil"), document.createTextNode(t("编辑", "Edit")));
    edit.addEventListener("click", () => editTOTP(id, item));
    const remove = element("button", "btn btn-ghost");
    remove.type = "button";
    remove.append(icon("trash"), document.createTextNode(t("删除", "Delete")));
    remove.addEventListener("click", () => void run(async () => {
        if (!(await ask(t("删除验证码", "Delete TOTP"),
            isEnglish() ? `Delete “${label}”? This cannot be undone.` : "确定删除「" + label + "」吗？删除后无法恢复。",
            t("删除", "Delete")))) return;
        const extra = totpVisit?.grant ? [[98, totpVisit.grant]] : [];
        await manage(6, [[2, id], ...extra]);
        reportTOTPWrite(t("验证码已删除", "TOTP deleted"));
    }));
    actions.append(edit, remove);

    row.append(badge, main, side, actions);
    setTOTPCode(row, item);
    return row;
}

function setTOTPCode(row, item) {
    const code = $(".totp-code", row);
    const touch = item.get(9) === true || row.dataset.touch === "1";
    const value = item.get(2);
    const expires = item.get(8);
    if (value && expires !== undefined) {
        code.dataset.code = value;
        code.dataset.expires = String(expires);
        code.textContent = formatCode(value);
    } else {
        delete code.dataset.code;
        delete code.dataset.expires;
        code.textContent = touch ? t("按键查看", "Press to view") : "—";
        $("progress", row).value = 0;
        $(".totp-timer span", row).textContent = touch ? t("需要按键", "Touch required") : "";
    }
}

function activeTOTPVisit(visit) {
    return totpVisit === visit && location.hash === "#totp-settings" && Boolean(token);
}

function leaveTOTPPage(revoke = true) {
    const previous = totpVisit;
    totpVisit = undefined;
    $("#totp-unlock-card").hidden = true;
    $("#totp-unlock-form").reset();
    if (!previous) return;
    $("#totp-list").replaceChildren(emptyState("clock", t("尚未读取", "Not loaded"),
        t("打开此页面后会自动读取设备上的验证码。", "Saved TOTP codes are loaded automatically when you open this page.")));
    $("#totp-count").textContent = "—";
    if (revoke && previous.grant && board && token) {
        const session = token;
        schedule(() => session === token ? manage(32, [[98, previous.grant]]) : undefined);
    }
}

async function readTOTP(visit, op, args, ignoreMissing = false) {
    if (!activeTOTPVisit(visit) || !visit.grant) return;
    try {
        return await manage(op, [[98, visit.grant], ...args], ignoreMissing);
    } catch (error) {
        if (activeTOTPVisit(visit) && error.code === 0xe6) leaveTOTPPage(false);
        throw error;
    }
}

async function showTOTP(quiet = false, newPasswordKey) {
    if (!token || location.hash !== "#totp-settings" || document.hidden) return;
    const visit = totpVisit ??= {};
    if (!visit.grant) {
        const session = token;
        let opened;
        try {
            opened = await manage(31, []);
        } catch (error) {
            if (!activeTOTPVisit(visit)) return;
            throw error;
        }
        if (!activeTOTPVisit(visit) || document.hidden) {
            const grant = opened.get(1);
            if (grant instanceof Uint8Array && grant.length === 16 && session === token) {
                await manage(32, [[98, grant]]).catch(() => {});
            }
            return;
        }
        visit.oathId = opened.get(2);
        visit.hasPassword = opened.get(3) === true;
        if (visit.hasPassword && !opened.has(1)) {
            visit.challenge = opened.get(4);
            if (newPasswordKey) {
                if (!await authorizeTOTPVisit(visit, newPasswordKey)) return;
            } else {
                $("#totp-unlock-card").hidden = false;
                $("#totp-list").replaceChildren(emptyState("lock", t("已设置验证码密码", "TOTP password required"),
                    t("请在上方输入验证码密码以解锁列表。", "Enter the TOTP password above to unlock the list.")));
                $("#totp-count").textContent = t("已锁定", "Locked");
                $("#totp-unlock-password").focus();
                if (!quiet) status(t("请输入验证码密码", "Enter TOTP password"));
                return;
            }
        } else {
            const grant = opened.get(1);
            if (!(grant instanceof Uint8Array) || grant.length !== 16) throw Error(t("设备返回了无效的验证码页面授权", "Device returned an invalid TOTP view grant"));
            visit.grant = grant;
            $("#totp-unlock-card").hidden = true;
        }
    }
    if (!quiet) status(t("正在读取验证码", "Loading TOTP codes"));
    visit.needsList = true;
    const result = [];
    let faults = 0;
    let start = 0;
    while (true) {
        if (document.hidden) return;
        const page = await readTOTP(visit, 18, [[2, Math.floor(Date.now() / 1000)], [3, start]]);
        if (!page || !activeTOTPVisit(visit) || document.hidden) return;
        const total = page.get(3);
        if (!Number.isInteger(total) || total < 0) throw Error(t("验证码记录数无效", "Invalid TOTP entry count"));
        for (const item of page.get(1)) {
            if (item.has(90)) {
                result.push(unreadableEntry(item.get(90)));
                faults++;
                continue;
            }
            const id = item.get(7);
            if (!(id instanceof Uint8Array) || id.length !== 15) throw Error(t("验证码 ID 无效", "Invalid TOTP ID"));
            result.push(totpEntry(id, item));
        }
        const next = page.get(2);
        if (!Number.isInteger(next) || next < start || next > total || (next === start && next !== total))
            throw Error(t("验证码列表游标无效", "Invalid TOTP list cursor"));
        if (next === total) break;
        start = next;
    }
    $("#totp-list").replaceChildren(...(result.length ? result
        : [emptyState("clock", t("还没有验证码", "No TOTP codes yet"),
            t("添加一个 Base32 种子或 otpauth 链接，验证码就会显示在这里。", "Add a Base32 secret or otpauth link to display codes here."))]));
    $("#totp-count").textContent = faults ? listingCount(result.length - faults, faults, result.length) : String(result.length);
    visit.needsList = false;
    updateTOTPCountdown();
    if (!quiet) status(faults
        ? t("已列出无法读取的验证码", "Listed unreadable TOTP entries")
        : result.length
            ? t("已读取验证码，到期后自动刷新", "TOTP codes loaded; auto-refreshing on expiry")
            : t("设备上还没有验证码", "No TOTP codes stored on this device"));
}

async function authorizeTOTPVisit(visit, key) {
    if (!activeTOTPVisit(visit) || document.hidden || !visit.challenge) return false;
    const clientChallenge = crypto.getRandomValues(new Uint8Array(8));
    const proof = await oathHmacSha1(key, visit.challenge);
    const expectedServer = await oathHmacSha1(key, clientChallenge);
    if (!activeTOTPVisit(visit) || document.hidden) return false;
    const session = token;
    let opened;
    try {
        opened = await manage(31, [[2, proof], [3, clientChallenge]]);
    } catch (error) {
        if (error.code === 0x31 && activeTOTPVisit(visit) && !document.hidden) {
            const retry = await manage(31, []).catch(() => null);
            if (retry?.has(4)) visit.challenge = retry.get(4);
            throw Error(t("验证码密码错误", "Incorrect TOTP password"));
        }
        throw error;
    }
    if (!bytesEqual(opened.get(5), expectedServer)) throw Error(t("设备验证码双向认证失败", "Mutual TOTP authentication failed"));
    const grant = opened.get(1);
    if (!(grant instanceof Uint8Array) || grant.length !== 16) throw Error(t("设备返回了无效的验证码页面授权", "Device returned an invalid TOTP view grant"));
    if (!activeTOTPVisit(visit) || document.hidden) {
        if (session === token) await manage(32, [[98, grant]]).catch(() => {});
        return false;
    }
    visit.grant = grant;
    visit.challenge = undefined;
    $("#totp-unlock-form").reset();
    $("#totp-unlock-card").hidden = true;
    return true;
}

submit("#totp-unlock-form", async (form) => {
    const visit = totpVisit;
    if (!visit || !activeTOTPVisit(visit) || !visit.oathId || !visit.challenge) {
        await showTOTP();
        return;
    }
    const password = form.elements.password.value;
    if (!password) throw Error(t("请输入验证码密码", "Enter TOTP password"));
    const key = await oathDeriveKey(password, visit.oathId);
    try {
        if (!await authorizeTOTPVisit(visit, key)) return;
    } finally {
        key.fill(0);
    }
    await showTOTP();
});

function closeTOTPPasswordDialog() {
    const dialog = $("#totp-password-dialog");
    if (dialog.open) dialog.close();
    $("#totp-password-form").reset();
}

$("#totp-password-button").addEventListener("click", () => {
    const visit = totpVisit;
    if (!visit?.grant) {
        status(t("请先解锁验证码页面", "Unlock the TOTP page first"), true);
        return;
    }
    $("#totp-password-form").reset();
    $("#totp-password-title").textContent = visit.hasPassword
        ? t("修改或移除验证码密码", "Change or remove TOTP password")
        : t("设置验证码密码", "Set TOTP password");
    $("#remove-totp-password").hidden = !visit.hasPassword;
    $("#totp-password-dialog").showModal();
    $("#totp-new-password").focus();
});

$("#cancel-totp-password").addEventListener("click", closeTOTPPasswordDialog);
$("#close-totp-password-dialog").addEventListener("click", closeTOTPPasswordDialog);

$("#remove-totp-password").addEventListener("click", () => void run(async () => {
    const visit = totpVisit;
    if (!visit?.grant) return;
    if (!(await ask(t("移除验证码密码", "Remove TOTP password"),
        t("移除后，打开验证码列表和 Yubico Authenticator 将不再需要密码。",
            "After removal, opening TOTP codes here and in Yubico Authenticator will no longer require a password."),
        t("移除密码", "Remove password")))) return;
    await manage(35, [[98, visit.grant]]);
    if (activeTOTPVisit(visit)) leaveTOTPPage(false);
    closeTOTPPasswordDialog();
    try {
        await showTOTP(true);
    } catch {
        status(t("验证码密码已移除，请重新打开验证码页面。", "TOTP password removed. Reopen the TOTP page."), true);
        return;
    }
    status(t("验证码密码已移除", "TOTP password removed"));
}));

submit("#totp-password-form", async (form) => {
    const visit = totpVisit;
    if (!visit?.grant || !visit.oathId) throw Error(t("请先解锁验证码页面", "Unlock the TOTP page first"));
    const password = form.elements.password.value;
    const confirm = form.elements.confirm.value;
    if (!password) throw Error(t("请输入新验证码密码", "Enter a new TOTP password"));
    if (password !== confirm) throw Error(t("两次输入的密码不一致", "The two passwords do not match"));
    const key = await oathDeriveKey(password, visit.oathId);
    const challenge = crypto.getRandomValues(new Uint8Array(8));
    try {
        const proof = await oathHmacSha1(key, challenge);
        await manage(35, [[98, visit.grant], [2, key], [3, challenge], [4, proof]]);
        if (activeTOTPVisit(visit)) leaveTOTPPage(false);
        closeTOTPPasswordDialog();
        try {
            await showTOTP(true, key);
        } catch {
            status(t("验证码密码已保存，请重新打开验证码页面。", "TOTP password saved. Reopen the TOTP page."), true);
            return;
        }
    } finally {
        key.fill(0);
    }
    status(t("验证码密码已保存", "TOTP password saved"));
});

function reportTOTPWrite(message) {
    status(message);
    const visit = totpVisit;
    const session = token;
    if (!visit?.grant || !activeTOTPVisit(visit)) return;
    visit.needsList = true;
    schedule(async () => {
        if (session !== token || !visit.grant || !activeTOTPVisit(visit) || document.hidden) return;
        try {
            await showTOTP(true);
        } catch (error) {
            if (session !== token || location.hash !== "#totp-settings") return;
            status(message + t("，但列表刷新失败。", ", but refreshing the list failed."), true);
            if (error.code === 54 || error.code === 48) locked();
        }
    });
}

click("#totps", () => showTOTP());

function updateTOTPCountdown() {
    const visit = totpVisit;
    if (!visit?.grant || !activeTOTPVisit(visit) || document.hidden) return;
    const now = Date.now() / 1000;
    const expired = [];
    for (const row of $$("#totp-list .totp-item")) {
        const code = $(".totp-code", row);
        if (!code.dataset.expires) continue;
        const expires = Number(code.dataset.expires);
        const remaining = Math.max(0, expires - now);
        $("progress", row).value = remaining;
        $(".totp-timer span", row).textContent = remaining
            ? (isEnglish() ? `${Math.ceil(remaining)}s left` : `还剩 ${Math.ceil(remaining)} 秒`)
            : t("等待刷新", "Refreshing");
        if (!remaining) {
            delete code.dataset.code;
            delete code.dataset.expires;
            if (row.dataset.touch === "1") {
                code.textContent = t("按键查看", "Press to view");
                $(".totp-timer span", row).textContent = t("需要按键", "Touch required");
            } else {
                code.textContent = t("已过期", "Expired");
                expired.push(row);
            }
        }
    }
    if (!busy && !$("#totp-dialog").open && expired.length) {
        void run(async () => {
            for (const row of expired.slice(0, 12)) {
                if (!activeTOTPVisit(visit) || document.hidden || !row.isConnected) return;
                const item = await readTOTP(visit, 4, [[2, row.totpId], [3, Math.floor(Date.now() / 1000)]], true);
                if (!activeTOTPVisit(visit) || document.hidden) return;
                if (item) setTOTPCode(row, item);
                else row.remove();
            }
            updateTOTPCountdown();
        });
    }
}

setInterval(updateTOTPCountdown, 1000);

function editTOTP(slot, item) {
    editingTOTP = slot;
    const form = $("#new-totp");
    form.reset();
    form.elements.label.value = item?.get(1) ?? "";
    form.elements.issuer.value = item?.get(6) ?? "";
    form.elements.algorithm.value = String(item?.get(4) ?? 0);
    form.elements.digits.value = String(item?.get(5) ?? 6);
    form.elements.period.value = String(item?.get(3) ?? 30);
    form.elements.touch.checked = item?.get(9) === true;
    form.elements.seed.required = slot === null;
    form.elements.seed.placeholder = slot === null ? t("例如 JBSWY3DPEHPK3PXP", "e.g. JBSWY3DPEHPK3PXP") : t("留空则保留原种子", "Leave blank to keep existing secret");
    $("#totp-dialog-title").textContent = slot === null ? t("添加验证码", "Add TOTP Code") : t("编辑验证码", "Edit TOTP Code");
    $("#totp-dialog-desc").textContent = slot === null
        ? t("输入 Base32 种子，或粘贴 otpauth:// 链接自动识别参数。", "Enter a Base32 secret or paste an otpauth:// link.")
        : t("种子留空会保留原来的密钥。", "Leave the secret blank to keep the existing key.");
    $("#save-totp").textContent = slot === null ? t("添加验证码", "Add TOTP") : t("保存修改", "Save changes");
    $("#totp-dialog").showModal();
    (slot === null ? form.elements.seed : form.elements.label).focus();
}

function closeTOTPDialog() {
    editingTOTP = null;
    const dialog = $("#totp-dialog");
    if (dialog.open) dialog.close();
    $("#new-totp").reset();
}

$("#new-totp-button").addEventListener("click", () => editTOTP(null));
$("#cancel-totp-edit").addEventListener("click", closeTOTPDialog);
$("#close-totp-dialog").addEventListener("click", closeTOTPDialog);
$("#totp-dialog").addEventListener("close", () => {
    editingTOTP = null;
    $("#new-totp").reset();
});

function decodeBase32(input) {
    const clean = input.toUpperCase().replace(/\s+/g, "").replace(/=+$/, "");
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    const result = [];
    let value = 0, bits = 0;
    for (const character of clean) {
        const index = alphabet.indexOf(character);
        if (index < 0) throw Error(t("TOTP 种子不是有效的 Base32", "TOTP secret is not valid Base32"));
        value = (value << 5) | index;
        bits += 5;
        if (bits >= 8) {
            result.push((value >> (bits - 8)) & 255);
            bits -= 8;
        }
    }
    if (result.length < 10 || result.length > 64 || (value & ((1 << bits) - 1))) throw Error(t("TOTP 种子长度无效", "Invalid TOTP secret length"));
    return Uint8Array.from(result);
}

function importTOTPLink(form) {
    const fields = form.elements;
    const input = fields.seed.value.trim();
    if (!/^otpauth:\/\//i.test(input)) return;
    const url = new URL(input);
    if (url.hostname.toLowerCase() !== "totp") throw Error(t("只支持 TOTP 类型的 otpauth 链接", "Only TOTP otpauth:// links are supported"));
    const name = decodeURIComponent(url.pathname.slice(1));
    const separator = name.indexOf(":");
    const prefix = separator < 0 ? "" : name.slice(0, separator).trim();
    const label = name.slice(separator + 1).trim();
    const issuer = url.searchParams.get("issuer")?.trim() || prefix;
    const seed = url.searchParams.get("secret")?.trim();
    const algorithm = ["SHA1", "SHA256", "SHA512"].indexOf((url.searchParams.get("algorithm") ?? "SHA1").toUpperCase());
    const digits = Number(url.searchParams.get("digits") ?? 6);
    const period = Number(url.searchParams.get("period") ?? 30);
    if (!seed || !label || algorithm < 0 || ![6, 8].includes(digits) ||
        !Number.isInteger(period) || period < 15 || period > 120) throw Error(t("请检查 otpauth 链接的名称、种子和参数", "Check the label, secret, and parameters in the otpauth link"));
    fields.label.value = label;
    fields.issuer.value = issuer;
    fields.seed.value = seed;
    fields.algorithm.value = String(algorithm);
    fields.digits.value = String(digits);
    fields.period.value = String(period);
}

function previewTOTPLink(event) {
    try { importTOTPLink(event.target.form); }
    catch { /* Incomplete or invalid input is reported on submit. */ }
}

$("#totp-seed").addEventListener("change", previewTOTPLink);
$("#totp-seed").addEventListener("input", (event) => {
    if (event.inputType === "insertFromPaste") previewTOTPLink(event);
});

submit("#new-totp", async (form) => {
    importTOTPLink(form);
    const label = form.elements.label.value.trim();
    const issuer = form.elements.issuer.value.trim();
    const input = form.elements.seed.value.trim();
    const slot = editingTOTP;
    const algorithm = Number(form.elements.algorithm.value), digits = Number(form.elements.digits.value);
    const period = Number(form.elements.period.value);
    if (!label || bytes.encode(label).length > 80 || bytes.encode(issuer).length > 80 || algorithm < 0 ||
        ![6, 8].includes(digits) || !Number.isInteger(period) || period < 15 || period > 120)
        throw Error(t("请检查标题、发行者和验证码参数", "Check the label, issuer, and TOTP parameters"));
    const name = (period === 30 ? "" : period + "/") + (issuer ? issuer + ":" : "") + label;
    if (bytes.encode(name).length > 64) throw Error(t("标题与发行者合成的验证码名称不能超过 64 字节", "Combined issuer and label must not exceed 64 bytes"));
    const seed = input ? decodeBase32(input) : null;
    const touch = Boolean(form.elements.touch.checked);
    const extra = totpVisit?.grant ? [[98, totpVisit.grant]] : [];
    try {
        await manage(5, [[2, label], [4, algorithm], [5, digits], [6, period], [8, issuer], [9, touch],
            ...(seed ? [[3, seed]] : []), ...(slot === null ? [] : [[7, slot]]), ...extra]);
    } catch (error) {
        if (error.code === BLUEKEY_STATUS_CODE.conflict) throw Error(t("已有同名验证码。请修改标题或发行者，再保存。", "A TOTP entry with this name already exists. Change the label or issuer."));
        throw error;
    } finally {
        seed?.fill(0);
    }
    closeTOTPDialog();
    reportTOTPWrite(slot === null ? t("验证码已添加", "TOTP added") : t("验证码已更新", "TOTP updated"));
});

/* ---------- shortcuts ---------- */

const shortcuts = new Map();
let shortcutsLoading = true;
let selectedShortcutSlot = null;

function validateShortcutText(value) {
    if (!value) throw Error(t("请先输入要发送的文本", "Enter the text to send first"));
    if (value.length > 64 || !/^[ -~]+$/.test(value)) {
        throw Error(t("快捷文本仅支持 1 至 64 个可打印 ASCII 字符", "Shortcut text must be 1 to 64 printable ASCII characters"));
    }
    return value;
}

function availableShortcutSlots() {
    return shortcutSlots.filter(slot => !shortcuts.has(slot.index));
}

function syncShortcutButtons() {
    const add = $("#add-shortcut");
    if (add) {
        const available = availableShortcutSlots();
        add.disabled = busy || shortcutsLoading || available.length === 0;
        add.title = available.length
            ? t("添加快捷动作", "Add shortcut action")
            : shortcutSlots.length
                ? t("所有按键组合都已添加", "All gestures are already configured")
                : t("没有可用的快捷按键", "No shortcut gestures available");
    }
    for (const row of $$("#shortcut-list .shortcut-item")) {
        const input = $(".shortcut-input", row);
        const save = $(".shortcut-save", row);
        if (!input || !save) continue;
        const dirty = !busy && !shortcutsLoading && Boolean(input.value) && input.value !== input.dataset.initial;
        save.disabled = !dirty;
        save.classList.toggle("btn-primary", dirty);
        save.classList.toggle("btn-quiet", !dirty);
    }
    const count = $("#shortcut-count");
    if (count) count.textContent = shortcutSlots.length
        ? (shortcutsLoading ? t("读取中", "Loading") : (isEnglish() ? `${shortcuts.size}` : `${shortcuts.size} 个`))
        : "—";
}

function shortcutRow(entry) {
    const item = element("li", "shortcut-item");
    item.dataset.index = String(entry.index);
    const label = slotDisplayLabel(entry);

    const key = element("div", "shortcut-key");
    const tags = element("div", "shortcut-tags");
    tags.append(element("span", "shortcut-click", label));
    key.append(tags);

    const edit = element("div", "shortcut-edit");
    const input = document.createElement("input");
    input.className = "shortcut-input";
    input.type = "text";
    input.value = entry.text;
    input.maxLength = 64;
    input.autocomplete = "off";
    input.spellcheck = false;
    input.placeholder = t("输入要发送的文本", "Enter text to send");
    input.dataset.initial = entry.text;
    input.setAttribute("aria-label", isEnglish() ? `Text for ${label}` : label + " 的文本");
    input.addEventListener("input", syncShortcutButtons);
    edit.append(input);

    const actions = element("div", "shortcut-actions");

    const save = element("button", "btn btn-quiet btn-sm shortcut-save");
    save.type = "button";
    save.disabled = true;
    save.append(icon("check"), document.createTextNode(t("保存", "Save")));
    save.addEventListener("click", () => void run(async () => {
        if (!shortcutSlots.some(slot => slot.index === entry.index)) throw Error(t("此快捷按键不可用", "This shortcut gesture is unavailable"));
        const value = validateShortcutText(input.value);
        await manage(9, [[2, entry.index], [3, value]]);
        entry.text = value;
        input.dataset.initial = value;
        syncShortcutButtons();
        status(isEnglish() ? `${label} saved` : label + " 已保存");
    }));

    const remove = element("button", "btn btn-ghost btn-sm");
    remove.type = "button";
    remove.append(icon("trash"), document.createTextNode(t("删除", "Delete")));
    remove.addEventListener("click", () => void run(async () => {
        if (!shortcutSlots.some(slot => slot.index === entry.index)) throw Error(t("此快捷按键不可用", "This shortcut gesture is unavailable"));
        if (!(await ask(t("删除快捷动作", "Delete shortcut"),
            isEnglish() ? `Delete “${label}”? This gesture can be added again later.` : "确定删除「" + label + "」吗？删除后这个按键组合可以重新添加。",
            t("删除", "Delete")))) return;
        await manage(9, [[2, entry.index], [3, ""]]);
        shortcuts.delete(entry.index);
        renderShortcutList();
        status(isEnglish() ? `Deleted “${label}”` : "已删除「" + label + "」");
    }));

    actions.append(save, remove);
    item.append(key, edit, actions);
    return item;
}

function renderShortcutList() {
    const list = $("#shortcut-list");
    if (!shortcutSlots.length) {
        list.replaceChildren(emptyState("keyboard", t("没有可用的快捷按键", "No shortcut gestures available"),
            activeConfirmPin === undefined
                ? t("无法确认此设备支持哪些快捷键。", "Could not determine which shortcut gestures this device supports.")
                : t("设备没有报告可用的快捷按键。", "This device did not report any shortcut gestures.")));
        syncShortcutButtons();
        return;
    }
    if (shortcutsLoading) {
        list.replaceChildren(emptyState("refresh", t("正在读取", "Loading"),
            t("正在从设备读取所有已保存的快捷动作。", "Reading saved shortcut actions from the device.")));
        syncShortcutButtons();
        return;
    }
    const entries = shortcutSlots.map(slot => shortcuts.get(slot.index)).filter(Boolean);
    if (!entries.length) {
        list.replaceChildren(emptyState("keyboard", t("还没有快捷动作", "No shortcut actions yet"),
            t("点「添加动作」，选择一个还没使用的按键组合。", "Click “Add action” and choose an unused button gesture.")));
    } else {
        list.replaceChildren(...entries.map(shortcutRow));
    }
    syncShortcutButtons();
}

async function readAllShortcuts() {
    if (!shortcutSlots.length) {
        shortcuts.clear();
        shortcutsLoading = false;
        renderShortcutList();
        return;
    }
    shortcutsLoading = true;
    renderShortcutList();
    const found = new Map();
    const faults = [];
    try {
        for (const slot of shortcutSlots) {
            let item;
            try { item = await manage(8, [[2, slot.index]], true); }
            catch (error) {
                if (![127, 228, 229].includes(error.code)) throw error;
                faults.push([75, slot.index, error.code]);
                continue;
            }
            const value = item?.get(1) ?? "";
            if (value) {
                found.set(slot.index, { ...slot, text: value });
            }
        }
        shortcuts.clear();
        for (const [index, entry] of found) shortcuts.set(index, entry);
        status(faults.length
            ? t("已列出无法读取的快捷文本槽位", "Listed unreadable shortcut slots")
            : shortcuts.size
                ? (isEnglish() ? `Loaded ${shortcuts.size} shortcut actions` : "已读取 " + shortcuts.size + " 个快捷动作")
                : t("还没有添加快捷动作", "No shortcut actions added yet"));
    } finally {
        shortcutsLoading = false;
        renderShortcutList();
        $("#shortcut-list").append(...faults.map(unreadableEntry));
    }
}

function syncShortcutDialog() {
    const form = $("#new-shortcut");
    const text = form.elements.text.value;
    $("#new-shortcut-count").textContent = text.length + " / 64";
    $("#save-shortcut").disabled = selectedShortcutSlot === null || text.length === 0;
}

function buildShortcutPicker() {
    const picker = $("#shortcut-slot-picker");
    const available = availableShortcutSlots();
    if (!available.length) {
        selectedShortcutSlot = null;
        picker.replaceChildren(element("p", "muted", t("所有按键组合都已添加。", "All button gestures are already added.")));
        syncShortcutDialog();
        return;
    }
    if (!available.some(slot => slot.index === selectedShortcutSlot)) {
        selectedShortcutSlot = available[0].index;
    }
    const row = element("div", "gesture-row");
    for (const slot of available) {
        const button = element("button", "gesture", slotDisplayLabel(slot));
        button.type = "button";
        button.dataset.index = String(slot.index);
        button.setAttribute("aria-pressed", String(slot.index === selectedShortcutSlot));
        button.addEventListener("click", () => {
            selectedShortcutSlot = slot.index;
            for (const other of $$("#shortcut-slot-picker .gesture")) {
                other.setAttribute("aria-pressed", String(Number(other.dataset.index) === selectedShortcutSlot));
            }
            syncShortcutDialog();
        });
        row.append(button);
    }
    picker.replaceChildren(row);
    syncShortcutDialog();
}

function openShortcutDialog() {
    if (!availableShortcutSlots().length) {
        status(t("所有按键组合都已添加", "All button gestures are already added"));
        return;
    }
    selectedShortcutSlot = null;
    const form = $("#new-shortcut");
    form.reset();
    syncShortcutDialog();
    buildShortcutPicker();
    $("#shortcut-dialog").showModal();
    form.elements.text.focus();
}

function closeShortcutDialog() {
    selectedShortcutSlot = null;
    const dialog = $("#shortcut-dialog");
    if (dialog.open) dialog.close();
    $("#new-shortcut").reset();
    $("#shortcut-slot-picker").replaceChildren();
    syncShortcutDialog();
}

$("#add-shortcut").addEventListener("click", openShortcutDialog);
$("#close-shortcut-dialog").addEventListener("click", closeShortcutDialog);
$("#cancel-shortcut").addEventListener("click", closeShortcutDialog);
$("#new-shortcut").elements.text.addEventListener("input", syncShortcutDialog);
$("#shortcut-dialog").addEventListener("close", () => {
    selectedShortcutSlot = null;
    $("#new-shortcut").reset();
    $("#shortcut-slot-picker").replaceChildren();
    syncShortcutDialog();
});

submit("#new-shortcut", async (form) => {
    if (selectedShortcutSlot === null) throw Error(t("请先选择一个按键组合", "Select a button gesture first"));
    const slot = shortcutSlots.find(item => item.index === selectedShortcutSlot);
    if (!slot || shortcuts.has(slot.index)) throw Error(t("这个按键组合不可用或已经添加", "This gesture is unavailable or already added"));
    const value = validateShortcutText(form.elements.text.value);
    await manage(9, [[2, slot.index], [3, value]]);
    shortcuts.set(slot.index, { ...slot, text: value });
    closeShortcutDialog();
    renderShortcutList();
    const label = slotDisplayLabel(slot);
    status(isEnglish() ? `Added “${label}”` : "已添加「" + label + "」");
});

click("#bind", async () => {
    await manage(7, [[2, true]]);
    await readSettings();
    status(t(
        "已绑定本机。退出网页管理后，把光标放到文本编辑器里测试",
        "Bound to this computer. Exit web management and test in a text editor."
    ));
});

/* ---------- backup ---------- */

const backupHeaderLength = 36;
const backupTagLength = 16;
const backupFrameMax = 3 + 540 + backupTagLength;
const backupIterations = 600_000;
const backupFileMaxBytes = 8 * 1024 * 1024;

async function backupKey(password, salt) {
    const secret = bytes.encode(password);
    try {
        if (Array.from(password).length < 12 || secret.length > 1024) {
            throw Error(t(
                "备份密码需至少 12 个字符，且不超过 1024 个 UTF-8 字节",
                "Backup password must be at least 12 characters and at most 1024 UTF-8 bytes"
            ));
        }
        const material = await crypto.subtle.importKey("raw", secret, "PBKDF2", false, ["deriveBits"]);
        return new Uint8Array(await crypto.subtle.deriveBits(
            { name: "PBKDF2", hash: "SHA-256", salt, iterations: backupIterations }, material, 256));
    } finally {
        secret.fill(0);
    }
}

async function wrapBackupKey(operation, key, header) {
    if (!board?.backupTransportKey) throw Error(t("请重新解锁设备后再操作备份", "Re-unlock the device before backing up"));
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const additionalData = join(Uint8Array.of(operation), header);
    const sealed = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData }, board.backupTransportKey, key);
    return join(iv, new Uint8Array(sealed));
}

async function backupEntropy(wrapped, salt) {
    const sequence = new Uint8Array(4);
    new DataView(sequence.buffer).setUint32(0, ++board.backupEntropySequence);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const input = crypto.getRandomValues(new Uint8Array(32));
    const additionalData = join(bytes.encode("BlueKey DRBG backup v1"), sequence, wrapped.subarray(0, 12), salt, token);
    try {
        const sealed = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData }, board.backupTransportKey, input);
        return join(sequence, iv, new Uint8Array(sealed));
    } finally {
        input.fill(0);
        additionalData.fill(0);
    }
}

function backupFrames(file) {
    if (file.length < backupHeaderLength + 2 * backupTagLength + 2 || file.length > backupFileMaxBytes ||
        text.decode(file.subarray(0, 7)) !== "BLUEKEY" || file[7] !== 10) {
        throw Error(t("BlueKey 备份格式无效", "Invalid BlueKey backup format"));
    }
    const frames = [];
    let cursor = backupHeaderLength + backupTagLength;
    while (cursor < file.length) {
        if (cursor + 2 > file.length) break;
        const length = file[cursor] * 256 + file[cursor + 1];
        cursor += 2;
        const end = cursor + length;
        if (length > backupFrameMax || end > file.length) break;
        if (length === backupTagLength && end === file.length) {
            return { frames, footer: file.subarray(cursor, end) };
        }
        if (length <= backupTagLength + 3) break;
        frames.push(file.subarray(cursor, end));
        cursor = end;
    }
    throw Error(t("备份记录不完整或超过设备容量", "Backup archive is incomplete or exceeds device capacity"));
}

async function verifyBackupFrame(key, header, sequence, frame) {
    const aad = join(header, new Uint8Array(4));
    new DataView(aad.buffer).setUint32(header.length, sequence);
    const iv = header.slice(-12);
    for (let index = 0; index < 4; index++) iv[8 + index] ^= aad[header.length + index];
    const decoded = await crypto.subtle.decrypt({ name: "AES-GCM", iv, additionalData: aad }, key, frame);
    const plain = new Uint8Array(decoded);
    const kind = plain[0];
    plain.fill(0);
    return kind;
}

// Backup uses the same OATH proof as the verification-code page, not the backup password.
async function backupOATHGrant(password, required = false) {
    if (!password && !required) return undefined;
    const opened = await manage(31, []);
    if (!opened.get(3)) return opened.get(1);
    if (!password) throw Error(t("目标设备设有验证码密码，恢复验证码前请输入该密码", "Target device has a TOTP password; enter it before restoring TOTP codes"));
    const challenge = opened.get(4);
    const key = await oathDeriveKey(password, opened.get(2));
    const client = crypto.getRandomValues(new Uint8Array(8));
    try {
        const proof = await oathHmacSha1(key, challenge);
        const admitted = await manage(31, [[2, proof], [3, client]]);
        const expected = await oathHmacSha1(key, client);
        if (!bytesEqual(admitted.get(5), expected)) throw Error(t("设备验证码认证回复无效", "Invalid TOTP authentication reply from device"));
        const token = admitted.get(1);
        if (!(token instanceof Uint8Array) || token.length !== 16) throw Error(t("设备未返回验证码授权", "Device did not return a TOTP grant"));
        return token;
    } finally {
        key.fill(0);
    }
}

submit("#backup", async (form) => {
    const password = form.elements.password.value;
    const confirmation = form.elements.confirmation.value;
    const recovery = form.elements.recovery.checked;
    const oathPassword = form.elements.oathPassword.value;
    const omissions = $("#backup-omissions");
    omissions.hidden = true;
    $("ul", omissions).replaceChildren();
    form.reset();
    if (password !== confirmation) throw Error(t("两次输入的备份密码不同", "Backup passwords do not match"));
    status(t("正在派生备份密钥", "Deriving backup key"));
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const key = await backupKey(password, salt);
    let started = false, oathGrant;
    let resultUnknown = false;
    const epoch = visibilityEpoch;
    try {
        oathGrant = await backupOATHGrant(oathPassword);
        const wrapped = await wrapBackupKey(10, key, salt);
        const reply = await confirmManage(10, [[2, wrapped], [3, salt], [5, await backupEntropy(wrapped, salt)],
            [6, recovery], ...(oathGrant ? [[98, oathGrant]] : [])],
            recovery ? t("恢复导出", "Recovery export") : t("备份数据", "Export backup"));
        started = true;
        const verifier = await crypto.subtle.importKey("raw", key, "AES-GCM", false, ["decrypt"]);
        key.fill(0);
        const header = reply.get(1), tag = reply.get(2);
        if (header?.length !== backupHeaderLength || tag?.length !== backupTagLength) {
            throw Error(t("设备返回的备份头无效", "Invalid backup header returned by device"));
        }
        await verifyBackupFrame(verifier, header, 0, tag);
        const parts = [header, tag];
        const maximum = Math.floor(backupFileMaxBytes / (backupTagLength + 6));
        let sequence = 1;
        let skipped = 0;
        let outputBytes = backupHeaderLength + backupTagLength;
        for (let index = 0; index <= maximum; index++) {
            requireVisibleTransfer(epoch);
            const reply = await manage(11, [[2, sequence]]);
            requireVisibleTransfer(epoch);
            if (recovery && reply.has(3)) {
                $("ul", omissions).append(element("li", "", recordFault(reply.get(3))));
                omissions.hidden = false;
                skipped++;
                continue;
            }
            const frame = reply.get(1);
            if (!frame || frame.length > backupFrameMax ||
                (frame.length !== backupTagLength && frame.length <= backupTagLength + 3)) {
                throw Error(t("设备返回的备份记录无效", "Invalid backup frame returned by device"));
            }
            await verifyBackupFrame(verifier, header, sequence, frame);
            outputBytes += 2 + frame.length;
            if (outputBytes > backupFileMaxBytes) throw Error(t("备份文件超过网页支持的大小", "Backup file exceeds supported size"));
            parts.push(Uint8Array.of(frame.length >> 8, frame.length & 255), frame);
            if (frame.length === backupTagLength) {
                if ((reply.get(2) ?? 0) !== skipped) throw Error(t("恢复导出的遗漏清单不完整", "Recovery export omission list is incomplete"));
                const url = URL.createObjectURL(new Blob(parts, { type: "application/octet-stream" }));
                const anchor = document.createElement("a");
                anchor.href = url;
                anchor.download = "BlueKey-" + new Date().toISOString().slice(0, 10) + ".bluekey";
                anchor.click();
                setTimeout(() => URL.revokeObjectURL(url), 1000);
                status(isEnglish()
                    ? `Downloaded encrypted backup (${sequence - 1} segments${skipped ? `, skipped ${skipped} unreadable records` : ""})`
                    : "已下载密码加密备份，共 " + (sequence - 1) + " 个数据段" + (skipped ? "，跳过 " + skipped + " 条无法验证的记录" : ""));
                return;
            }
            if (sequence % 32 === 0) status(isEnglish() ? `Backed up ${sequence} records` : "已备份 " + sequence + " 条记录");
            sequence++;
        }
        throw Error(t("设备返回的备份超过容量", "Backup returned by device exceeds capacity"));
    } catch (error) {
        resultUnknown = error.outcomeUnknown === true;
        if (error.code === 0xe6) throw Error(t("请填写独立的验证码密码后再备份", "Enter the TOTP password before backing up"));
        const wrapped = Error(t("备份未完成。 ", "Backup incomplete. ") + error.message, { cause: error });
        wrapped.outcomeUnknown = resultUnknown;
        throw wrapped;
    } finally {
        key.fill(0);
        if (started && !resultUnknown) await manage(15).catch(() => {});
        if (oathGrant && !resultUnknown) await manage(32, [[98, oathGrant]]).catch(() => {});
    }
});

submit("#restore", async (form) => {
    const file = form.elements.file.files[0];
    const password = form.elements.password.value;
    const oathPassword = form.elements.oathPassword.value;
    form.elements.password.value = form.elements.oathPassword.value = "";
    if (!file || file.size > backupFileMaxBytes) throw Error(t("备份文件大小无效，最多支持 8 MiB", "Invalid backup file size (up to 8 MiB)"));
    const ciphertext = new Uint8Array(await file.arrayBuffer());
    const { frames, footer } = backupFrames(ciphertext);
    if (!(await ask(
        t("恢复加密备份", "Restore encrypted backup"),
        isEnglish()
            ? `Import ${frames.length} segments into this empty BlueKey? Current PIN, settings, and pairings are kept.`
            : "把备份中的 " + frames.length + " 个数据段导入空库？原 PIN、设置和配对会保留。",
        t("开始恢复", "Start restore")
    ))) return;
    status(t("正在派生备份密钥", "Deriving backup key"));
    const key = await backupKey(password, ciphertext.subarray(8, 24));
    let started = false, oathGrant;
    let resultUnknown = false;
    const epoch = visibilityEpoch;
    try {
        try {
            const header = ciphertext.subarray(0, backupHeaderLength);
            // Authenticate the entire file before the first direct device write.
            const verifier = await crypto.subtle.importKey("raw", key, "AES-GCM", false, ["decrypt"]);
            await verifyBackupFrame(verifier, header, 0, ciphertext.subarray(backupHeaderLength, backupHeaderLength + backupTagLength));
            let containsOath = false;
            for (const [index, frame] of frames.entries()) {
                requireVisibleTransfer(epoch);
                const kind = await verifyBackupFrame(verifier, header, index + 1, frame);
                containsOath ||= kind === 2;
            }
            await verifyBackupFrame(verifier, header, frames.length + 1, footer);
            oathGrant = await backupOATHGrant(oathPassword, containsOath);
            await confirmManage(12, [[2, await wrapBackupKey(12, key, header)], [3, header],
                [4, ciphertext.subarray(backupHeaderLength, backupHeaderLength + backupTagLength)], ...(oathGrant ? [[98, oathGrant]] : [])],
                t("恢复数据", "Restore backup"));
        } catch (error) {
            if (error.code === 0x33 || error.name === "OperationError") {
                throw Error(t("备份密码错误或备份文件损坏，尚未写入设备", "Wrong backup password or corrupted archive. Nothing was written."));
            }
            if (error.code === 238) {
                throw Error(t("这块 BlueKey 还有用户数据，不能恢复。请先使用「清空数据」。", "This BlueKey still contains user data. Clear data first before restoring."));
            }
            throw error;
        }
        started = true;
        key.fill(0);
        for (const [index, frame] of frames.entries()) {
            requireVisibleTransfer(epoch);
            await manage(13, [[2, index + 1], [3, frame]]);
            if ((index + 1) % 32 === 0) status(isEnglish() ? `Restored ${index + 1} segments` : "已写入 " + (index + 1) + " 个数据段");
        }
        requireVisibleTransfer(epoch);
        if (!board || !token) throw Error(t("恢复时连接断开，重新连接后请检查已写入的记录。", "Disconnected during restore. Reconnect to inspect written records."));
        await manage(14, [[2, frames.length + 1], [3, footer]]);
        form.reset();
        resetFileLabel(form.elements.file);
        status(t("备份已恢复，原 PIN 和蓝牙配对保留", "Backup restored. Existing PIN and Bluetooth pairings were kept."));
    } catch (error) {
        resultUnknown = error.outcomeUnknown === true;
        if (error.code === 0xe6 && !started) throw Error(t("目标设备设有验证码密码，恢复该类数据前需授权", "Target device has a TOTP password required to restore TOTP data"));
        if (started && resultUnknown) {
            const unknown = Error(t(
                "设备没有返回确认，无法判断恢复是否完成。请重新连接并检查目标板中的条目。",
                "Device did not confirm completion. Reconnect and inspect the items on the device."
            ), { cause: error });
            unknown.outcomeUnknown = true;
            throw unknown;
        }
        if (started) throw Error(t("恢复未完成。已成功写入的条目会保留，请检查设备数据。 ", "Restore incomplete. Already written items remain; check the device. ") + error.message, { cause: error });
        throw error;
    } finally {
        key.fill(0);
        if (started && !resultUnknown) await manage(15).catch(() => {});
        if (oathGrant && !resultUnknown) await manage(32, [[98, oathGrant]]).catch(() => {});
    }
});


/* ---------- device reset ---------- */

let resetExpectingDisconnect = null;
let pendingResumeReset = null;
let resetDialogSettle = null;

function renderResetOptions() {
    const container = $("#reset-options");
    const list = (items) => {
        const ul = document.createElement("ul");
        for (const item of items) {
            const li = document.createElement("li");
            li.textContent = item;
            ul.append(li);
        }
        return ul;
    };
    const cards = DEVICE_RESET_OPTIONS.map((rawOption) => {
        const option = getLocalizedDeviceResetOption(rawOption);
        const card = document.createElement("article");
        card.className = "card reset-option";
        card.dataset.resetId = option.id;

        const head = document.createElement("div");
        head.className = "card-head row";
        const headText = document.createElement("div");
        const title = document.createElement("h2");
        title.textContent = option.title;
        const summary = document.createElement("p");
        summary.textContent = option.summary;
        headText.append(title, summary);
        const pill = document.createElement("span");
        pill.className = option.badgeTone === "warn" ? "pill pill-warn" : "pill";
        pill.textContent = option.badge;
        head.append(headText, pill);

        const body = document.createElement("div");
        body.className = "card-body";

        const grid = document.createElement("div");
        grid.className = "reset-scope-grid";

        const clearBlock = document.createElement("div");
        clearBlock.className = "reset-scope-block is-clear";
        const clearTitle = document.createElement("h3");
        clearTitle.textContent = t("将会清除", "Will clear");
        clearBlock.append(clearTitle, list(option.clears));

        const keepBlock = document.createElement("div");
        keepBlock.className = "reset-scope-block";
        const keepTitle = document.createElement("h3");
        keepTitle.textContent = t("将会保留", "Will keep");
        keepBlock.append(keepTitle, list(option.keeps));

        grid.append(clearBlock, keepBlock);

        const consequence = document.createElement("p");
        consequence.className = "reset-consequence";
        const strong = document.createElement("strong");
        strong.textContent = t("操作后果：", "Consequence: ");
        consequence.append(strong, option.consequence);

        const actions = document.createElement("div");
        actions.className = "form-actions end";
        const button = document.createElement("button");
        button.type = "button";
        button.className = "btn btn-danger";
        button.dataset.resetOp = String(option.operation);
        button.textContent = option.buttonLabel;
        button.addEventListener("click", () => void run(() => startDeviceReset(option.operation)));
        actions.append(button);

        body.append(grid, consequence, actions);
        card.append(head, body);
        return card;
    });
    container.replaceChildren(...cards);
}

function renderResetDialogScope(option) {
    const scope = $("#reset-dialog-scope");
    const opLine = document.createElement("p");
    const opStrong = document.createElement("strong");
    opStrong.textContent = t("当前操作：", "Action: ");
    opLine.append(opStrong, option.title);

    const clearWrap = document.createElement("div");
    const clearLabel = document.createElement("strong");
    clearLabel.textContent = t("将会清除：", "Will clear: ");
    const clearList = document.createElement("ul");
    for (const item of option.clears) {
        const li = document.createElement("li");
        li.textContent = item;
        clearList.append(li);
    }
    clearWrap.append(clearLabel, clearList);

    const keepLine = document.createElement("p");
    const keepStrong = document.createElement("strong");
    keepStrong.textContent = t("将会保留：", "Will keep: ");
    keepLine.append(keepStrong, option.keeps.join(isEnglish() ? "; " : "；"));

    const consequenceLine = document.createElement("p");
    const consequenceStrong = document.createElement("strong");
    consequenceStrong.textContent = t("操作后果：", "Consequence: ");
    consequenceLine.append(consequenceStrong, option.consequence);

    scope.replaceChildren(opLine, clearWrap, keepLine, consequenceLine);
}

function normalizeResetInput(value) {
    return String(value ?? "").replace(/\s/gu, "").toLowerCase();
}

function askDeviceResetConfirmationText(option, challenge) {
    const dialog = $("#reset-dialog");
    const form = $("#reset-dialog-form");
    const input = $("#reset-dialog-input");
    const hint = $("#reset-dialog-hint");
    const submitBtn = $("#reset-dialog-submit");
    const countdown = $("#reset-dialog-countdown");
    const expectedText = formatDeviceResetConfirmation(option, challenge.digits);
    const normalizedExpected = normalizeResetInput(expectedText);

    $("#reset-dialog-title").textContent = isEnglish() ? `Confirm: ${option.title}` : "确认" + option.title;
    $("#reset-dialog-expected").textContent = expectedText;
    renderResetDialogScope(option);
    input.value = "";
    submitBtn.disabled = true;
    hint.textContent = t(
        "不区分大小写，空格可省略；输入一致后即可进入设备按键确认。",
        "Case-insensitive; spaces optional. Once matched, proceed to button confirmation on device."
    );
    hint.classList.remove("is-match");

    const deadline = Date.now() + challenge.remainingMs;
    let timer = null;
    const settle = (value) => {
        if (timer) {
            clearInterval(timer);
            timer = null;
        }
        input.oninput = null;
        form.onsubmit = null;
        if (dialog.open) dialog.close();
        const resolve = resetDialogResolve;
        resetDialogResolve = null;
        resetDialogSettle = null;
        resolve?.(value);
    };
    let resetDialogResolve = null;
    resetDialogSettle = settle;

    const updateCountdown = () => {
        const seconds = Math.max(0, Math.ceil((deadline - Date.now()) / 1000));
        countdown.textContent = seconds > 0
            ? (isEnglish() ? `Enter within ${seconds} s` : `请在 ${seconds} 秒内输入确认文字`)
            : t("确认窗口已超时", "Confirmation window expired");
        if (seconds <= 0) settle({ expired: true });
    };

    input.oninput = () => {
        const matches = normalizeResetInput(input.value) === normalizedExpected;
        submitBtn.disabled = !matches;
        hint.classList.toggle("is-match", matches);
        hint.textContent = matches
            ? t(
                "确认文字已匹配，点击下方按钮后请在设备上短按确认键。",
                "Text matched. Click the button below, then short-press confirm on BlueKey."
            )
            : t(
                "不区分大小写，空格可省略；输入一致后即可进入设备按键确认。",
                "Case-insensitive; spaces optional. Once matched, proceed to button confirmation on device."
            );
    };

    form.onsubmit = (event) => {
        event.preventDefault();
        if (normalizeResetInput(input.value) !== normalizedExpected) return;
        settle({ confirmed: true, text: input.value });
    };

    updateCountdown();
    timer = setInterval(updateCountdown, 500);
    dialog.showModal();
    requestAnimationFrame(() => input.focus());

    return new Promise((resolve) => {
        resetDialogResolve = resolve;
    });
}

$("#reset-dialog-cancel").addEventListener("click", () => resetDialogSettle?.({ cancelled: true }));
$("#reset-dialog-x").addEventListener("click", () => resetDialogSettle?.({ cancelled: true }));
$("#reset-dialog").addEventListener("cancel", (event) => {
    event.preventDefault();
    resetDialogSettle?.({ cancelled: true });
});

async function refreshResetStatus() {
    if (!board || !token) return;
    const banner = $("#reset-resume-banner");
    const snapshot = parseDeviceResetStatus(await manage(54));
    if (snapshot.phase === 1 && snapshot.id && snapshot.operation) {
        pendingResumeReset = { operation: snapshot.operation, id: snapshot.id };
        const rawOption = getDeviceResetOption(snapshot.operation);
        const option = rawOption && getLocalizedDeviceResetOption(rawOption);
        const label = option ? option.title : (isEnglish() ? `Reset #${snapshot.operation}` : `清除操作 #${snapshot.operation}`);
        $("#reset-resume-text").textContent = isEnglish()
            ? `An unfinished “${label}” was found on the device (${snapshot.progress}%). Click the button to resume.`
            : `检测到设备上有一项未完成的「${label}」（进度 ${snapshot.progress}%），可点击右侧按钮继续完成。`;
        banner.hidden = false;
    } else {
        pendingResumeReset = null;
        banner.hidden = true;
    }
}

async function startDeviceReset(operation, resumeId = undefined) {
    if (!board || !token) throw Error(t("请先连接并解锁设备", "Connect and unlock the device first"));
    const rawOption = getDeviceResetOption(operation);
    if (!rawOption) throw Error(t("不支持的清除类型", "Unsupported reset operation"));
    const option = getLocalizedDeviceResetOption(rawOption);
    const current = board;

    const rawChallenge = await manage(51, [[2, operation], ...(resumeId ? [[5, resumeId]] : [])]);
    const challenge = parseDeviceResetChallenge(rawChallenge, operation);

    const decision = await askDeviceResetConfirmationText(option, challenge);
    if (decision?.cancelled) {
        await manage(53, [[3, challenge.token]]).catch(() => {});
        status(isEnglish() ? `Cancelled: ${option.title}` : "已取消" + option.title);
        return;
    }
    if (decision?.expired) {
        await manage(53, [[3, challenge.token]]).catch(() => {});
        throw Error(isEnglish()
            ? `${option.title} confirmation timed out. Please try again.`
            : option.title + "确认文字输入超时，请重新发起");
    }

    const waitReply = await current.submitDeviceReset(
        operation, rawChallenge, decision.text, option.confirmationLabel, token);
    const waitMs = waitReply?.get(1) ?? 30000;

    const result = await waitForDeviceResetExecution({
        board: current,
        option,
        challengeToken: challenge.token,
        waitMs,
        keyPrompt,
        readStatus: () => manage(54),
        cancelReset: (id) => manage(53, [[3, id]]),
        onProgress: (snapshot) => {
            const stageText = deviceResetStageLabel(snapshot.stage, option.operation);
            status(isEnglish()
                ? `${option.title}: ${stageText} (${snapshot.progress}%)`
                : `${option.title}：${stageText}（${snapshot.progress}%）`);
        },
        onExpectDisconnect: (message) => {
            resetExpectingDisconnect = message;
            if (option.clearsBonds) chooseDevice = true;
        },
        isActive: () => current === board && !document.hidden,
    });

    if (result.outcome === "cancelled") {
        status(isEnglish() ? `Cancelled: ${option.title}` : "已取消" + option.title);
        return;
    }
    if (result.outcome === "disconnected") {
        status(result.message);
        return;
    }
    if (result.outcome === "complete") {
        resetExpectingDisconnect = result.message;
        if (option.clearsBonds) chooseDevice = true;
        $("#reset-resume-banner").hidden = true;
        pendingResumeReset = null;
        status(result.message);
    }
}

renderResetOptions();
click("#reset-resume-btn", async () => {
    if (!pendingResumeReset) return;
    await startDeviceReset(pendingResumeReset.operation, pendingResumeReset.id);
});

/* ---------- session ---------- */

click("#lock", async () => {
    const current = board;
    await manage(16);
    if (current !== board) return;
    if (current instanceof UsbBoard) {
        disconnected();
        await current.disconnect();
        status(t("已锁定，正在恢复日常 USB 功能。", "Locked. Restoring normal USB functions."));
        return;
    }
    board.pinEntryUntil = undefined;
    locked();
    status(t(
        "凭据存储已锁定。请五击 BOOT，再输入 PIN 并短按确认。",
        "Vault locked. Press BOOT 5 times, enter your PIN, and short-press to confirm."
    ));
});

/* ---------- language ---------- */

$("#lang-toggle").addEventListener("click", () => toggleLocale());

onLocaleChange(() => {
    applyDomTranslations(document);
    syncMaintenanceNavLabel();
    // Keep selected filenames intact; only reset placeholders were refreshed by applyDomTranslations.
    for (const input of $$('input[type="file"]')) {
        const label = input.closest(".file-field")?.querySelector(".file-name");
        if (label && input.files?.[0]) label.textContent = input.files[0].name;
    }
    const savedConfirm = settings.elements.confirm.value;
    const savedName = settings.elements.name.value;
    const savedClick = settings.elements.click.value;
    const savedKey = settings.elements.key.value;
    const savedPinCacheMode = pinCacheForm.elements.mode.value;
    const savedPinCacheSeconds = pinCacheForm.elements.seconds.value;
    const savedLightStates = lightState.map(({ repeats, steps }) => ({ repeats, steps: steps.map(s => ({ ...s })) }));

    buildLightEvents();
    lightState.forEach((state, index) => {
        state.repeats = savedLightStates[index].repeats;
        state.steps = savedLightStates[index].steps;
        renderLightSteps(index);
        renderLightDefaultPreview(state, index);
    });
    syncLightTestButtons();

    const confirmSelect = settings.elements.confirm;
    const choices = [unavailablePin, ...(boardCapabilities?.confirmPins ?? [])];
    confirmSelect.replaceChildren(...(activeConfirmPin === undefined
        ? [new Option(t("不可用", "Unavailable"), "")]
        : choices.map((pin) => new Option(pin === unavailablePin ? t("不设置", "None") : `GPIO${pin}`, String(pin)))));
    confirmSelect.disabled = activeConfirmPin === undefined || choices.length === 1;
    if (activeConfirmPin !== undefined) confirmSelect.value = savedConfirm || String(activeConfirmPin);
    $("#confirm-hint").textContent = activeConfirmPin === undefined
        ? t("未取得此设备的确认键能力，保留现有设置。", "Could not load button capabilities; keeping existing setting.")
        : choices.length === 1
            ? t("此设备没有可配置的主按键。", "This device has no configurable main button.")
            : t(
                "主按键用于快捷输入和 USB OTP 槽位。关闭主按键后，USB 槽由 BOOT 触发，蓝牙快捷输入停用。等待确认时，两键均可用。",
                "The main button triggers shortcuts and USB OTP slots. When disabled, BOOT triggers USB slots and BLE shortcuts are off. Both keys confirm prompts."
            );
    const lightHint = $("#light-capability");
    lightHint.textContent = !boardCapabilities
        ? t("未取得此设备的灯效能力。", "Could not load LED capabilities.")
        : !boardCapabilities.mask
            ? t("此设备没有可配置的灯色。", "This device has no configurable LED colors.")
            : !lastLightSequences
                ? t("设备当前的灯效无法读取；可恢复板载默认灯效。", "Current LED effects could not be read. You can restore defaults.")
                : "";
    lightHint.hidden = !lightHint.textContent;
    const shortcutHint = $("#shortcut-capability");
    shortcutHint.textContent = activeConfirmPin === undefined
        ? t("未取得此设备的快捷键能力。", "Could not load shortcut button capabilities.")
        : shortcutSlots.length && activeConfirmPin === unavailablePin
            ? t("设置主按键后，才可在设备上触发快捷输入。", "Configure a main button to trigger shortcuts on the device.")
            : "";
    shortcutHint.hidden = !shortcutHint.textContent;

    settings.elements.name.value = savedName;
    settings.elements.click.value = savedClick;
    settings.elements.key.value = savedKey;
    pinCacheForm.elements.mode.value = savedPinCacheMode;
    pinCacheForm.elements.seconds.value = savedPinCacheSeconds;

    if (lastDeviceInfo) renderDeviceInfo(lastDeviceInfo);
    renderBonds(lastBonds);
    renderBindState();
    renderShortcutList();
    renderResetOptions();
    if (!token) {
        $("#passkey-count").textContent = isEnglish()
            ? `— · up to ${credentialCapacity} total`
            : "— · 本设备共可存储 " + credentialCapacity + " 个";
        const newPinLen = bytes.encode($("#setup-pin-new").value).length;
        $("#new-pin-count").textContent = isEnglish() ? `${newPinLen} / 63 bytes` : `${newPinLen} / 63 字节`;
    }
    updatePinEntryCountdown();
    updateTOTPCountdown();
    itemManager.refreshLocale();
    render();
});

/* ---------- start ---------- */

for (const control of $$("form, input, select, textarea")) {
    if (control.tagName === "INPUT" && control.type === "password") control.autocomplete = "new-password";
    else if (!control.hasAttribute("autocomplete")) control.setAttribute("autocomplete", "off");
    control.setAttribute("data-1p-ignore", "true");
    control.setAttribute("data-lpignore", "true");
    control.setAttribute("data-bwignore", "true");
    control.setAttribute("data-protonpass-ignore", "true");
    control.setAttribute("data-form-type", "other");
}

const flashEntryLink = $("#flash-entry");
if (flashEntryLink && location.pathname.startsWith("/manage/")) {
    flashEntryLink.href = "../flash/";
    flashEntryLink.removeAttribute("target");
    flashEntryLink.removeAttribute("rel");
}

applyBoardSettings(null);
render();
selectPanel();
