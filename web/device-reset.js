export const DEVICE_RESET_OPTIONS = Object.freeze([
    Object.freeze({
        operation: 1,
        id: "clear-user-data",
        title: "清空用户数据",
        confirmationLabel: "清空用户数据",
        badge: "保留设置与配对",
        badgeTone: "neutral",
        summary: "清除所有个人凭据、种子和当前 PIN，让设备回到可导入备份或重新初始化的状态。",
        clears: Object.freeze([
            "所有登录信息、支付卡、安全笔记",
            "所有通行密钥（FIDO2 / WebAuthn）",
            "所有验证码（TOTP）与快捷输入",
            "USB 端 PIV、OpenPGP 与 OTP 槽位数据",
            "当前设备 PIN（清除后需重新设置新 PIN）",
        ]),
        keeps: Object.freeze([
            "设备名称、灯效、按键等设备设置",
            "现有蓝牙配对绑定（电脑和手机无需重新配对）",
        ]),
        consequence: "所有未备份的凭据、通行密钥与验证码将永久丢失且无法找回；完成后设备会自动重启，重启后需重新设置设备 PIN。",
        touchPromptTitle: "请短按 BlueKey 确认：清空用户数据",
        touchPromptDescription: "短按设备上的 BOOT 键（或主按键）后将立即清空用户数据：永久清除所有登录信息、支付卡、安全笔记、通行密钥、验证码、快捷输入、PIV/OpenPGP/OTP 与当前 PIN（保留设备设置与蓝牙配对），不可撤销，完成后设备将重启。",
        disconnectMessage: "设备正在重启以完成「清空用户数据」。重启后请重新连接并设置新的设备 PIN。",
        buttonLabel: "清空用户数据…",
        clearsBonds: false,
    }),
    Object.freeze({
        operation: 2,
        id: "reset-settings",
        title: "重置设置与配对",
        confirmationLabel: "重置设置与配对",
        badge: "保留 PIN 与用户数据",
        badgeTone: "neutral",
        summary: "将设备外观、按键与安全设置恢复为出厂默认，并清除板端所有蓝牙配对绑定。",
        clears: Object.freeze([
            "所有设备设置（设备名称、连击间隔、键盘报告间隔、主按键、9 组灯效、PIN 缓存时间）",
            "所有蓝牙配对绑定（电脑与手机需重新配对）",
        ]),
        keeps: Object.freeze([
            "当前设备 PIN",
            "所有用户数据（登录信息、支付卡、安全笔记、通行密钥、验证码与快捷输入）",
        ]),
        consequence: "当前蓝牙连接会立即断开并重启设备；重启后需先在系统蓝牙中移除旧配对并重新配对，再使用原 PIN 解锁。",
        touchPromptTitle: "请短按 BlueKey 确认：重置设置与配对",
        touchPromptDescription: "短按设备上的 BOOT 键（或主按键）后将立即把设备设置恢复出厂并清除所有蓝牙配对（保留原 PIN 与所有用户数据）。当前连接会断开，设备重启后需重新配对蓝牙。",
        disconnectMessage: "设备已断开连接并正在重启以完成「重置设置与配对」。请先在系统蓝牙中移除旧配对，重新配对后再用原 PIN 解锁。",
        buttonLabel: "重置设置与配对…",
        clearsBonds: true,
    }),
    Object.freeze({
        operation: 3,
        id: "erase-all",
        title: "全部擦除（恢复出厂）",
        confirmationLabel: "全部擦除",
        badge: "恢复出厂 · 不可撤销",
        badgeTone: "warn",
        summary: "彻底擦除设备上的所有用户数据、PIN、设备设置、蓝牙配对与自动填充授权，回到全新出厂状态。",
        clears: Object.freeze([
            "所有登录信息、支付卡、安全笔记、通行密钥、验证码与快捷输入",
            "USB 端 PIV、OpenPGP 与 OTP 槽位数据",
            "当前设备 PIN 与软件根密钥",
            "所有设备设置（恢复出厂默认）与全部蓝牙配对绑定",
            "已登记的自动填充客户端授权",
        ]),
        keeps: Object.freeze([
            "仅保留设备固件本身，不包含任何个人数据、设置或配对",
        ]),
        consequence: "所有数据、PIN、设置、蓝牙配对与自动填充授权将永久丢失且不可恢复；连接会断开并重启，需重新配对蓝牙、设置新 PIN 并重新登记自动填充。",
        touchPromptTitle: "请短按 BlueKey 确认：全部擦除（恢复出厂）",
        touchPromptDescription: "短按设备上的 BOOT 键（或主按键）后将立即执行全部擦除：永久删除所有用户数据、PIN、设备设置、蓝牙配对与自动填充授权（不可撤销）。连接会断开并重启，设备将回到全新出厂状态。",
        disconnectMessage: "设备已断开连接并正在重启以完成「全部擦除（恢复出厂）」。请先在系统蓝牙中移除旧配对，重新配对后再设置新的设备 PIN。",
        buttonLabel: "全部擦除（恢复出厂）…",
        clearsBonds: true,
    }),
]);

export function getDeviceResetOption(operation) {
    return DEVICE_RESET_OPTIONS.find(option => option.operation === operation);
}

export function formatDeviceResetConfirmation(option, digits) {
    if (!option?.confirmationLabel || typeof digits !== "string" || !/^[0-9]{4}$/.test(digits)) {
        throw Error("BlueKey 清除确认信息无效");
    }
    return `${option.confirmationLabel} ${digits}`;
}

export function parseDeviceResetChallenge(challenge, expectedOperation) {
    if (!(challenge instanceof Map)) throw Error("设备返回的清除挑战无效");
    const operation = challenge.get(1);
    const token = challenge.get(2);
    const digits = challenge.get(3);
    const remainingMs = challenge.get(4);
    if (![1, 2, 3].includes(operation) || (expectedOperation !== undefined && operation !== expectedOperation) ||
        !(token instanceof Uint8Array) || token.length !== 16 ||
        typeof digits !== "string" || !/^[0-9]{4}$/.test(digits) ||
        !Number.isInteger(remainingMs) || remainingMs < 1 || remainingMs > 120000) {
        throw Error("设备返回的清除挑战参数无效");
    }
    return { operation, token, digits, remainingMs };
}

export function parseDeviceResetStatus(statusMap) {
    if (!(statusMap instanceof Map)) return { phase: 0 };
    const phase = statusMap.get(1) ?? 0;
    const id = statusMap.get(2);
    return {
        phase,
        id: id instanceof Uint8Array && id.length === 16 ? id : undefined,
        operation: statusMap.get(3),
        progress: statusMap.get(4) ?? 0,
        restarting: statusMap.get(5) === true,
        preserveBondsFixture: statusMap.get(6) === true,
        stage: statusMap.get(7),
        workerState: statusMap.get(8),
    };
}

export function deviceResetStageLabel(stage, operation) {
    if (stage === 0) return "正在清除凭据与验证码记录";
    if (stage === 1) return "正在清除 PIV / OpenPGP / OTP 记录";
    if (stage === 2) return "正在清除通行密钥并重置用户域";
    if (stage === 3) return operation === 1 ? "正在完成清除" : "正在恢复设备默认设置";
    if (stage === 4) return operation === 3 ? "正在清除蓝牙配对" :
        operation === 1 ? "正在完成清除" : "正在清除蓝牙配对并收尾";
    if (stage === 5 && operation === 3) return "正在擦除整个 Vault 分区";
    if (stage === 6 && operation === 3) return "Vault 已擦除并验空，等待清除蓝牙配对";
    return "正在执行清除";
}

function sameBytes(left, right) {
    return left instanceof Uint8Array && right instanceof Uint8Array && left.length === right.length &&
        left.every((byte, index) => byte === right[index]);
}

function isDisconnectError(error, board) {
    return !board?.connected || error?.kind === "transport" || error?.name === "NetworkError";
}

/**
 * Poll device.reset.status after submitDeviceReset until physical confirmation,
 * completion, user cancellation, timeout, or expected post-confirm disconnect.
 */
export async function waitForDeviceResetExecution({
    board,
    option,
    challengeToken,
    waitMs,
    keyPrompt,
    readStatus,
    cancelReset,
    onProgress,
    onExpectDisconnect,
    isActive = () => true,
    pollIntervalMs = 350,
    sleep = ms => new Promise(resolve => setTimeout(resolve, ms)),
    now = () => Date.now(),
}) {
    if (!Number.isInteger(waitMs) || waitMs < 1 || waitMs > 120000) {
        throw Error("设备返回的按键确认窗口无效");
    }
    let cancelled = false;
    let startedOnBoard = false;
    let disconnectBeforeCompletion = option.operation === 3
        ? "设备已断开，尚未确认整区擦除完成。请重新连接确认设备状态。"
        : option.disconnectMessage;
    const deadline = now() + waitMs;
    const completionDeadline = () => deadline + 30000;

    keyPrompt.open({
        action: option.title,
        title: option.touchPromptTitle,
        description: option.touchPromptDescription,
        total: waitMs,
        onCancel: () => { cancelled = true; },
    });

    try {
        for (;;) {
            if (!isActive()) throw Error(option.title + "已中止");
            if (!startedOnBoard) {
                if (cancelled) {
                    await cancelReset(challengeToken).catch(() => {});
                    return { outcome: "cancelled" };
                }
                const remaining = deadline - now();
                if (remaining <= 0) {
                    await cancelReset(challengeToken).catch(() => {});
                    throw Error(option.title + "等待按键确认超时，未改动任何数据");
                }
                keyPrompt.update(remaining);
            } else if (now() >= completionDeadline()) {
                throw Error("设备清除耗时过长，请重新连接并检查清除状态");
            }

            await sleep(pollIntervalMs);
            if (!isActive()) throw Error(option.title + "已中止");
            if (!startedOnBoard && cancelled) {
                await cancelReset(challengeToken).catch(() => {});
                return { outcome: "cancelled" };
            }

            let snapshot;
            try {
                snapshot = parseDeviceResetStatus(await readStatus());
            } catch (error) {
                if ((startedOnBoard || option.clearsBonds) && isDisconnectError(error, board)) {
                    return { outcome: "disconnected", startedOnBoard, message: disconnectBeforeCompletion };
                }
                throw error;
            }

            const matchesToken = !snapshot.id || sameBytes(snapshot.id, challengeToken);
            if ((snapshot.phase === 1 || snapshot.phase === 2 || snapshot.phase === 3) &&
                matchesToken && (snapshot.operation === undefined || snapshot.operation === option.operation)) {
                if (!startedOnBoard) {
                    startedOnBoard = true;
                    keyPrompt.close();
                    onExpectDisconnect?.(disconnectBeforeCompletion);
                }
                if (option.operation === 3 && snapshot.stage === 6 && snapshot.phase === 1 &&
                    snapshot.workerState !== 3) {
                    const verifiedMessage = "Vault 已擦除并验空；蓝牙已断开，尚未确认配对清理完成。";
                    if (disconnectBeforeCompletion !== verifiedMessage) {
                        disconnectBeforeCompletion = verifiedMessage;
                        onExpectDisconnect?.(disconnectBeforeCompletion);
                    }
                }
                onProgress?.(snapshot);
                if (option.operation === 3 && snapshot.workerState === 3)
                    throw Error(snapshot.stage === 6
                        ? "Vault 已擦除并验空，但蓝牙配对清理未完成。"
                        : "恢复出厂未完成，请检查设备清除状态。");
                if (snapshot.phase === 2) {
                    return { outcome: "complete", status: snapshot, message: option.disconnectMessage };
                }
            }
        }
    } finally {
        keyPrompt.close();
    }
}
