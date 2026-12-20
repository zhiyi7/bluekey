import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import {
    DEVICE_RESET_OPTIONS,
    getDeviceResetOption,
    formatDeviceResetConfirmation,
    parseDeviceResetChallenge,
    parseDeviceResetStatus,
    deviceResetStageLabel,
    waitForDeviceResetExecution,
} from "./device-reset.js";

test("all three reset options specify clears, keeps, consequences, and touch prompts", () => {
    assert.deepEqual(DEVICE_RESET_OPTIONS.map(o => o.operation), [1, 2, 3]);
    for (const option of DEVICE_RESET_OPTIONS) {
        assert.ok(option.title.length > 0);
        assert.ok(option.confirmationLabel.length > 0);
        assert.ok(Array.isArray(option.clears) && option.clears.length > 0);
        assert.ok(Array.isArray(option.keeps) && option.keeps.length > 0);
        assert.ok(option.consequence.length > 10);
        assert.ok(option.touchPromptTitle.includes(option.title));
        assert.ok(option.touchPromptDescription.length > 20);
        assert.equal(formatDeviceResetConfirmation(option, "0427"), `${option.confirmationLabel} 0427`);
    }
    assert.equal(getDeviceResetOption(1).clearsBonds, false);
    assert.equal(getDeviceResetOption(2).clearsBonds, true);
    assert.equal(getDeviceResetOption(3).clearsBonds, true);
});

test("parseDeviceResetChallenge validates fields and rejects invalid challenges", () => {
    const token = new Uint8Array(16).fill(0xab);
    const parsed = parseDeviceResetChallenge(new Map([[1, 2], [2, token], [3, "0099"], [4, 90000]]), 2);
    assert.equal(parsed.operation, 2);
    assert.equal(parsed.digits, "0099");
    assert.equal(parsed.remainingMs, 90000);
    assert.throws(() => parseDeviceResetChallenge(new Map([[1, 1], [2, token], [3, "0099"], [4, 90000]]), 2));
    assert.throws(() => parseDeviceResetChallenge(new Map([[1, 2], [2, token], [3, "123"], [4, 90000]]), 2));
});

test("waitForDeviceResetExecution opens prompt with scope/consequences and completes on phase 2", async () => {
    const option = getDeviceResetOption(1);
    const token = new Uint8Array(16).fill(0x11);
    const opened = [];
    const closed = [];
    const progressEvents = [];
    const disconnectMessages = [];
    let pollCount = 0;

    const result = await waitForDeviceResetExecution({
        board: { connected: true },
        option,
        challengeToken: token,
        waitMs: 30000,
        keyPrompt: {
            open(cfg) { opened.push(cfg); },
            update() {},
            close() { closed.push(true); },
        },
        readStatus: async () => {
            pollCount++;
            if (pollCount === 1) return new Map([[1, 0]]);
            if (pollCount === 2) return new Map([[1, 1], [2, token], [3, 1], [4, 40], [7, 1], [8, 1]]);
            return new Map([[1, 2], [2, token], [3, 1], [4, 100], [5, true], [7, 3], [8, 2]]);
        },
        cancelReset: async () => {},
        onProgress: snapshot => progressEvents.push(snapshot),
        onExpectDisconnect: msg => disconnectMessages.push(msg),
        pollIntervalMs: 1,
        sleep: async () => {},
    });

    assert.equal(opened.length, 1);
    assert.equal(opened[0].title, option.touchPromptTitle);
    assert.equal(opened[0].description, option.touchPromptDescription);
    assert.equal(result.outcome, "complete");
    assert.equal(progressEvents.length, 2);
    assert.equal(disconnectMessages[0], option.disconnectMessage);
    assert.ok(closed.length >= 1);
    assert.equal(deviceResetStageLabel(0, 1), "正在清除凭据与验证码记录");
    assert.equal(parseDeviceResetStatus(new Map([[1, 0]])).phase, 0);
});

test("waitForDeviceResetExecution cancels board challenge when user cancels before touch", async () => {
    const option = getDeviceResetOption(2);
    const token = new Uint8Array(16).fill(0x22);
    const cancelledTokens = [];
    let promptCfg;

    const result = await waitForDeviceResetExecution({
        board: { connected: true },
        option,
        challengeToken: token,
        waitMs: 30000,
        keyPrompt: {
            open(cfg) { promptCfg = cfg; },
            update() {},
            close() {},
        },
        readStatus: async () => {
            promptCfg.onCancel();
            return new Map([[1, 0]]);
        },
        cancelReset: async id => { cancelledTokens.push(id); },
        pollIntervalMs: 1,
        sleep: async () => {},
    });

    assert.equal(result.outcome, "cancelled");
    assert.deepEqual(cancelledTokens, [token]);
});

test("factory erase disconnect without completion is not reported as success", async () => {
    const option = getDeviceResetOption(3);
    const token = new Uint8Array(16).fill(0x33);
    let calls = 0;

    const result = await waitForDeviceResetExecution({
        board: { connected: false },
        option,
        challengeToken: token,
        waitMs: 30000,
        keyPrompt: { open() {}, update() {}, close() {} },
        readStatus: async () => {
            if (++calls === 1) return new Map([[1, 1], [2, token], [3, 3], [4, 80], [7, 3], [8, 1]]);
            const err = Error("GATT disconnected");
            err.kind = "transport";
            throw err;
        },
        cancelReset: async () => {},
        pollIntervalMs: 1,
        sleep: async () => {},
    });

    assert.equal(result.outcome, "disconnected");
    assert.equal(result.startedOnBoard, true);
    assert.notEqual(result.message, option.disconnectMessage);
    assert.match(result.message, /尚未确认整区擦除完成/);
});

test("factory erase disconnect reports only the verified Vault milestone", async () => {
    const token = new Uint8Array(16).fill(0x45);
    const messages = [];
    let queries = 0;
    const result = await waitForDeviceResetExecution({
        board: { connected: true },
        option: getDeviceResetOption(3),
        challengeToken: token,
        waitMs: 30000,
        keyPrompt: { open() {}, update() {}, close() {} },
        readStatus: async () => {
            if (++queries < 3) return new Map([[1, 1], [2, token], [3, 3], [7, queries + 4], [8, 1]]);
            const error = Error("GATT disconnected");
            error.kind = "transport";
            throw error;
        },
        cancelReset: async () => {},
        onExpectDisconnect: message => messages.push(message),
        sleep: async () => {},
    });
    assert.equal(result.outcome, "disconnected");
    assert.match(messages[0], /尚未确认整区擦除完成/);
    assert.match(result.message, /Vault 已擦除并验空.*尚未确认配对清理完成/);
    assert.equal(result.message, messages[1]);
});

test("factory erase worker failure cannot be reported as complete", async () => {
    const token = new Uint8Array(16).fill(0x44);
    const option = getDeviceResetOption(3);
    assert.match(deviceResetStageLabel(5, 3), /整个 Vault 分区/);
    await assert.rejects(waitForDeviceResetExecution({
        board: { connected: true },
        option,
        challengeToken: token,
        waitMs: 30000,
        keyPrompt: { open() {}, update() {}, close() {} },
        readStatus: async () => new Map([[1, 1], [2, token], [3, 3], [7, 5], [8, 3]]),
        cancelReset: async () => {},
        sleep: async () => {},
    }), /恢复出厂未完成/);
});

test("index.html places 清除数据 under 维护 below 备份与恢复", () => {
    const html = fs.readFileSync(new URL("./index.html", import.meta.url), "utf8");
    const navMatch = html.match(/<p class="nav-label">维护<\/p>([\s\S]*?)<\/nav>/);
    assert.ok(navMatch, "maintenance nav group exists");
    const backupIdx = navMatch[1].indexOf('href="#backup-settings"');
    const resetIdx = navMatch[1].indexOf('href="#reset-settings"');
    assert.ok(backupIdx !== -1 && resetIdx !== -1 && resetIdx > backupIdx,
        "清除数据 link is placed after 备份与恢复 under 维护");
    assert.ok(html.includes('<section id="reset-settings">'));
    assert.ok(html.includes('<dialog id="reset-dialog"'));
});
