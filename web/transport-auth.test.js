import test from "node:test";
import assert from "node:assert/strict";
import { SteadKeyOp } from "./steadkey_protocol.generated.js";
import { Board, encodeCbor, fields, isPINConfigured, join, pinConfirmationArguments, setPIN, unlock } from "./transport.js";

const identityToken = new Uint8Array(16).fill(0x97);
const confirmationId = new Uint8Array(16).fill(0x98);
const managementToken = new Uint8Array(32).fill(0x99);

test("retry transient GATT connection failure only before discovery", async () => {
    const previous = Object.getOwnPropertyDescriptor(globalThis, "navigator");
    Object.defineProperty(globalThis, "navigator", { configurable: true, value: { bluetooth: {} } });
    try {
        const board = new Board();
        let attempts = 0, discoveries = 0;
        board.device = Object.assign(new EventTarget(), { gatt: {
            async connect() {
                if (++attempts === 1) throw new DOMException("busy", "NetworkError");
                return this;
            },
            async getPrimaryService() {
                discoveries++;
                throw new DOMException("discovery failed", "NetworkError");
            },
        } });
        await assert.rejects(board.connect(false), /discovery failed/);
        assert.equal(attempts, 2);
        assert.equal(discoveries, 1);
    } finally {
        if (previous) Object.defineProperty(globalThis, "navigator", previous);
        else delete globalThis.navigator;
    }
});

test("device reset ignores case and whitespace locally and submits only the four digits", async () => {
    const board = new Board();
    board.setManagementIdentityToken(identityToken);
    const challenge = fields([1, 1], [2, confirmationId], [3, "0427"], [4, 90000]);
    const calls = [];
    board.send = async (operation, args) => {
        calls.push([operation, args]);
    };
    for (const input of ["reset data 0427", "clear data 427", "clear data 0428"]) {
        await assert.rejects(board.submitDeviceReset(1, challenge, input, "Clear Data", managementToken));
    }
    assert.equal(calls.length, 0);
    await board.submitDeviceReset(1, challenge, " \tCLEAR\u3000Data\n0 427 ", "Clear Data", managementToken);
    assert.deepEqual(calls, [[SteadKeyOp.device_reset_submit,
        fields([2, 1], [3, confirmationId], [4, "0427"], [99, managementToken], [97, identityToken])]]);
});

test("PIN login and completion carry the current identity token without changing CTAP fields", async () => {
    const deviceKey = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
    const devicePublic = new Uint8Array(await crypto.subtle.exportKey("raw", deviceKey.publicKey));
    const calls = [];
    const board = new Board();
    board.privateSession = { sessionId: new Uint8Array(16).fill(0x5a) };
    board.setManagementIdentityToken(identityToken);
    board.pinEntry = confirmationId.slice();
    board.pinEntryUntil = Date.now() + 60000;
    board.send = async (operation, args) => {
        const snapshot = new Map([...args].map(([key, value]) =>
            [key, value instanceof Uint8Array ? value.slice() : value]));
        calls.push({ operation, args: snapshot });
        if (operation === "pin.getAgreement") {
            return new Map([[1, new Map([[-2, devicePublic.slice(1, 33)], [-3, devicePublic.slice(33)]])]]);
        }
        if (operation === SteadKeyOp.pin_login) {
            assert.deepEqual([...args.keys()].sort((a, b) => a - b), [1, 2, 3, 6, 97, 98]);
            const clientPublic = join(Uint8Array.of(4), args.get(3).get(-2), args.get(3).get(-3));
            const imported = await crypto.subtle.importKey("raw", clientPublic,
                { name: "ECDH", namedCurve: "P-256" }, false, []);
            const shared = new Uint8Array(await crypto.subtle.deriveBits(
                { name: "ECDH", public: imported }, deviceKey.privateKey, 256));
            const rawKey = new Uint8Array(await crypto.subtle.digest("SHA-256", shared));
            shared.fill(0);
            const hmac = await crypto.subtle.importKey("raw", rawKey, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
            rawKey.fill(0);
            board.mockHmac = hmac;
            return new Map([[90, confirmationId.slice()], [91, 60000], [92, false]]);
        }
        if (operation === SteadKeyOp.pin_confirm_login) {
            assert.deepEqual(args, new Map([[2, 14], [3, confirmationId], [97, identityToken]]));
            const label = new TextEncoder().encode("SteadKey management token wrap v1");
            const rawWrapKey = new Uint8Array(await crypto.subtle.sign("HMAC", board.mockHmac, label));
            const wrapKey = await crypto.subtle.importKey("raw", rawWrapKey, "AES-GCM", false, ["encrypt"]);
            const nonce = new Uint8Array(12).fill(0x42);
            const additionalData = join(label, board.privateSession.sessionId, identityToken);
            const ciphertext = new Uint8Array(await crypto.subtle.encrypt(
                { name: "AES-GCM", iv: nonce, additionalData, tagLength: 128 }, wrapKey, managementToken));
            return new Map([[2, join(nonce, ciphertext)]]);
        }
        throw Error("unexpected operation " + operation);
    };

    const result = await unlock(board, "1234", async (challenge, label, context, proceed) => {
        assert.equal(label, "登录管理");
        assert.deepEqual(challenge.get(90), confirmationId);
        assert.equal(context.managementToken, undefined);
        assert.deepEqual(context.identityToken, identityToken);
        return await proceed(confirmationId);
    });

    assert.deepEqual(result, managementToken);
    const login = calls.find((call) => call.operation === SteadKeyOp.pin_login);
    assert.deepEqual(login.args.get(97), identityToken);
    assert.deepEqual(login.args.get(98), confirmationId);
    assert.equal(login.args.get(99), undefined);
    assert.equal(board.pinEntry, undefined);
    assert.deepEqual(board.managementIdentityToken, identityToken);
    assert.equal(calls.filter((call) => call.operation === SteadKeyOp.pin_login).length, 1);
    assert.equal(calls.filter((call) => call.operation === SteadKeyOp.pin_confirm_login).length, 1);
});

test("replacing an entry during key agreement cannot send the old login or clear the new ticket", async () => {
    const deviceKey = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
    const devicePublic = new Uint8Array(await crypto.subtle.exportKey("raw", deviceKey.publicKey));
    const board = new Board();
    board.setManagementIdentityToken(identityToken);
    board.pinEntry = confirmationId.slice();
    const nextIdentity = new Uint8Array(16).fill(0x7a);
    const nextTicket = new Uint8Array(16).fill(0x6b);
    board.send = async (operation) => {
        assert.equal(operation, SteadKeyOp.pin_getagreement);
        board.setManagementIdentityToken(nextIdentity);
        board.pinEntry = nextTicket;
        return new Map([[1, new Map([[-2, devicePublic.slice(1, 33)], [-3, devicePublic.slice(33)]])]]);
    };
    await assert.rejects(() => unlock(board, "1234", () => assert.fail("Old login reached confirmation")), /管理会话已变化/);
    assert.deepEqual(board.managementIdentityToken, nextIdentity);
    assert.equal(board.pinEntry, nextTicket);
});

test("first PIN setup authenticates the current entry with a protocol-1 proof and no management token", async () => {
    const deviceKey = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
    const devicePublic = new Uint8Array(await crypto.subtle.exportKey("raw", deviceKey.publicKey));
    const board = new Board();
    board.setManagementIdentityToken(identityToken);
    board.pinEntry = confirmationId.slice();
    let setups = 0;
    board.send = async (operation, args) => {
        if (operation === SteadKeyOp.pin_getagreement) {
            return new Map([[1, new Map([[-2, devicePublic.slice(1, 33)], [-3, devicePublic.slice(33)]])]]);
        }
        assert.equal(operation, SteadKeyOp.pin_set);
        setups++;
        assert.deepEqual([...args.keys()].sort((a, b) => a - b), [1, 2, 3, 4, 5, 97, 98]);
        assert.equal(args.get(1), 1);
        assert.equal(args.get(2), 3);
        assert.deepEqual(args.get(97), identityToken);
        assert.deepEqual(args.get(98), confirmationId);
        assert.equal(args.has(99), false);
        const encrypted = args.get(5);
        assert.equal(encrypted.length, 64);
        const clientPublic = join(Uint8Array.of(4), args.get(3).get(-2), args.get(3).get(-3));
        const publicKey = await crypto.subtle.importKey("raw", clientPublic,
            { name: "ECDH", namedCurve: "P-256" }, false, []);
        const shared = await crypto.subtle.deriveBits(
            { name: "ECDH", public: publicKey }, deviceKey.privateKey, 256);
        const rawKey = await crypto.subtle.digest("SHA-256", shared);
        const hmac = await crypto.subtle.importKey("raw", rawKey,
            { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
        const expected = new Uint8Array(await crypto.subtle.sign("HMAC", hmac, encrypted));
        assert.equal(args.get(4).length, 16);
        assert.deepEqual(args.get(4), expected.subarray(0, 16));
        return null;
    };

    await setPIN(board, "1234");
    assert.equal(setups, 1);
    assert.deepEqual(board.pinEntry, confirmationId);
    assert.deepEqual(board.managementIdentityToken, identityToken);
});

test("first PIN setup does not send against a missing or replaced physical entry", async () => {
    const board = new Board();
    const operations = [];
    const deviceKey = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
    const devicePublic = new Uint8Array(await crypto.subtle.exportKey("raw", deviceKey.publicKey));
    board.send = async (operation) => {
        operations.push(operation);
        assert.equal(operation, SteadKeyOp.pin_getagreement);
        board.setManagementIdentityToken(new Uint8Array(16).fill(0x12));
        board.pinEntry = new Uint8Array(16).fill(0x34);
        return new Map([[1, new Map([[-2, devicePublic.slice(1, 33)], [-3, devicePublic.slice(33)]])]]);
    };
    await assert.rejects(setPIN(board, "1234"), /重新打开 PIN 输入界面/);
    assert.deepEqual(operations, []);
    board.setManagementIdentityToken(identityToken);
    board.pinEntry = confirmationId.slice();
    await assert.rejects(setPIN(board, "1234"), /PIN 输入请求已失效/);
    assert.deepEqual(operations, [SteadKeyOp.pin_getagreement]);
});

test("poll, cancel, and confirmed management wrappers retain identity and management tokens", async () => {
    const board = new Board();
    board.setManagementIdentityToken(identityToken);
    const poll = pinConfirmationArguments(11, confirmationId, board.managementIdentityToken, managementToken);
    const cancel = pinConfirmationArguments(12, confirmationId, board.managementIdentityToken, managementToken);
    const loginConfirm = pinConfirmationArguments(14, confirmationId, board.managementIdentityToken);
    assert.deepEqual([...poll], [[2, 11], [3, confirmationId], [97, identityToken], [99, managementToken]]);
    assert.deepEqual([...cancel], [[2, 12], [3, confirmationId], [97, identityToken], [99, managementToken]]);
    assert.deepEqual([...loginConfirm], [[2, 14], [3, confirmationId], [97, identityToken]]);
    assert.throws(() => pinConfirmationArguments(14, confirmationId, identityToken, managementToken), /参数无效/);

    const calls = [];
    board.send = async (operation, args) => {
        calls.push({ operation, args });
        if (operation === "item.view.open") return new Map([[90, confirmationId], [91, 5000], [92, false]]);
        if (operation === SteadKeyOp.pin_confirm_continue) return new Map([[1, "approved"]]);
        throw Error("unexpected operation " + operation);
    };
    const result = await board.confirm("item.view.open", fields([1, 17], [99, managementToken], [2, 1]),
        managementToken, "查看登录信息", async (challenge, label, context, proceed) => {
            assert.equal(label, "查看登录信息");
            assert.deepEqual(context, { identityToken: board.managementIdentityToken, managementToken });
            const challengeRequest = pinConfirmationArguments(11, challenge.get(90),
                context.identityToken, context.managementToken);
            assert.deepEqual(challengeRequest.get(97), identityToken);
            assert.deepEqual(challengeRequest.get(99), managementToken);
            return await proceed(challenge.get(90));
        });
    assert.deepEqual(result, new Map([[1, "approved"]]));
    const approved = calls[0].args;
    assert.deepEqual(approved.get(97), identityToken);
    const continuation = calls[1].args;
    assert.deepEqual([...continuation.keys()], ["confirmationId", "identityToken", "managementToken", "approvedOperation", "approvedArgs"]);
    assert.deepEqual(continuation.get("identityToken"), identityToken);
    assert.deepEqual(continuation.get("managementToken"), managementToken);
    assert.equal(continuation.get("approvedOperation"), "item.view.open");
    assert.deepEqual(continuation.get("approvedArgs").get(97), identityToken);
    assert.deepEqual(continuation.get("approvedArgs").get(99), managementToken);
});

test("management requests add key 97 once and retain existing operation fields", async () => {
    const board = new Board();
    board.setManagementIdentityToken(identityToken);
    let count = 0;
    board.send = async (operation, args) => {
        count++;
        assert.equal(operation, SteadKeyOp.item_save);
        return args;
    };
    const stableId = new Uint8Array(16).fill(0x44);
    const args = fields([99, managementToken], [8, stableId], [5, new Map([[11, "password"]])]);
    const sent = await board.sendManagement(SteadKeyOp.item_save, args);
    assert.equal(count, 1);
    assert.deepEqual(sent.get(97), identityToken);
    assert.deepEqual(sent.get(99), managementToken);
    assert.deepEqual(sent.get(8), stableId);
    assert.deepEqual(sent.get(5), args.get(5));
    assert.equal(sent.has(98), false);
});

test("disconnect and reconnect setup erase connection-bound identity and PIN confirmation data", async () => {
    const browserDescriptor = Object.getOwnPropertyDescriptor(globalThis, "navigator");
    const storageDescriptor = Object.getOwnPropertyDescriptor(globalThis, "localStorage");
    const board = new Board();
    const device = {
        id: "mock-device", name: "SteadKey", listeners: new Map(),
        addEventListener(name, callback) { this.listeners.set(name, callback); },
        removeEventListener(name) { this.listeners.delete(name); },
        gatt: {
            async connect() { return { async getPrimaryService() { return service; } }; },
            disconnect() {},
        },
    };
    const characteristic = {
        async startNotifications() {},
        addEventListener() {},
        removeEventListener() {},
        async readValue() { return new DataView(Uint8Array.of(1).buffer); },
    };
    const service = { async getCharacteristic() { return characteristic; } };
    const previousIdentity = identityToken.slice();
    board.setManagementIdentityToken(previousIdentity);
    const storedIdentity = board.managementIdentityToken;
    board.pinEntry = confirmationId.slice();
    board.pinEntryUntil = Date.now() + 10000;
    board.device = device;
    board.sendPlain = async () => new Map([[1, "SteadKey"], [2, 20], [3, 0]]);
    board.openPrivateChannel = async () => {};
    Object.defineProperty(globalThis, "navigator", { configurable: true, value: { bluetooth: {} } });
    Object.defineProperty(globalThis, "localStorage", {
        configurable: true, value: { getItem() { return null; }, setItem() {} },
    });
    try {
        await board.connect(false);
        assert.equal(board.managementIdentityToken, undefined);
        assert.equal(board.pinEntry, undefined);
        assert.ok(storedIdentity.every((byte) => byte === 0));

        const nextIdentity = identityToken.slice();
        board.setManagementIdentityToken(nextIdentity);
        const nextStoredIdentity = board.managementIdentityToken;
        board.pinEntry = confirmationId.slice();
        board.disconnect();
        assert.equal(board.managementIdentityToken, undefined);
        assert.equal(board.pinEntry, undefined);
        assert.ok(nextStoredIdentity.every((byte) => byte === 0));
    } finally {
        if (browserDescriptor) Object.defineProperty(globalThis, "navigator", browserDescriptor);
        else delete globalThis.navigator;
        if (storageDescriptor) Object.defineProperty(globalThis, "localStorage", storageDescriptor);
        else delete globalThis.localStorage;
    }
});

test("isPINConfigured reads CTAP GetInfo clientPin option over ctap.forward", async () => {
    const board = new Board();
    const sent = [];
    let reply;
    board.send = async (operation, args) => {
        sent.push({ operation, request: args.get("request") });
        return reply;
    };

    reply = join(Uint8Array.of(0), encodeCbor(new Map([[4, new Map([["clientPin", false]])]])));
    assert.equal(await isPINConfigured(board), false);
    assert.equal(sent[0].operation, SteadKeyOp.ctap_forward);
    assert.deepEqual(Array.from(sent[0].request), [0x04]);

    reply = join(Uint8Array.of(0), encodeCbor(new Map([[4, new Map([["clientPin", true]])]])));
    assert.equal(await isPINConfigured(board), true);

    reply = join(Uint8Array.of(0), encodeCbor(new Map([[4, new Map([["rk", true]])]])));
    assert.equal(await isPINConfigured(board), undefined);

    reply = Uint8Array.of(0x01);
    assert.equal(await isPINConfigured(board), undefined);
});
