import test from "node:test";
import assert from "node:assert/strict";
import { UsbBoard } from "./usb.js";
import { SteadKeyOp } from "./steadkey_protocol.generated.js";

function setup(t, ready) {
    const saved = Object.getOwnPropertyDescriptor(globalThis, "navigator");
    const hid = new EventTarget(), device = new EventTarget(), sent = [];
    Object.defineProperty(globalThis, "navigator", { configurable: true, value: { hid } });
    t.after(() => {
        if (saved) Object.defineProperty(globalThis, "navigator", saved);
        else delete globalThis.navigator;
    });
    hid.requestDevice = async options => {
        assert.deepEqual(options.filters, [{ vendorId: 0x1209, productId: 0x0004, usagePage: 0xff42, usage: 1 }]);
        return [device];
    };
    device.open = async () => { device.opened = true; };
    device.close = async () => { device.opened = false; };
    function receive(bytes) {
        const storage = new Uint8Array(68);
        storage.set(bytes, 4);
        device.dispatchEvent(Object.assign(new Event("inputreport"), {
            reportId: 0, data: new DataView(storage.buffer, 4, 64),
        }));
    }
    device.sendReport = async (id, report) => {
        assert.equal(id, 0);
        assert.equal(report.length, 64);
        sent.push(report.slice());
        if (report[0] === 1) receive([ready ? 3 : 4]);
        if (report[0] > 9 && report[0] < 63) receive([5]);
    };
    const board = new UsbBoard();
    board.sendPlain = async op => {
        assert.equal(op, SteadKeyOp.device_hello);
        return new Map([[1, "Test"], [2, 63], [3, 1]]);
    };
    board.openPrivateChannel = async () => { board.handshake = true; };
    return { board, device, hid, receive, sent };
}

test("USB requires an open window before hello and handshake", async t => {
    const { board, sent } = setup(t, false);
    assert.equal(board.carrier, 2);
    await assert.rejects(board.connect(), { name: "ManagementWindowClosed" });
    await board.disconnect();
    assert.equal(sent.length, 1);
    assert.ok(!board.connected && !board.handshake);
});

test("USB shares the private channel, removes HID padding and acknowledges intermediate records", async t => {
    const { board, sent, receive } = setup(t, true);
    assert.equal(await board.connect(), "Test");
    assert.ok(board.handshake && board.connected);
    assert.equal(board.vaultPhase, 1);
    await board.writeRecord(7, new Uint8Array(56).fill(99));
    assert.deepEqual(sent.map(x => x[0]), [1, 63, 11]);
    assert.deepEqual([...sent[2].slice(1, 12)], [1, 0, 0, 0, 7, 0, 56, 0, 54, 99, 99]);
    let result;
    board.pending = { id: 7, offset: 0, accept: bytes => { result = bytes; } };
    receive([11, 3, 0, 0, 0, 7, 0, 2, 0, 0, 9, 8]);
    assert.deepEqual([...result], [9, 8]);
    board.pending = undefined;
    await board.disconnect();
    assert.equal(sent.at(-1)[0], 2);
    assert.ok(!board.connected);
});

test("USB removal rejects outstanding work and clears secrets only for this device", async t => {
    const { board, hid, device } = setup(t, true);
    await board.connect();
    const identity = new Uint8Array(16).fill(1);
    board.managementIdentityToken = identity;
    let ended = 0;
    board.onDisconnect = () => ended++;
    const unplug = target => hid.dispatchEvent(Object.assign(new Event("disconnect"), { device: target }));
    unplug({});
    assert.equal(ended, 0);
    const reply = board.exchange(Uint8Array.of(1), () => {});
    unplug(device);
    await assert.rejects(reply);
    assert.ok(!board.connected && identity.every(x => !x));
    assert.equal(ended, 1);
});
