import assert from "node:assert/strict";
import { createHash, webcrypto } from "node:crypto";
import { readFileSync } from "node:fs";

globalThis.crypto ??= webcrypto;

const { Board, PrivateResponse, sealRecords } = await import("../../web/transport.js");
const { STEADKEY_PRIVATE_MAX_RECORDS_PER_DIRECTION, STEADKEY_PRIVATE_SESSION_MAX_SECONDS, SteadKeyOp } =
    await import("../../web/steadkey_protocol.generated.js");

function session(overrides = {}) {
    return {
        sessionId: new Uint8Array(16),
        txIv: new Uint8Array(12), rxIv: new Uint8Array(12),
        txSequence: 0n, rxSequence: 0n,
        establishedAt: performance.now(), needsRekey: false,
        ...overrides,
    };
}

function boardWithMockTransport(initialSession, exchange) {
    const board = new Board();
    board.device = { gatt: { connected: true } };
    board.privateSession = initialSession;
    const requests = [];
    const requestIds = [];
    const operations = [];
    let rekeys = 0;
    board.openPrivateChannel = async () => {
        rekeys++;
        board.privateSession = session();
    };
    board.sealPrivate = async (operation, _value, requestId) => {
        operations.push(operation);
        requestIds.push(requestId);
        board.privateSession.txSequence++;
        return { messageId: 1, records: [new Uint8Array([0xb1, 0x01])] };
    };
    board.exchange = async (request) => {
        requests.push(request);
        return exchange(requests.length, request);
    };
    board.openPrivate = async () => new Map();
    return { board, requests, requestIds, operations, get rekeys() { return rekeys; } };
}

for (const initial of [
    session({ establishedAt: performance.now() - STEADKEY_PRIVATE_SESSION_MAX_SECONDS * 1000 + 4000 }),
    session({ txSequence: BigInt(STEADKEY_PRIVATE_MAX_RECORDS_PER_DIRECTION) }),
    session({ rxSequence: BigInt(STEADKEY_PRIVATE_MAX_RECORDS_PER_DIRECTION) }),
]) {
    const setup = boardWithMockTransport(initial, async () => new Uint8Array([1]));
    await setup.board.send("device.info");
    assert.equal(setup.rekeys, 1, "expired or exhausted keys renew before the next operation");
    assert.equal(setup.requests.length, 1, "renewal does not resend a business request");
    assert.equal(setup.board.device.gatt.connected, true, "renewal keeps the same live BLE connection");
}

const transientRekey = boardWithMockTransport(session({ needsRekey: true }), async () => new Uint8Array([1]));
let rekeyAttempts = 0;
transientRekey.board.openPrivateChannel = async () => {
    rekeyAttempts++;
    transientRekey.board.clearPrivateSession();
    if (rekeyAttempts === 1) throw Error("transient handshake failure");
    transientRekey.board.privateSession = session();
};
await assert.rejects(transientRekey.board.send("device.info"), /transient handshake failure/);
assert.equal(transientRekey.requests.length, 0, "failed renewal sends no business request");
assert.equal(transientRekey.requestIds.length, 0, "failed renewal creates no business requestId");
await transientRekey.board.send("device.info");
assert.equal(rekeyAttempts, 2, "the next independent action retries channel setup on the same link");
assert.equal(transientRekey.requests.length, 1, "the later action is sent once after renewal");
assert.deepEqual(transientRekey.operations, ["device.info"], "renewal never replays an earlier operation");

const timeout = () => {
    const error = Error("test timeout");
    error.name = "TimeoutError";
    error.steadkeyMayHaveBeenDelivered = true;
    return error;
};
const uncertain = boardWithMockTransport(session(), async () => { throw timeout(); });
await assert.rejects(uncertain.board.send("totp.write", new Map()), error => {
    assert.equal(error.outcomeUnknown, true);
    assert.match(error.message, /结果未知/);
    return true;
});
assert.equal(uncertain.requests.length, 2, "only the exact same sealed frame is retried");
assert.equal(uncertain.requests[0], uncertain.requests[1], "the client does not reseal after a timeout");
assert.equal(uncertain.requestIds.length, 1, "an uncertain write gets no replacement requestId");
assert.equal(uncertain.board.privateSession.needsRekey, true, "a possibly consumed response sequence forces rekey before later work");
assert.equal(uncertain.rekeys, 0, "the write is not automatically reissued under a new channel");
uncertain.board.exchange = async (request) => {
    uncertain.requests.push(request);
    return new Uint8Array([1]);
};
await uncertain.board.send("device.info");
assert.equal(uncertain.rekeys, 1, "a later independent operation restores the channel after an uncertain write");
assert.deepEqual(uncertain.operations, ["totp.write", "device.info"], "the uncertain write is not issued again");
assert.equal(uncertain.requestIds.length, 2, "only the later explicit operation receives a new requestId");

const disconnected = boardWithMockTransport(session(), async () => {
    disconnected.board.device.gatt.connected = false;
    disconnected.board.privateSession = undefined;
    const error = Error("link disconnected after final request fragment");
    error.name = "NetworkError";
    error.steadkeyMayHaveBeenDelivered = true;
    throw error;
});
await assert.rejects(disconnected.board.send("totp.write", new Map()), error => {
    assert.equal(error.outcomeUnknown, true, "disconnect does not turn an ambiguous write into a definite failure");
    assert.match(error.message, /结果未知/);
    return true;
});
assert.equal(disconnected.requests.length, 1, "a disconnected write is not automatically retried");
assert.equal(disconnected.requestIds.length, 1, "disconnect does not create a replacement requestId");
assert.equal(disconnected.rekeys, 0, "disconnect does not establish a new channel to retry the write");

function mockHandshakeCrypto({ failDeriveAt = 0, failFinish = false } = {}) {
    const material = [];
    const derived = new Map();
    let hkdfDerivations = 0;
    const remember = (array) => {
        material.push(array);
        return array;
    };
    const buffer = (length, fill) => remember(new Uint8Array(length).fill(fill)).buffer;
    const fakeSubtle = {
        generateKey: async () => ({ privateKey: {}, publicKey: {} }),
        exportKey: async () => buffer(65, 4),
        importKey: async (_format, _key, algorithm) => ({ algorithm }),
        deriveBits: async (algorithm, _key, length) => {
            const byteLength = length / 8;
            if (algorithm.name === "ECDH") return buffer(byteLength, 0x31);
            hkdfDerivations++;
            if (hkdfDerivations === failDeriveAt) throw Error("injected HKDF failure");
            const info = new TextDecoder().decode(algorithm.info);
            const label = ["sid", "key c2d", "key d2c", "iv c2d", "iv d2c", "finished c", "finished d"]
                .find(candidate => info.includes(`\0${candidate}\0`));
            assert.ok(label, "HKDF label is present in derivation info");
            const output = new Uint8Array(byteLength).fill(label === "sid" ? 0x11 : 0x40 + hkdfDerivations);
            derived.set(label, remember(output));
            return output.buffer;
        },
        digest: async (algorithm, data) => {
            const output = new Uint8Array(await webcrypto.subtle.digest(algorithm, data));
            remember(output);
            return output.buffer;
        },
        sign: async () => buffer(32, 0x71),
        verify: async () => true,
    };
    const fakeCrypto = { subtle: fakeSubtle, getRandomValues: webcrypto.getRandomValues.bind(webcrypto) };
    return { fakeCrypto, material, derived, failFinish };
}

async function exerciseHandshake(failure) {
    const fake = mockHandshakeCrypto(failure);
    const previousCrypto = Object.getOwnPropertyDescriptor(globalThis, "crypto");
    Object.defineProperty(globalThis, "crypto", { configurable: true, value: fake.fakeCrypto });
    const board = new Board();
    board.device = { gatt: { connected: true } };
    const observed = [];
    let serverSessionId;
    board.sendPlain = async (operation, args) => {
        if (operation === SteadKeyOp.handshake_begin) {
            const clientKem = args.get("clientKemPublicKey");
            assert.equal(clientKem?.length, 1184);
            observed.push(args.get("clientRandom"), args.get("clientPublicKey"), clientKem);
            const deviceRandom = new Uint8Array(32).fill(0x21);
            const devicePublic = new Uint8Array(65).fill(0x04);
            devicePublic[0] = 4;
            const kemCiphertext = new Uint8Array(1088).fill(0x33);
            serverSessionId = new Uint8Array(16).fill(0x11);
            observed.push(deviceRandom, devicePublic, kemCiphertext, serverSessionId);
            return new Map([
                ["deviceRandom", deviceRandom], ["devicePublicKey", devicePublic],
                ["kemCiphertext", kemCiphertext], ["sessionId", serverSessionId],
            ]);
        }
        assert.equal(operation, SteadKeyOp.handshake_finish);
        observed.push(args.get("proof"));
        if (fake.failFinish) throw Error("injected handshake.finish failure");
        const proof = new Uint8Array(32).fill(0x72);
        observed.push(proof);
        return new Map([["sessionId", serverSessionId], ["proof", proof]]);
    };
    try {
        if (failure.failDeriveAt || failure.failFinish) {
            await assert.rejects(board.openPrivateChannel());
            assert.equal(board.privateSession, undefined);
            for (const array of [...fake.material, ...observed]) {
                assert.ok(array.every(byte => byte === 0), "failed handshake clears transient byte arrays");
            }
        } else {
            await board.openPrivateChannel();
            const retainedIvs = new Set([fake.derived.get("iv c2d"), fake.derived.get("iv d2c")]);
            assert.equal(fake.derived.get("key c2d").length, 32, "AES-256 c2d session key length");
            assert.equal(fake.derived.get("key d2c").length, 32, "AES-256 d2c session key length");
            assert.ok(fake.material.filter(array => !retainedIvs.has(array)).every(array => array.every(byte => byte === 0)),
                "successful handshake clears transient derivation and proof bytes");
            assert.equal(board.privateSession.sessionId, serverSessionId);
            assert.ok(serverSessionId.some(byte => byte !== 0), "session ID stays live while its channel is active");
            assert.deepEqual([...board.privateSession.txIv], [...fake.derived.get("iv c2d")]);
            assert.deepEqual([...board.privateSession.rxIv], [...fake.derived.get("iv d2c")]);
            assert.ok(board.privateSession.txIv.some(byte => byte !== 0) &&
                board.privateSession.rxIv.some(byte => byte !== 0), "active session retains both IVs");
            const txIv = board.privateSession.txIv;
            const rxIv = board.privateSession.rxIv;
            board.clearPrivateSession();
            assert.ok(serverSessionId.every(byte => byte === 0), "closing a session clears its session ID");
            assert.ok(txIv.every(byte => byte === 0) && rxIv.every(byte => byte === 0),
                "closing a session clears its IVs");
            assert.ok(fake.derived.get("iv c2d").every(byte => byte === 0) &&
                fake.derived.get("iv d2c").every(byte => byte === 0),
                "derived IV buffers are owned by the session and cleared with it");
        }
    } finally {
        Object.defineProperty(globalThis, "crypto", previousCrypto);
    }
}

await exerciseHandshake({ failDeriveAt: 4 });
await exerciseHandshake({ failFinish: true });
await exerciseHandshake({});

const vector = JSON.parse(readFileSync(new URL("../../protocol/steadkey-fragment-vectors.json", import.meta.url)));
const unhex = (value) => new Uint8Array(Buffer.from(value, "hex"));
const operation = "device.info";
const body = Uint8Array.from({ length: 4096 }, (_, index) => 11 + 17 * index);
const wireSession = async () => {
    const key = await webcrypto.subtle.importKey("raw", unhex(vector.key), "AES-GCM", false, ["encrypt", "decrypt"]);
    return session({ sessionId: unhex(vector.sessionId), txKey: key, rxKey: key,
        txIv: unhex(vector.iv), rxIv: unhex(vector.iv) });
};
const publicRecords = await sealRecords("device.hello", body.subarray(0, 2), 7);
assert.deepEqual(publicRecords, [unhex(vector.publicHelloRecord)]);
const encrypted = await sealRecords(operation, body, 1, await wireSession());
assert.deepEqual(encrypted.map(record => createHash("sha256").update(record).digest("hex")), vector.maxRequestRecordSha256);
assert.equal(encrypted[0].length, 2016, "wire budget retains 32 bytes of headroom");
await assert.rejects(sealRecords(operation, new Uint8Array(4097), 1, await wireSession()));

const [first, last] = vector.responseRecords.map(unhex);
const response = new PrivateResponse(operation, 1, await wireSession());
assert.equal(await response.open(first), undefined);
assert.deepEqual(await response.open(last), body.subarray(0, 3));
await assert.rejects(response.open(last), "a complete message is delivered once");

for (const corrupt of [unhex(vector.responseWithWrongOffset), last.slice()]) {
    if (corrupt[63] === 2) corrupt[63] = 1; // A valid offset with a tampered AAD byte.
    const assembler = new PrivateResponse(operation, 1, await wireSession());
    assert.equal(await assembler.open(first), undefined);
    await assert.rejects(assembler.open(corrupt));
    assert.equal(assembler.body, undefined);
}
const oversized = new PrivateResponse(operation, 1, await wireSession());
await assert.rejects(oversized.open(new Uint8Array(2017)));
const wrongSequence = new PrivateResponse(operation, 1, await wireSession());
await assert.rejects(wrongSequence.open(last), /序号/);

const carrier = new Board();
const carrierReceiver = new PrivateResponse(operation, 1, await wireSession());
carrier.device = { gatt: { connected: true } };
carrier.writeRecord = async (id) => {
    for (const record of [first, last]) {
        for (let offset = 0; offset < record.length; offset += 11) {
            const piece = record.subarray(offset, offset + 11);
            const frame = new Uint8Array(9 + piece.length);
            const view = new DataView(frame.buffer);
            view.setUint8(0, 3);
            view.setUint32(1, id);
            view.setUint16(5, record.length);
            view.setUint16(7, offset);
            frame.set(piece, 9);
            carrier.onFrame(view);
        }
    }
};
assert.deepEqual(await carrier.exchange(encrypted.at(-1), record => carrierReceiver.open(record)),
    body.subarray(0, 3), "the BLE carrier can deliver two separate records for one business reply");
console.log("PASS Web transport, shared record vectors, AAD and fragmented reply");
