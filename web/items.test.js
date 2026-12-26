import test from "node:test";
import assert from "node:assert/strict";
import { STEADKEY_PRIVATE_VERSION, SteadKeyOp, SteadKeyItemMessageBudgets } from "./steadkey_protocol.generated.js";
import { ItemClient, decodeCbor, resultRecord, masked, canEditRecord, generatePassword, canonicalMap } from "./items.js";
import { encodeCbor } from "./transport.js";

const END = 0xffffffffffffffffn;
const idA = Uint8Array.from({ length: 16 }, (_, index) => index + 1);
const idB = Uint8Array.from({ length: 16 }, (_, index) => index + 17);
const tokenA = new Uint8Array(32).fill(0x11);
const identityToken = new Uint8Array(16).fill(0x97);

function error(code, message) {
    return Object.assign(Error(message ?? "mock status"), { code, definitiveStatus: true });
}

function cborHead(type, size) {
    if (size < 24) return Uint8Array.of(type << 5 | size);
    if (size < 256) return Uint8Array.of(type << 5 | 24, size);
    if (size < 65536) return Uint8Array.of(type << 5 | 25, size >> 8, size & 255);
    throw Error("test value exceeds short CBOR encoder");
}

function cbor(value) {
    if (typeof value === "number") return cborHead(value < 0 ? 1 : 0, value < 0 ? -1 - value : value);
    if (typeof value === "string") {
        const data = new TextEncoder().encode(value);
        return concat(cborHead(3, data.length), data);
    }
    if (value instanceof Uint8Array) return concat(cborHead(2, value.length), value);
    if (Array.isArray(value)) return concat(cborHead(4, value.length), ...value.map(cbor));
    if (value instanceof Map) return concat(cborHead(5, value.size), ...Array.from(value, ([key, item]) => concat(cbor(key), cbor(item))));
    throw Error("unsupported mock CBOR value");
}

function concat(...parts) {
    const result = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
    let offset = 0;
    for (const part of parts) { result.set(part, offset); offset += part.length; }
    return result;
}

function itemSummary(id, kind, title, revision = 1) {
    return new Map([[1, id], [2, revision], [3, kind],
        [5, new Map([[5, title], [6, "user@example.com"], [7, "example.com"]])]]);
}

class MockBoard {
    constructor({ singleGrant = false, kinds = [1, 2, 3] } = {}) {
        this.device = { id: "mock-device" };
        this.managementIdentityToken = identityToken.slice();
        this.grants = new Map();
        this.singleGrant = singleGrant;
        this.kinds = kinds;
        this.calls = [];
        this.nextWriteResult = undefined;
        this.unknownWrite = false;
    }

    async send(operation, args) {
        this.calls.push({ operation, args });
        if (operation === SteadKeyOp.item_capabilities) {
            return new Map([[5, this.kinds.map((kind) => new Map([[1, kind], [2, kind === 3 ? null : 20], [3, 1], [5, [new Map([[1, "title"], [2, 128]])]]]))]]);
        }
        if (operation === SteadKeyOp.item_list) {
            this.requireGrant(args);
            const cursor = args.get(10);
            const kind = args.get(2);
            const first = cursor === 0n;
            const row = first ? itemSummary(kind === 1 ? idA : idB, kind, "first") : itemSummary(idB, kind, "second", 2);
            return new Map([[1, row], [10, first ? 4 : END], [11, 42]]);
        }
        if (operation === SteadKeyOp.item_read) {
            this.requireGrant(args);
            const kind = args.get(2);
            const id = args.get(3);
            const encoded = cbor(new Map([[1, id], [2, kind], [3, 1], [4, 1], [5, "Detail"], [10, "user"], [11, "secret"]]));
            return new Map([[1, id], [2, 1], [5, encoded.length], [6, [new Map([[1, 0], [2, encoded]])]]]);
        }
        if (operation === SteadKeyOp.item_view_close) {
            this.requireGrant(args);
            this.grants.delete(args.get(2));
            return null;
        }
        if (operation === SteadKeyOp.item_save || operation === SteadKeyOp.item_delete) {
            if (this.unknownWrite) {
                this.unknownWrite = false;
                const failure = Error("mock response lost after send");
                failure.outcomeUnknown = true;
                throw failure;
            }
            return this.nextWriteResult ?? new Map([[1, idA], [2, 2], [3, operation === SteadKeyOp.item_delete]]);
        }
        throw Error("unexpected operation " + operation);
    }

    managementArguments(args) {
        if (!(args instanceof Map) || !(this.managementIdentityToken instanceof Uint8Array) ||
            this.managementIdentityToken.length !== 16) throw Error("missing mock management identity");
        const authorized = new Map(args);
        authorized.set(97, this.managementIdentityToken);
        return authorized;
    }

    async sendManagement(operation, args) {
        if (!(args.get(99) instanceof Uint8Array) || args.get(99).length !== 32) {
            throw Error("missing mock management token");
        }
        return this.send(operation, this.managementArguments(args));
    }

    requireGrant(args) {
        const kind = args.get(2);
        const active = this.grants.get(kind);
        const supplied = args.get(98);
        if (!(active instanceof Uint8Array) || !(supplied instanceof Uint8Array) || active.length !== supplied.length ||
            active.some((byte, index) => byte !== supplied[index])) throw error(230, "category grant expired");
    }
}

function createClient({ singleGrant = false, kinds } = {}) {
    const board = new MockBoard({ singleGrant, kinds });
    let token = tokenA;
    let nextGrant = 0xa1;
    const confirmations = [];
    const issuedGrants = [];
    const client = new ItemClient({
        getBoard: () => board,
        getToken: () => token,
        confirmOperation: async (operation, args, label, isActive) => {
            assert.equal(operation, SteadKeyOp.item_view_open);
            assert.equal(args.get(99), token);
            assert.deepEqual(board.managementArguments(args).get(97), identityToken);
            assert.equal(typeof label, "string");
            if (!isActive()) return undefined;
            const kind = args.get(2);
            const grant = new Uint8Array(16).fill(nextGrant++);
            if (board.singleGrant) board.grants.clear();
            board.grants.set(kind, new Uint8Array(grant));
            confirmations.push(kind);
            issuedGrants.push({ kind, grant });
            return new Map([[1, grant]]);
        },
    });
    return { board, client, confirmations, issuedGrants, replaceToken(value) { token = value; } };
}

test("each category keeps its own token and paging stays in that category", async () => {
    const { board, client, confirmations, issuedGrants } = createClient();
    const capabilities = await client.getCapabilities();
    assert.deepEqual([...capabilities.keys()], [1, 2, 3]);
    const login = await client.list(1);
    const card = await client.list(2);
    const note = await client.list(3);
    const loginAgain = await client.list(1);
    assert.equal(login.length, 2);
    assert.equal(card.length, 2);
    assert.equal(note.length, 2);
    assert.equal(loginAgain.length, 2);
    assert.deepEqual(confirmations, [1, 2, 3]);
    assert.equal(client.grants.get(1), issuedGrants[0].grant);
    assert.equal(client.grants.get(2), issuedGrants[1].grant);
    const pages = board.calls.filter((call) => call.operation === SteadKeyOp.item_list);
    assert.equal(pages[0].args.get(98), issuedGrants[0].grant);
    assert.deepEqual(pages[0].args.get(97), identityToken);
    assert.equal(pages[0].args.get(2), 1);
    assert.equal(pages[1].args.get(10), 4n);
    assert.equal(pages[1].args.get(11), 42);
    assert.equal(pages[2].args.get(98), issuedGrants[1].grant);
    assert.deepEqual(pages[2].args.get(97), identityToken);
    assert.equal(pages[2].args.get(2), 2);
    assert.equal(pages[4].args.get(98), issuedGrants[2].grant);
    assert.deepEqual(pages[4].args.get(97), identityToken);
    assert.equal(pages[4].args.get(2), 3);
});

test("item capabilities allow boards with secure notes disabled", async () => {
    const { client, confirmations } = createClient({ kinds: [1, 2] });
    assert.deepEqual([...(await client.getCapabilities()).keys()], [1, 2]);
    await assert.rejects(client.openView(3), /设备未启用此条目分类/);
    assert.deepEqual(confirmations, []);
});

test("a single-token mock reports firmware revocation and reauthorizes the old category", async () => {
    const { board, client, confirmations, issuedGrants } = createClient({ singleGrant: true });
    await client.list(1);
    await client.list(2);
    const record = await client.read(1, itemSummary(idA, 1, "first"));
    assert.equal(record.fields.get(11), "secret");
    assert.deepEqual(confirmations, [1, 2, 1]);
    assert.deepEqual(board.grants.get(1), issuedGrants[2].grant);
    assert.deepEqual(client.grants.get(2), issuedGrants[1].grant);
});

test("read assembles a complete record from authenticated ranges", async () => {
    const { client } = createClient();
    await client.list(1);
    const result = await client.read(1, itemSummary(idA, 1, "first"));
    assert.equal(result.fields.get(5), "Detail");
    assert.equal(result.fields.get(11), "secret");
    assert.deepEqual(result.gaps, []);
});

test("a full native Login opens and fits an authenticated update at maximum revision width", async () => {
    const label = "x".repeat(24), value = "x".repeat(295);
    const target = new Map([[1, 0], [2, "https://git.example.com/".padEnd(256, "p")], [3, label], [4, 0]]);
    const extra = new Map([[1, 0], [2, label], [3, "x".repeat(256)]]);
    const fields = new Map([[1, idA], [2, 1], [3, 1], [4, 1], [5, label], [10, value], [11, value],
        [12, Array(8).fill(target)], [13, value], [15, Array(16).fill(label)], [16, Array(16).fill(extra)]]);
    const encoded = cbor(fields);
    const budget = SteadKeyItemMessageBudgets.login;
    assert.ok(encoded.length > 8256 && encoded.length <= budget.detailMaxBytes);
    const result = new Map([[1, idA], [2, 1], [5, encoded.length], [6, [new Map([[1, 0], [2, encoded]])]]]);
    assert.deepEqual(resultRecord(result, 1, idA, 1).fields, fields);
    assert.throws(() => resultRecord(result, 1, idA, 2), /版本与列表不一致/);
    result.set(5, budget.detailMaxBytes + 1);
    assert.throws(() => resultRecord(result, 1, idA, 1), /详情长度无效/);

    const { board, client } = createClient();
    await client.list(1);
    const business = new Map([...fields].filter(([key]) => key >= 5));
    await client.save(1, business, itemSummary(idA, 1, label, 0xfffffffe));
    const { args } = board.calls.find(call => call.operation === SteadKeyOp.item_save);
    const envelope = new Map([["version", STEADKEY_PRIVATE_VERSION], ["requestId", 0xffffffffffffffffn], ["args", args]]);
    assert.ok(encodeCbor(envelope).length <= budget.saveRequestMaxBytes);
});

test("a damaged note body stays readable by authenticated range and cannot become a complete record", () => {
    const encoded = cbor(new Map([[1, idA], [2, 3], [3, 1], [4, 1], [5, "note"], [30, 0], [31, "hello world"]]));
    const body = new TextEncoder().encode("hello world");
    const bodyOffset = encoded.findIndex((byte, index) => index + body.length <= encoded.length &&
        body.every((value, bodyIndex) => encoded[index + bodyIndex] === value));
    assert.ok(bodyOffset > 0);
    const gapOffset = bodyOffset + 4;
    const gapLength = 3;
    const coverage = new Uint8Array(encoded.length).fill(1);
    coverage.fill(0, gapOffset, gapOffset + gapLength);
    assert.deepEqual(decodeCbor(encoded, coverage).get(31).segments, ["hell", undefined, "orld"]);
    const readResult = new Map([[1, idA], [2, 1], [5, encoded.length], [6, [
        new Map([[1, 0], [2, encoded.slice(0, gapOffset)]]),
        new Map([[1, gapOffset], [3, gapLength], [4, 228]]),
        new Map([[1, gapOffset + gapLength], [2, encoded.slice(gapOffset + gapLength)]]),
    ]]]);
    const record = resultRecord(readResult, 3, idA, 1);
    assert.equal(record.partial, true);
    assert.deepEqual(record.fields.get(31).segments, ["hell", undefined, "orld"]);
});

test("a lost response does not lock out the next save or submit a business operation ID", async () => {
    const { board, client } = createClient();
    await client.getCapabilities();
    board.unknownWrite = true;
    const fields = new Map([[30, 0], [31, "note"]]);
    await assert.rejects(client.save(3, fields), error => error.outcomeUnknown === true);
    board.unknownWrite = false;
    await client.save(3, fields);
    const saves = board.calls.filter(call => call.operation === SteadKeyOp.item_save);
    assert.equal(saves.length, 2);
    assert.ok(saves.every(call => !call.args.has(8) && !call.args.has(98)));
});

test("oversized save requests are rejected against the generated item budget before sending", async () => {
    const { board, client } = createClient();
    await client.getCapabilities();
    const targets = Array.from({ length: 8 }, () => new Map([[1, 0], [2, "x".repeat(2048)], [4, 1]]));
    await assert.rejects(client.save(1, new Map([[11, "p"], [12, targets], [15, []], [16, []]])), /超过设备/);
    assert.equal(board.calls.some((call) => call.operation === SteadKeyOp.item_save), false);
});

test("Login arrays of websites, tags and custom fields encode in one save request", async () => {
    const { board, client } = createClient();
    const targets = [new Map([[1, 0], [2, "https://example.com"], [3, "work"], [4, 0]])];
    const tags = ["work", "email"];
    const extras = [new Map([[1, 1], [2, "Recovery code"], [3, "secret"]])];
    await client.save(1, new Map([[11, "pw"], [12, targets], [15, tags], [16, extras]]));
    const save = board.calls.find((call) => call.operation === SteadKeyOp.item_save);
    assert.deepEqual(save.args.get(5).get(12), targets);
    assert.deepEqual(save.args.get(5).get(15), tags);
    assert.deepEqual(save.args.get(5).get(16), extras);
});

test("the shared CBOR codec round-trips nested item arrays", () => {
    const value = new Map([[5, [new Map([[1, "target"], [2, ["one", "two"]]])]]]);
    assert.deepEqual(decodeCbor(encodeCbor(value)), value);
});

test("editing and deleting require the matching category grant and revision", async () => {
    const { board, client } = createClient();
    await assert.rejects(client.save(1, new Map([[11, "new"]]), itemSummary(idA, 1, "first")), /查看授权/);
    await client.list(1);
    const entry = itemSummary(idA, 1, "first");
    await client.save(1, new Map([[11, "updated"]]), entry);
    const edit = board.calls.find((call) => call.operation === SteadKeyOp.item_save);
    assert.deepEqual(edit.args.get(97), identityToken);
    assert.deepEqual(edit.args.get(98), new Uint8Array(16).fill(0xa1));
    assert.equal(edit.args.get(3), idA);
    assert.equal(edit.args.get(4), 1);
    assert.equal(edit.args.has(8), false);

    await client.remove(1, entry);
    const deletion = board.calls.find((call) => call.operation === SteadKeyOp.item_delete);
    assert.deepEqual(deletion.args.get(97), identityToken);
    assert.deepEqual(deletion.args.get(98), new Uint8Array(16).fill(0xa1));
    assert.equal(deletion.args.get(3), idA);
    assert.equal(deletion.args.has(8), false);
});

test("closing one category leaves other grants alone and session replacement clears grants", async () => {
    const { client, issuedGrants } = createClient();
    await client.openView(1);
    await client.openView(2);
    await client.closeView(1);
    assert.equal(client.grants.has(1), false);
    assert.equal(client.grants.get(2), issuedGrants[1].grant);
    client.clearSession();
    assert.equal(client.grants.size, 0);
});

test("generated kind values remain the source for client categories", () => {
    assert.equal(SteadKeyItemMessageBudgets.login.kind, 1);
    assert.equal(SteadKeyItemMessageBudgets.creditCard.kind, 2);
    assert.equal(SteadKeyItemMessageBudgets.secureNote.kind, 3);
});

test("CVV masking never reveals digits and unsupported fields block destructive edits", () => {
    assert.equal(masked("123", 0), "••••");
    assert.equal(masked("4111111111111111", 4), "••••••••••••1111");
    const known = new Map([[1, idA], [2, 1], [3, 1], [4, 1], [5, "Login"], [10, "user"], [11, "password"],
        [12, []], [15, []], [16, []]]);
    assert.equal(canEditRecord(1, known), true);
    known.set(42, "future schema field");
    assert.equal(canEditRecord(1, known), false);
});

test("generated password defaults to 14 chars with upper, lower, digit, and symbol", () => {
    for (let i = 0; i < 32; i++) {
        const password = generatePassword();
        assert.equal(password.length, 14);
        assert.match(password, /[a-z]/);
        assert.match(password, /[A-Z]/);
        assert.match(password, /[0-9]/);
        assert.match(password, /[!@#$%^&*()\-_=+\[\]{}?]/);
    }
});

test("canonicalMap orders top-level and nested integer keys ascending for firmware CBOR validation", () => {
    const outOfOrder = new Map([
        [25, "Bank"],
        [26, "Note"],
        [20, "Holder"],
        [22, "4111111111111111"],
        [23, new Map([[2, 12], [1, 2029]])],
        [5, "My Card"],
    ]);
    const sorted = canonicalMap(outOfOrder);
    assert.deepEqual([...sorted.keys()], [5, 20, 22, 23, 25, 26]);
    assert.deepEqual([...sorted.get(23).keys()], [1, 2]);
});
