import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { STEADKEY_STATUS_CODE } from "./steadkey_protocol.generated.js";
import { decodeCbor } from "./transport.js";
import {
    classifyTransportFailure, decodePrivateStatus, sanitizeErrorContext, throwPrivateStatus,
} from "./errors.js";

const vectors = JSON.parse(readFileSync(new URL("../protocol/steadkey-private-vectors.json", import.meta.url)));
const fromHex = (hex) => Uint8Array.from(hex.match(/../g), (byte) => Number.parseInt(byte, 16));

test("private status decoding centralizes board status codes and localized copy", () => {
    assert.equal(decodePrivateStatus("ok"), undefined);
    const expired = decodePrivateStatus("viewRequired");
    assert.equal(expired.kind, "board");
    assert.equal(expired.source, "board");
    assert.equal(expired.code, STEADKEY_STATUS_CODE.viewRequired);
    assert.equal(expired.definitiveStatus, true);
    assert.match(expired.message, /授权已结束/);

    const unknown = decodePrivateStatus("futureStatusName");
    assert.equal(unknown.kind, "board");
    assert.equal(unknown.code, STEADKEY_STATUS_CODE.other);
    assert.equal(unknown.status, undefined);
    assert.equal(unknown.message, "SteadKey无法完成操作");
    assert.doesNotMatch(unknown.message, /futureStatusName/);
});

test("board resultUnknown and transport resultUnknown retain distinct sources", () => {
    const boardUnknown = decodePrivateStatus("resultUnknown");
    assert.equal(boardUnknown.kind, "resultUnknown");
    assert.equal(boardUnknown.source, "board");
    assert.equal(boardUnknown.definitiveStatus, true);
    assert.equal(boardUnknown.outcomeUnknown, undefined);

    const transport = classifyTransportFailure(Error("disconnected"));
    assert.equal(transport.kind, "transport");
    assert.equal(transport.source, "transport");
    assert.equal(transport.code, undefined);
    assert.equal(transport.outcomeUnknown, undefined);

    const delivered = classifyTransportFailure(Error("timed out"), { outcomeUnknown: true });
    assert.equal(delivered.kind, "resultUnknown");
    assert.equal(delivered.source, "transport");
    assert.equal(delivered.outcomeUnknown, true);
    assert.equal(delivered.code, undefined);
    assert.match(delivered.message, /不要直接重试/);
});

test("main response vectors parse optional, status-whitelisted error contexts", () => {
    const withoutContext = vectors.responseEnvelopes.find((item) => item.name === "errorWithoutContext");
    const noContextEnvelope = decodeCbor(fromHex(withoutContext.hex));
    const noContext = decodePrivateStatus(noContextEnvelope.get("status"), {
        errorContext: noContextEnvelope.get("errorContext"),
    });
    assert.equal(noContext.kind, "board");
    assert.equal(noContext.errorContext.size, 0);
    assert.equal(noContext.message, "SteadKey无法完成操作");

    const withContext = vectors.responseEnvelopes.find((item) => item.name === "spaceErrorWithContext");
    const contextEnvelope = decodeCbor(fromHex(withContext.hex));
    const failure = decodePrivateStatus(contextEnvelope.get("status"), {
        errorContext: contextEnvelope.get("errorContext"),
    });
    assert.deepEqual([...failure.errorContext], [["requiredBytes", 4096], ["availableBytes", 1024]]);
    assert.match(failure.message, /需要 4096 字节，可用 1024 字节/);

    const invalid = decodePrivateStatus("notFound", { errorContext: new Map([["field", "pin"]]) });
    assert.equal(invalid.errorContext.size, 0);
    const tooMany = new Map(Array.from({ length: 9 }, (_, index) => ["f" + index, index]));
    assert.equal(sanitizeErrorContext("spaceInsufficient", tooMany,
        { spaceInsufficient: ["requiredBytes", "availableBytes", ...tooMany.keys()] }).size, 0);
});

test("private-status throwing entry preserves the board domain", () => {
    assert.doesNotThrow(() => throwPrivateStatus("ok"));
    assert.throws(() => throwPrivateStatus("notFound"), (error) => {
        assert.equal(error.kind, "board");
        assert.equal(error.code, STEADKEY_STATUS_CODE.notFound);
        return true;
    });

});
