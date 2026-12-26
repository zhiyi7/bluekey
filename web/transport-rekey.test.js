import test from "node:test";
import assert from "node:assert/strict";
import { Board, fields } from "./transport.js";
import { STEADKEY_PRIVATE_SESSION_MAX_SECONDS, STEADKEY_STATUS_CODE, SteadKeyOp } from "./steadkey_protocol.generated.js";

function setup(renewFrom) {
    const board = new Board();
    board.device = { gatt: { connected: true } };
    const identity = new Uint8Array(16).fill(7);
    board.setManagementIdentityToken(identity);
    board.pinEntry = new Uint8Array(16).fill(8);
    board.backupTransportKey = {};
    const oldSession = {
        sessionId: new Uint8Array(16).fill(9), txIv: new Uint8Array(12).fill(10), rxIv: new Uint8Array(12).fill(11),
        txSequence: 0n, rxSequence: 0n, establishedAt: performance.now(), needsRekey: false,
    };
    if (renewFrom === "expiry") oldSession.establishedAt -= STEADKEY_PRIVATE_SESSION_MAX_SECONDS * 1000;
    else oldSession.needsRekey = true;
    board.privateSession = oldSession;
    return { board, oldSession, identity: board.managementIdentityToken, oldTicket: board.pinEntry };
}

for (const reason of ["expiry", "failed exchange"]) {
    test(`private rekey (${reason}) drops queued management and confirmation proofs before writing`, async () => {
        const { board, oldSession, identity, oldTicket } = setup(reason);
        // Deliberately fail the new handshake after invalidation in a separate
        // test below, but in this case model a successful replacement session.
        let cutovers = 0;
        board.openPrivateChannel = async () => {
            cutovers++;
            board.clearPrivateSession();
            board.privateSession = {
                txSequence: 0n, rxSequence: 0n, establishedAt: performance.now(), needsRekey: false,
            };
        };
        board.sealPrivate = () => { assert.fail("An old management or confirmation proof was encoded"); };
        const mgmt = board.send(SteadKeyOp.settings_read, fields([97, identity], [99, new Uint8Array(32)]));
        const confirmation = board.send(SteadKeyOp.pin_confirm_continue, fields(
            ["confirmationId", oldTicket], ["identityToken", identity], ["managementToken", new Uint8Array(32)]));
        const denied = error => error.code === STEADKEY_STATUS_CODE.pinRequired && error.source === "client";
        await Promise.all([assert.rejects(mgmt, denied), assert.rejects(confirmation, denied)]);
        assert.equal(cutovers, 1);
        assert.equal(board.managementIdentityToken, undefined);
        assert.equal(board.pinEntry, undefined);
        assert.equal(board.backupTransportKey, undefined);
        for (const material of [identity, oldTicket, oldSession.sessionId, oldSession.txIv, oldSession.rxIv]) {
            assert.ok(material.every(byte => byte === 0));
        }
    });
}

test("starting a real private-channel renewal tells the UI to lock before sending a new hello", async () => {
    const { board } = setup("expiry");
    let notifications = 0;
    board.onManagementSessionEnded = () => {
        ++notifications;
        assert.equal(board.managementIdentityToken, undefined);
        assert.equal(board.pinEntry, undefined);
        assert.equal(board.backupTransportKey, undefined);
    };
    board.sendPlain = async () => {
        assert.equal(notifications, 1);
        throw Error("Synthetic failure after invalidation");
    };
    await assert.rejects(() => board.openPrivateChannel(), /Synthetic failure after invalidation/);
    assert.equal(notifications, 1);
    assert.equal(board.privateSession, undefined);
});
