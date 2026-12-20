import test from "node:test";
import assert from "node:assert/strict";
import { decodeBoardCapabilities, decodeLightTimings, encodeLightTimings, lightOrder,
    supportsLightColor, validConfirmPin, boardShortcutSlots } from "./board-settings.js";

const empty = () => lightOrder.map(() => ({ repeats: 0, steps: [] }));
function wire(mask, confirms, shortcuts, defaults = empty()) {
    return new Map([[1, mask], [2, confirms], [5, shortcuts], [4, encodeLightTimings(defaults, mask)]]);
}

test("actual color mask and wire event order determine default and edited timing", () => {
    const defaults = empty();
    defaults[4] = { repeats: 2, steps: [{ color: 4, on: 300, off: 125 }] };
    const field = wire(0b10010, [2, 57], [0, 1, 2, 12], defaults);
    const bytes = field.get(4);
    assert.deepEqual([...bytes.slice(7 * 42, 7 * 42 + 7)], [1, 2, 4, 1, 44, 0, 125]);
    const capabilities = decodeBoardCapabilities(field);
    assert.deepEqual(capabilities.defaultLights, defaults);
    assert.deepEqual([0, 1, 2, 3, 4].filter(color => supportsLightColor(capabilities.mask, color)), [1, 4]);
    assert.equal(decodeLightTimings(bytes, 0b00010), null);
    assert.equal(encodeLightTimings(defaults, 0b00010), null);
});

test("only four gestures are offered; changing or disabling main pin keeps stored slot IDs", () => {
    const capabilities = decodeBoardCapabilities(wire(0, [2, 57], [0, 1, 2, 12]));
    assert.equal(capabilities.mask, 0);
    assert.equal(validConfirmPin(capabilities, 255), true);
    assert.equal(validConfirmPin(capabilities, 0), false);
    for (const pin of [2, 57, 255]) {
        assert.deepEqual(boardShortcutSlots(capabilities, pin).map(({ index }) => index), [0, 1, 2, 12]);
        assert.deepEqual(boardShortcutSlots(capabilities, pin).map(({ clickLabel }) => clickLabel), ["单击", "双击", "三击", "长按"]);
    }
    assert.deepEqual(boardShortcutSlots(capabilities, undefined), []);
    const legacy = wire(0, [2], []);
    legacy.delete(5);
    legacy.set(3, [0, 2, 4, 5]);
    assert.deepEqual(boardShortcutSlots(decodeBoardCapabilities(legacy), 2), []);
});

test("missing and malformed capability maps do not invent choices or defaults", () => {
    const badCount = wire(0, [], [255, 255, 255, 255]);
    badCount.get(4)[0] = 9;
    for (const invalid of [
        undefined, {}, new Map(), wire(255, [], [0, 255, 255, 255]),
        wire(0, [255], [0, 255, 255, 255]), wire(0, [0], [0, 255, 255, 255]),
        wire(0, [], [0, 255, 255]), wire(0, [], [0, 12, 255, 12]), badCount,
    ]) {
        const capabilities = decodeBoardCapabilities(invalid);
        assert.equal(capabilities, null);
        assert.equal(validConfirmPin(capabilities, 255), false);
        assert.deepEqual(boardShortcutSlots(capabilities, 255), []);
    }
});
