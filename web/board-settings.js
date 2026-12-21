// Wire order and color IDs are shared with firmware/main/settings.h.
export const lightOrder = [0, 1, 2, 3, 7, 4, 5, 6, 9, 8];
export const lightStepLimit = 8;
const lightColorCount = 5;
export const unavailablePin = 255;
const looping = new Set([0, 3, 7, 8]); // Display order
const shortcutLabels = new Map([[0, "单击"], [1, "双击"], [2, "三击"], [12, "长按"]]);
const shortcutLabelsEn = new Map([[0, "Single click"], [1, "Double click"], [2, "Triple click"], [12, "Long press"]]);

export function shortcutGestureLabel(index, locale = "zh") {
    return (locale === "en" ? shortcutLabelsEn : shortcutLabels).get(index) ?? "";
}
const sequenceBytes = 2 + lightStepLimit * 5;
const within = (value, min, max) => Number.isInteger(value) && value >= min && value <= max;
const gpio = (value) => within(value, 0, unavailablePin - 1);
const unique = (values) => new Set(values).size === values.length;

export function supportsLightColor(mask, color) {
    return within(color, 0, lightColorCount - 1) && Boolean(mask & (1 << color));
}

export function validLightSequences(sequences, mask) {
    return Array.isArray(sequences) && sequences.length === lightOrder.length &&
        sequences.every((sequence, display) => sequence && Array.isArray(sequence.steps) &&
            sequence.steps.length <= lightStepLimit && within(sequence.repeats, 0, 99) &&
            (looping.has(display) || !sequence.steps.length || sequence.repeats > 0) &&
            sequence.steps.every((step) => step && supportsLightColor(mask, step.color) &&
                within(step.on, 10, 5000) && within(step.off, 0, 5000)));
}

export function decodeLightTimings(timing, mask) {
    if (!(timing instanceof Uint8Array) || timing.length !== lightOrder.length * sequenceBytes) return null;
    const sequences = [];
    for (const event of lightOrder) {
        const offset = event * sequenceBytes;
        const count = timing[offset];
        if (count > lightStepLimit) return null;
        const steps = [];
        for (let step = 0, at = offset + 2; step < count; step++, at += 5) {
            steps.push({ color: timing[at], on: timing[at + 1] * 256 + timing[at + 2],
                off: timing[at + 3] * 256 + timing[at + 4] });
        }
        sequences.push({ repeats: timing[offset + 1], steps });
    }
    return validLightSequences(sequences, mask) ? sequences : null;
}

export function encodeLightTimings(sequences, mask) {
    if (!validLightSequences(sequences, mask)) return null;
    const timings = new Uint8Array(lightOrder.length * sequenceBytes);
    sequences.forEach(({ repeats, steps }, display) => {
        const offset = lightOrder[display] * sequenceBytes;
        timings[offset] = steps.length;
        timings[offset + 1] = repeats;
        steps.forEach(({ color, on, off }, step) => {
            timings.set([color, on >> 8, on & 255, off >> 8, off & 255], offset + 2 + step * 5);
        });
    });
    return timings;
}

export function decodeBoardCapabilities(value) {
    if (!(value instanceof Map)) return null;
    const mask = value.get(1);
    const confirmPins = value.get(2);
    const shortcutGestures = value.get(5) ?? [];
    if (!within(mask, 0, (1 << lightColorCount) - 1) ||
        !Array.isArray(confirmPins) || !confirmPins.every(gpio) || !unique(confirmPins) ||
        !Array.isArray(shortcutGestures) || !shortcutGestures.every(id => shortcutLabels.has(id)) ||
        !unique(shortcutGestures)) return null;
    const defaultLights = decodeLightTimings(value.get(4), mask);
    if (!defaultLights) return null;
    return { mask, confirmPins: confirmPins.slice(), shortcutGestures: shortcutGestures.slice(), defaultLights };
}

export function validConfirmPin(capabilities, pin) {
    return !!capabilities && (pin === unavailablePin || capabilities.confirmPins.includes(pin));
}

export function boardShortcutSlots(capabilities, mainPin) {
    if (!validConfirmPin(capabilities, mainPin)) return [];
    return capabilities.shortcutGestures.map(index => ({ index, clickLabel: shortcutLabels.get(index) }));
}
