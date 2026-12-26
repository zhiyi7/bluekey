import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { TRANSLATIONS, detectLocale, getLocale, setLocale, toggleLocale, t } from "./i18n.js";
import { classifyTransportFailure, decodePrivateStatus } from "./errors.js";
import { DEVICE_RESET_OPTIONS, deviceResetStageLabel, getLocalizedDeviceResetOption } from "./device-reset.js";
import { shortcutGestureLabel } from "./board-settings.js";

function memoryStorage(initial = {}) {
    const data = new Map(Object.entries(initial));
    return {
        getItem: (key) => data.get(key) ?? null,
        setItem: (key, value) => data.set(key, String(value)),
    };
}

test("web flash UI and assets are removed and home entry links to external web flasher", () => {
    const html = fs.readFileSync(new URL("./index.html", import.meta.url), "utf8");
    const app = fs.readFileSync(new URL("./app.js", import.meta.url), "utf8");
    const css = fs.readFileSync(new URL("./style.css", import.meta.url), "utf8");

    assert.equal(fs.existsSync(new URL("./flash", import.meta.url)), false);
    assert.equal(html.includes('id="usb-flash"'), false);
    assert.equal(html.includes('id="flash-progress"'), false);
    assert.equal(html.includes('href="#usb-flash"'), false);
    assert.equal(app.includes("usb-flash"), false);
    assert.equal(app.includes("flash/app.mjs"), false);
    assert.equal(css.includes("#usb-flash"), false);
    assert.equal(css.includes("#flash-progress"), false);

    assert.match(
        html,
        /<a id="flash-entry"[^>]*href="https:\/\/steadkey-flasher\.zhiyi-25c\.workers\.dev\/flash\/"[^>]*target="_blank"[^>]*rel="noopener noreferrer"/
    );
    assert.match(html, /<div class="topbar-right">[\s\S]*?<button id="lang-toggle"[^>]*>[\s\S]*?<\/div>/);
});

test("every data-i18n key referenced in index.html exists in both zh and en dictionaries", () => {
    const html = fs.readFileSync(new URL("./index.html", import.meta.url), "utf8");
    const attrPattern = /data-i18n(?:-(?:placeholder|aria-label|title))?="([^"]+)"/g;
    const keys = new Set();
    for (const match of html.matchAll(attrPattern)) {
        keys.add(match[1]);
    }
    assert.ok(keys.size > 100, `expected >100 i18n keys, got ${keys.size}`);
    for (const key of keys) {
        assert.ok(Object.hasOwn(TRANSLATIONS.zh, key), `missing zh key: ${key}`);
        assert.ok(Object.hasOwn(TRANSLATIONS.en, key), `missing en key: ${key}`);
        assert.ok(TRANSLATIONS.zh[key].length > 0, `empty zh value: ${key}`);
        assert.ok(TRANSLATIONS.en[key].length > 0, `empty en value: ${key}`);
    }
});

test("detectLocale follows browser language and respects saved preference", () => {
    assert.equal(detectLocale(undefined, memoryStorage()), "zh");
    assert.equal(detectLocale({ languages: ["zh-CN", "en-US"], language: "zh-CN" }, memoryStorage()), "zh");
    assert.equal(detectLocale({ languages: ["zh-TW"], language: "zh-TW" }, memoryStorage()), "zh");
    assert.equal(detectLocale({ languages: ["en-US", "zh-CN"], language: "en-US" }, memoryStorage()), "en");
    assert.equal(detectLocale({ languages: ["fr-FR"], language: "fr-FR" }, memoryStorage()), "en");
    assert.equal(detectLocale({ language: "zh-HK" }, memoryStorage()), "zh");
    assert.equal(detectLocale({ language: "ja-JP" }, memoryStorage()), "en");
    assert.equal(detectLocale({ language: "zh-CN" }, memoryStorage({ "steadkey.lang": "en" })), "en");
    assert.equal(detectLocale({ language: "en-US" }, memoryStorage({ "steadkey.lang": "zh" })), "zh");
});

test("switching locale updates dynamic helpers, error messages, and reset copy", () => {
    const previous = getLocale();
    const storage = memoryStorage();
    try {
        setLocale("en", { storage });
        assert.equal(getLocale(), "en");
        assert.equal(storage.getItem("steadkey.lang"), "en");
        assert.equal(t("中文", "English"), "English");
        assert.match(decodePrivateStatus("pinInvalid").message, /Incorrect PIN/);
        assert.match(decodePrivateStatus("spaceInsufficient", {
            errorContext: new Map([["requiredBytes", 4096], ["availableBytes", 1024]]),
        }).message, /required 4096 bytes, available 1024 bytes/);
        assert.match(classifyTransportFailure(Error("lost"), { outcomeUnknown: true }).message, /outcome unknown/i);
        assert.equal(shortcutGestureLabel(0, "en"), "Single click");
        assert.equal(shortcutGestureLabel(12, "en"), "Long press");
        for (const option of DEVICE_RESET_OPTIONS) {
            const localized = getLocalizedDeviceResetOption(option, "en");
            assert.ok(localized.title.length > 0 && !/[\u4e00-\u9fff]/.test(localized.title));
            assert.ok(localized.confirmationLabel.length > 0 && !/[\u4e00-\u9fff]/.test(localized.confirmationLabel));
        }
        assert.match(deviceResetStageLabel(5, 3, "en"), /Vault partition/);

        assert.equal(toggleLocale(), "zh");
        assert.equal(getLocale(), "zh");
        assert.equal(t("中文", "English"), "中文");
        assert.equal(decodePrivateStatus("pinInvalid").message, "PIN 不正确");
    } finally {
        setLocale(previous, { persist: false });
    }
});
