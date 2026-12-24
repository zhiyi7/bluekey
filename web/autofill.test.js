import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";

const REQUIRED_ATTRS = [
    ['autocomplete', 'off'],
    ['data-1p-ignore', 'true'],
    ['data-lpignore', 'true'],
    ['data-bwignore', 'true'],
    ['data-protonpass-ignore', 'true'],
    ['data-form-type', 'other'],
];

test("every password input in index.html disables password manager autofill and saving", () => {
    const html = fs.readFileSync(new URL("./index.html", import.meta.url), "utf8");
    const inputs = Array.from(html.matchAll(/<input\b[^>]*>/g), (match) => match[0]);
    const passwordInputs = inputs.filter((tag) => /\btype="password"/.test(tag));

    assert.ok(passwordInputs.length >= 15, `expected at least 15 password inputs, got ${passwordInputs.length}`);
    for (const tag of passwordInputs) {
        for (const [name, value] of REQUIRED_ATTRS) {
            assert.match(tag, new RegExp(`\\b${name}="${value}"`), `missing ${name}="${value}" on ${tag}`);
        }
    }
});

test("app.js and items.js apply consistent autofill-ignore attributes", () => {
    for (const file of ["./app.js", "./items.js"]) {
        const source = fs.readFileSync(new URL(file, import.meta.url), "utf8");
        assert.match(source, /setAttribute\("autocomplete", "off"\)/, `${file} must set autocomplete="off"`);
        assert.doesNotMatch(source, /autocomplete\s*=\s*"new-password"/, `${file} must not set autocomplete="new-password"`);
        for (const [name, value] of REQUIRED_ATTRS.slice(1)) {
            assert.match(source, new RegExp(`setAttribute\\("${name}", "${value}"\\)`), `${file} missing ${name}`);
        }
    }
});
