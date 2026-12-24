import { hexBytes } from "./byte-format.mjs";
import { BLUEKEY_PRIVATE_VERSION, BlueKeyItemMessageBudgets, BlueKeyOp } from "./bluekey_protocol.generated.js";
import { encodeCbor } from "./transport.js";
import { getLocale, isEnglish, t } from "./i18n.js";

const itemKinds = [
    { key: "login", label: "登录信息", labelEn: "Logins", plural: "登录信息", icon: "key", kind: BlueKeyItemMessageBudgets.login.kind },
    { key: "creditCard", label: "支付卡", labelEn: "Cards", plural: "支付卡", icon: "shield", kind: BlueKeyItemMessageBudgets.creditCard.kind },
    { key: "secureNote", label: "安全笔记", labelEn: "Secure Notes", plural: "安全笔记", icon: "database", kind: BlueKeyItemMessageBudgets.secureNote.kind },
];

function kindLabel(kind) {
    const info = kindByValue.get(kind);
    if (!info) return "";
    return isEnglish() ? info.labelEn : info.label;
}

function getTargetKindOptions() {
    return [
        [0, t("网页", "Web")],
        [1, t("Android 应用", "Android App")],
        [2, t("iOS 应用", "iOS App")],
        [3, t("仅链接", "Link only")],
    ];
}
function targetKindLabel(value) {
    return new Map(getTargetKindOptions()).get(value) ?? t("其他", "Other");
}
function getWebMatchOptions() {
    return [
        [0, t("基础域名匹配", "Base domain")],
        [1, t("主机名精准匹配", "Exact host")],
        [5, t("不用于自动填充", "Never autofill")],
    ];
}
function getAppMatchOptions() {
    return [
        [4, t("应用精确匹配", "Exact app")],
        [5, t("不用于自动填充", "Never autofill")],
    ];
}
function getLinkOnlyMatchOptions() {
    return [
        [5, t("不用于自动填充", "Never autofill")],
    ];
}
function getMatchModeLabels() {
    return new Map([
        [0, t("基础域名匹配", "Base domain")],
        [1, t("主机名精准匹配", "Exact host")],
        [2, t("完整 URL", "Full URL")],
        [3, t("URL 前缀", "URL prefix")],
        [4, t("应用精确匹配", "Exact app")],
        [5, t("不用于自动填充", "Never autofill")],
    ]);
}
function getCustomFieldOptions() {
    return [
        [0, t("文本", "Text")],
        [1, t("保密文本", "Secret")],
        [2, t("邮箱", "Email")],
        [3, t("网址", "URL")],
        [4, t("电话", "Phone")],
        [5, t("日期", "Date")],
    ];
}
function getCardNetworkOptions() {
    return [
        ["", t("不设置", "None")],
        ["Visa", "Visa"],
        ["Mastercard", "Mastercard"],
        ["银联", t("银联（UnionPay）", "UnionPay")],
        ["American Express", "American Express"],
        ["JCB", "JCB"],
        ["Discover", "Discover"],
        ["Diners Club", "Diners Club"],
    ];
}

const kindByValue = new Map(itemKinds.map((item) => [item.kind, item]));
const endCursor = 0xffffffffffffffffn;
const utf8 = new TextEncoder();
const utf8Lenient = new TextDecoder("utf-8");
const utf8Fatal = new TextDecoder("utf-8", { fatal: true });

function mapFields(...pairs) {
    return new Map(pairs);
}

function canonicalMap(map) {
    const sorted = new Map();
    for (const key of Array.from(map.keys()).sort((a, b) => a - b)) {
        const value = map.get(key);
        sorted.set(key, value instanceof Map ? canonicalMap(value)
            : Array.isArray(value) ? value.map((item) => item instanceof Map ? canonicalMap(item) : item)
            : value);
    }
    return sorted;
}

function disableAutofill(node) {
    if (!node) return node;
    if (node.tagName === "INPUT" && node.type === "password") node.autocomplete = "new-password";
    else node.setAttribute("autocomplete", "off");
    node.setAttribute("data-1p-ignore", "true");
    node.setAttribute("data-lpignore", "true");
    node.setAttribute("data-bwignore", "true");
    node.setAttribute("data-protonpass-ignore", "true");
    node.setAttribute("data-form-type", "other");
    return node;
}

function decodeCbor(data, coverage = undefined) {
    let offset = 0;
    function read(depth = 0) {
        if (depth > 12 || offset >= data.length) throw Error("条目内容不完整");
        const first = data[offset++];
        const major = first >> 5;
        let size = BigInt(first & 31);
        if (size === 31n) throw Error("条目使用了不支持的 CBOR 长度");
        if (size >= 24n) {
            const width = [1, 2, 4, 8][Number(size) - 24];
            if (!width || offset + width > data.length) throw Error("条目长度字段无效");
            size = 0n;
            for (let index = 0; index < width; index++) size = size * 256n + BigInt(data[offset++]);
        }
        if (major === 7) {
            if (first === 244) return false;
            if (first === 245) return true;
            if (first === 246) return null;
            throw Error("条目包含不支持的 CBOR 值");
        }
        if (major === 0 || major === 1) {
            const value = major === 1 ? -1n - size : size;
            return value <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(value) : value;
        }
        if (size > BigInt(data.length - offset)) throw Error("条目内容长度无效");
        const length = Number(size);
        if (major === 2 || major === 3) {
            const start = offset;
            const value = data.subarray(offset, offset + length);
            offset += length;
            if (coverage && Array.from(coverage.subarray(start, offset)).some((covered) => !covered)) {
                if (major !== 3) throw Error("条目结构字段存在损坏区间");
                const segments = [];
                let cursor = start;
                while (cursor < offset) {
                    const present = coverage[cursor] === 1;
                    let end = cursor + 1;
                    while (end < offset && (coverage[end] === 1) === present) end++;
                    segments.push(present ? utf8Lenient.decode(data.subarray(cursor, end)) : undefined);
                    cursor = end;
                }
                return { partial: true, segments };
            }
            return major === 2 ? value.slice() : utf8Fatal.decode(value);
        }
        if (major === 4) return Array.from({ length }, () => read(depth + 1));
        if (major === 5) {
            const value = new Map();
            for (let index = 0; index < length; index++) {
                const key = read(depth + 1);
                if (value.has(key)) throw Error("条目包含重复字段");
                value.set(key, read(depth + 1));
            }
            return value;
        }
        throw Error("条目包含不支持的 CBOR 类型");
    }
    const value = read();
    if (offset !== data.length || !(value instanceof Map)) throw Error("条目格式无效");
    return value;
}

function itemIdKey(id) {
    return hexBytes(id);
}

function resultRecord(value, expectedKind, expectedId, expectedRevision) {
    if (!(value instanceof Map) || !(value.get(1) instanceof Uint8Array) || value.get(1).length !== 16 ||
        !(value.get(2) instanceof Number || Number.isInteger(value.get(2))) ||
        !Number.isInteger(value.get(5)) || !Array.isArray(value.get(6))) {
        throw Error("设备返回了无效的条目详情");
    }
    const id = value.get(1);
    const revision = value.get(2);
    const total = value.get(5);
    if (itemIdKey(id) !== itemIdKey(expectedId) || revision !== expectedRevision) {
        throw Error("设备返回的条目版本与列表不一致");
    }
    if (total < 1 || total > BlueKeyItemMessageBudgets[kindByValue.get(expectedKind).key].detailMaxBytes) {
        throw Error("设备返回的条目详情长度无效");
    }
    const data = new Uint8Array(total);
    const covered = new Uint8Array(total);
    const gaps = [];
    for (const range of value.get(6)) {
        if (!(range instanceof Map) || !Number.isInteger(range.get(1)) || range.get(1) < 0) {
            throw Error("设备返回了无效的详情区间");
        }
        const start = range.get(1);
        if (range.has(2)) {
            const bytes = range.get(2);
            if (!(bytes instanceof Uint8Array) || start + bytes.length > total) throw Error("设备返回的详情区间超出条目长度");
            for (let index = start; index < start + bytes.length; index++) {
                if (covered[index]) throw Error("设备返回了重复的详情区间");
                covered[index] = 1;
            }
            data.set(bytes, start);
            bytes.fill(0);
        } else if (range.has(3) && range.has(4)) {
            const length = range.get(3);
            if (!Number.isInteger(length) || length < 1 || start + length > total) throw Error("设备返回了无效的损坏区间");
            gaps.push({ offset: start, length, status: range.get(4) });
        } else throw Error("设备返回了未知的详情区间");
    }
    const missing = covered.reduce((count, value) => count + Number(!value), 0);
    try {
        if (missing || gaps.length) {
            try {
                const record = decodeCbor(data, covered);
                if (itemIdKey(record.get(1)) !== itemIdKey(expectedId) || record.get(2) !== expectedKind ||
                    record.get(3) !== 1 || record.get(4) !== expectedRevision) throw Error("条目元数据与当前列表不一致");
                return { id, revision, kind: expectedKind, fields: record, gaps, total, missing, partial: true };
            } catch {
                return { id, revision, kind: expectedKind, fields: null, gaps, total, missing, partial: true };
            }
        }
        const record = decodeCbor(data);
        if (itemIdKey(record.get(1)) !== itemIdKey(expectedId) || record.get(2) !== expectedKind ||
            record.get(3) !== 1 || record.get(4) !== expectedRevision) throw Error("条目元数据与当前列表不一致");
        return { id, revision, kind: expectedKind, fields: record, gaps: [], total, partial: false };
    } finally {
        data.fill(0);
        covered.fill(0);
    }
}

function committedResult(value, deleted) {
    if (!(value instanceof Map) || !(value.get(1) instanceof Uint8Array) || value.get(1).length !== 16 ||
        !Number.isInteger(value.get(2)) || value.get(2) < 1 || value.get(3) !== deleted) {
        throw Error("设备返回了无效的写入结果");
    }
    return { id: value.get(1), revision: value.get(2), deleted };
}

export class ItemClient {
    constructor({ getBoard, getToken, confirmOperation }) {
        this.getBoard = getBoard;
        this.getToken = getToken;
        this.confirmOperation = confirmOperation;
        this.grants = new Map();
        this.capabilitiesToken = undefined;
        this.capabilities = undefined;
    }

    clearSession() {
        for (const grant of this.grants.values()) grant.fill(0);
        this.grants.clear();
        this.capabilitiesToken = undefined;
        this.capabilities = undefined;
    }

    clearGrant(kind) {
        const grant = this.grants.get(kind);
        grant?.fill(0);
        this.grants.delete(kind);
    }

    async getCapabilities() {
        const token = this.getToken();
        if (!token) throw Error(t("请先解锁 BlueKey 管理会话", "Unlock the BlueKey management session first"));
        if (this.capabilities && this.capabilitiesToken === token) return this.capabilities;
        const result = await this.getBoard().sendManagement(BlueKeyOp.item_capabilities, mapFields([99, token]));
        const kinds = result?.get(5);
        if (!Array.isArray(kinds)) throw Error(t("设备返回了无效的条目容量信息", "Device returned invalid item capacity info"));
        const parsed = new Map();
        for (const entry of kinds) {
            const limit = entry instanceof Map ? entry.get(2) : undefined;
            if (!(entry instanceof Map) || !kindByValue.has(entry.get(1)) || parsed.has(entry.get(1)) ||
                (limit !== null && (!Number.isInteger(limit) || limit < 0)) ||
                !Number.isInteger(entry.get(3)) || entry.get(3) < 0 || !Array.isArray(entry.get(5)) ||
                !entry.get(5).every((field) => field instanceof Map && typeof field.get(1) === "string")) {
                throw Error(t("设备返回了无效的条目字段容量信息", "Device returned invalid item field limits"));
            }
            parsed.set(entry.get(1), entry);
        }
        if (!parsed.size) throw Error(t("设备没有报告支持的条目分类", "Device reported no supported item categories"));
        this.capabilities = parsed;
        this.capabilitiesToken = token;
        return this.capabilities;
    }

    async openView(kind, isActive = () => true) {
        if (!kindByValue.has(kind)) throw Error(t("未知的条目分类", "Unknown item category"));
        if (this.capabilities && !this.capabilities.has(kind)) throw Error(t("设备未启用此条目分类", "This item category is disabled on the device"));
        const current = this.grants.get(kind);
        if (current) return current;
        const token = this.getToken();
        if (!token) throw Error(t("请先解锁 BlueKey 管理会话", "Unlock the BlueKey management session first"));
        const actionLabel = isEnglish() ? `View ${kindLabel(kind)}` : `查看${kindLabel(kind)}`;
        const result = await this.confirmOperation(BlueKeyOp.item_view_open,
            mapFields([99, token], [2, kind]), actionLabel, isActive);
        const grant = result?.get(1);
        if (!isActive()) {
            if (this.getToken() === token && grant instanceof Uint8Array && grant.length === 16) {
                await this.closeView(kind, grant).catch(() => {});
            }
            grant?.fill?.(0);
            return undefined;
        }
        if (!(grant instanceof Uint8Array) || grant.length !== 16) throw Error(t("设备返回了无效的分类查看授权", "Device returned an invalid category view grant"));
        this.grants.set(kind, grant);
        return grant;
    }

    async closeView(kind, issuedGrant = this.grants.get(kind)) {
        const grant = issuedGrant;
        const token = this.getToken();
        if (!grant || !token) return;
        try {
            await this.getBoard().sendManagement(BlueKeyOp.item_view_close,
                mapFields([99, token], [98, grant], [2, kind]));
            if (this.grants.get(kind) === grant) this.clearGrant(kind);
        } catch (error) {
            if (error.code === 230 && this.grants.get(kind) === grant) this.clearGrant(kind);
            throw error;
        }
    }

    async list(kind, { isActive = () => true, onPage = () => {} } = {}) {
        let grant = await this.openView(kind, isActive);
        if (!grant || !isActive()) return [];
        const token = this.getToken();
        const board = this.getBoard();
        for (let attempt = 0; attempt < 2; attempt++) {
            const result = [];
            let cursor = 0n;
            let revision;
            try {
                for (let pageIndex = 0; pageIndex < 4096; pageIndex++) {
                    if (!isActive() || board !== this.getBoard() || token !== this.getToken()) return [];
                    const args = mapFields([99, token], [98, grant], [2, kind], [10, cursor]);
                    if (revision !== undefined) args.set(11, revision);
                    const page = await board.sendManagement(BlueKeyOp.item_list, args);
                    if (!isActive() || board !== this.getBoard() || token !== this.getToken()) return [];
                    const nextRevision = page.get(11);
                    if (!Number.isInteger(nextRevision) || nextRevision < 0) throw Error("设备返回了无效的目录版本");
                    if (revision !== undefined && revision !== nextRevision) throw Object.assign(Error("目录已更新"), { code: 232 });
                    revision ??= nextRevision;
                    const item = page.get(1);
                    if (item) {
                        if (!(item instanceof Map) || !(item.get(1) instanceof Uint8Array) || item.get(1).length !== 16 ||
                            !Number.isInteger(item.get(2)) || !Number.isInteger(item.get(3)) || item.get(3) !== kind) {
                            throw Error("设备返回了无效的条目摘要");
                        }
                        result.push(item);
                        onPage(result.slice());
                    }
                    const next = page.get(10);
                    if (typeof next !== "number" && typeof next !== "bigint") throw Error("设备返回了无效的分页游标");
                    if (BigInt(next) === endCursor) return result;
                    if (BigInt(next) <= cursor) throw Error("设备返回了重复的分页游标");
                    cursor = BigInt(next);
                }
                throw Error("条目目录页数超出范围");
            } catch (error) {
                if (error.code === 230) {
                    this.clearGrant(kind);
                    if (attempt === 0 && isActive()) {
                        grant = await this.openView(kind, isActive);
                        if (!grant) return [];
                        continue;
                    }
                }
                if (error.code === 232 && attempt === 0 && isActive()) {
                    onPage([]);
                    continue;
                }
                throw error;
            }
        }
        return [];
    }

    async read(kind, item, isActive = () => true) {
        let grant = this.grants.get(kind);
        const token = this.getToken();
        const board = this.getBoard();
        if (!grant || !token || !board) throw Error("请先取得此分类的查看授权");
        for (let attempt = 0; attempt < 2; attempt++) {
            if (!isActive() || board !== this.getBoard() || token !== this.getToken()) return undefined;
            try {
                const value = await board.sendManagement(BlueKeyOp.item_read,
                    mapFields([99, token], [98, grant], [2, kind], [3, item.get(1)], [4, item.get(2)]));
                if (!isActive() || board !== this.getBoard() || token !== this.getToken()) return undefined;
                return resultRecord(value, kind, item.get(1), item.get(2));
            } catch (error) {
                if (error.code === 230) {
                    this.clearGrant(kind);
                    if (attempt === 0 && isActive() && board === this.getBoard() && token === this.getToken()) {
                        grant = await this.openView(kind, isActive);
                        if (grant) continue;
                    }
                }
                throw error;
            }
        }
        return undefined;
    }

    async save(kind, fields, item) {
        return await this.mutate("save", kind, fields, item);
    }

    async remove(kind, item) {
        return await this.mutate("delete", kind, undefined, item);
    }

    async mutate(operation, kind, values, item) {
        if (!kindByValue.has(kind)) throw Error("未知的条目分类");
        const token = this.getToken();
        if (!token) throw Error("请先解锁 BlueKey 管理会话");
        const grant = item ? this.grants.get(kind) : undefined;
        if (item && !grant) throw Error(operation === "save" ? "编辑现有条目需要此分类的查看授权" : "删除现有条目需要此分类的查看授权");
        const args = mapFields([99, token], [2, kind]);
        let expectedResult;
        if (operation === "save") {
            if (item) {
                args.set(98, grant);
                args.set(3, item.get(1));
                args.set(4, item.get(2));
            }
            args.set(5, values);
            expectedResult = false;
        } else {
            const grant = this.grants.get(kind);
            if (!grant) throw Error("删除现有条目需要此分类的查看授权");
            args.set(98, grant);
            args.set(3, item.get(1));
            args.set(4, item.get(2));
            expectedResult = true;
        }
        const budget = BlueKeyItemMessageBudgets[kindByValue.get(kind).key].saveRequestMaxBytes;
        const requestBytes = encodeCbor(new Map([["version", BLUEKEY_PRIVATE_VERSION], ["requestId", 0xffffffffffffffffn],
            ["args", this.getBoard().managementArguments(args)]])).length;
        if (requestBytes > budget) throw Error("这些字段编码后超过设备对此类记录的请求上限");
        try {
            const response = await this.getBoard().sendManagement(
                operation === "save" ? BlueKeyOp.item_save : BlueKeyOp.item_delete, args);
            try { return committedResult(response, expectedResult); }
            catch (error) {
                error.outcomeUnknown = true;
                throw error;
            }
        } catch (error) {
            if (error.code === 230) this.clearGrant(kind);
            if (error.outcomeUnknown || error.code === 233) {
                error.outcomeUnknown = true;
                error.message = t(
                    "未能确认写入结果。重连后可刷新列表检查，也可以重新操作。",
                    "Write outcome could not be confirmed. Reconnect and refresh the list to check, or try again."
                );
            }
            throw error;
        }
    }
}

function iconSvg(name) {
    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    svg.setAttribute("class", "icon");
    svg.setAttribute("aria-hidden", "true");
    const use = document.createElementNS("http://www.w3.org/2000/svg", "use");
    use.setAttribute("href", "#icon-" + name);
    svg.append(use);
    return svg;
}

function button(label, action, className = "btn btn-secondary", iconName) {
    const node = document.createElement("button");
    node.type = "button";
    node.className = className;
    if (iconName) node.append(iconSvg(iconName));
    node.append(document.createTextNode(label));
    node.addEventListener("click", action);
    return node;
}

function revealButton(label = t("显示内容", "Show value")) {
    const node = document.createElement("button");
    node.type = "button";
    node.className = "reveal";
    node.setAttribute("aria-label", label);
    node.setAttribute("aria-pressed", "false");
    const eye = iconSvg("eye");
    eye.classList.add("icon-eye");
    const eyeOff = iconSvg("eye-off");
    eyeOff.classList.add("icon-eye-off");
    node.append(eye, eyeOff);
    return node;
}

function wireReveal(toggle, input, showLabel = t("显示内容", "Show value"), hideLabel = t("隐藏内容", "Hide value")) {
    toggle.addEventListener("click", () => {
        const shown = input.type === "password";
        input.type = shown ? "text" : "password";
        toggle.setAttribute("aria-pressed", String(shown));
        toggle.setAttribute("aria-label", shown ? hideLabel : showLabel);
    });
}

function field(label, name, value, { type = "text", multiline = false, required = false, maxLength, placeholder, min, max, inputMode } = {}) {
    const wrapper = document.createElement("label");
    wrapper.className = "field item-form-field";
    const title = document.createElement("span");
    title.textContent = label;
    const input = document.createElement(multiline ? "textarea" : "input");
    input.name = name;
    if (!multiline) input.type = type;
    input.value = value ?? "";
    input.required = required;
    if (placeholder) input.placeholder = placeholder;
    if (inputMode) input.inputMode = inputMode;
    if (min !== undefined) input.min = String(min);
    if (max !== undefined) input.max = String(max);
    disableAutofill(input);
    if (maxLength) input.dataset.maxBytes = String(maxLength);
    wrapper.append(title, input);
    return wrapper;
}

function secretField(label, name, value, { required = false, maxLength, placeholder, actionButton, inputMode } = {}) {
    const wrapper = document.createElement("div");
    wrapper.className = "field item-form-field";
    const title = document.createElement("span");
    title.className = "field-label";
    title.textContent = label;
    const wrap = document.createElement("span");
    wrap.className = "input-wrap";
    const input = document.createElement("input");
    input.name = name;
    input.type = "password";
    input.value = value ?? "";
    input.required = required;
    if (placeholder) input.placeholder = placeholder;
    if (inputMode) input.inputMode = inputMode;
    disableAutofill(input);
    if (maxLength) input.dataset.maxBytes = String(maxLength);
    const showLbl = isEnglish() ? `Show ${label}` : `显示${label}`;
    const hideLbl = isEnglish() ? `Hide ${label}` : `隐藏${label}`;
    const toggle = revealButton(showLbl);
    wireReveal(toggle, input, showLbl, hideLbl);
    wrap.append(input, toggle);
    wrapper.append(title);
    if (actionButton) {
        const row = document.createElement("div");
        row.className = "item-input-action-row";
        row.append(wrap, actionButton);
        wrapper.append(row);
    } else {
        wrapper.append(wrap);
    }
    return { wrapper, input, toggle };
}

function selectField(label, name, value, options) {
    const wrapper = document.createElement("label");
    wrapper.className = "field item-form-field";
    wrapper.append(textNode("span", "", label));
    const select = document.createElement("select");
    select.name = name;
    disableAutofill(select);
    for (const [optionValue, optionLabel] of options) select.append(new Option(optionLabel, String(optionValue)));
    select.value = String(value);
    wrapper.append(select);
    return wrapper;
}

function formGroup(title, className, actionButton) {
    const group = document.createElement("fieldset");
    group.className = "item-form-group " + className;
    const legend = document.createElement("legend");
    legend.className = "sr-only";
    legend.textContent = title;
    const head = document.createElement("div");
    head.className = "item-group-head";
    head.append(textNode("span", "item-group-title", title));
    if (actionButton) head.append(actionButton);
    group.append(legend, head);
    return group;
}

function randomIndex(maximum) {
    const range = 0x100000000;
    const ceiling = Math.floor(range / maximum) * maximum;
    const sample = new Uint32Array(1);
    do crypto.getRandomValues(sample); while (sample[0] >= ceiling);
    return sample[0] % maximum;
}

function generatePassword(length = 14) {
    const groups = [
        "abcdefghijklmnopqrstuvwxyz",
        "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
        "0123456789",
        "!@#$%^&*()-_=+[]{}?",
    ];
    const alphabet = groups.join("");
    const result = groups.map((group) => group[randomIndex(group.length)]);
    while (result.length < length) result.push(alphabet[randomIndex(alphabet.length)]);
    for (let index = result.length - 1; index > 0; index--) {
        const other = randomIndex(index + 1);
        [result[index], result[other]] = [result[other], result[index]];
    }
    return result.join("");
}

function safeWebUrl(value) {
    try {
        const trimmed = String(value).trim();
        if (!trimmed) return undefined;
        const candidate = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed) ? trimmed : "https://" + trimmed;
        const url = new URL(candidate);
        return (url.protocol === "https:" || url.protocol === "http:") && url.hostname && !url.username && !url.password
            ? url.href : undefined;
    } catch { return undefined; }
}

function supportedRecordFields(kind) {
    const common = [1, 2, 3, 4, 5];
    const fields = kind === BlueKeyItemMessageBudgets.login.kind ? [10, 11, 12, 13, 14, 15, 16]
        : kind === BlueKeyItemMessageBudgets.creditCard.kind ? [20, 21, 22, 23, 24, 25, 26]
            : [30, 31];
    return new Set([...common, ...fields]);
}

function canEditRecord(kind, fields) {
    if (!(fields instanceof Map)) return false;
    const supported = supportedRecordFields(kind);
    if (!Array.from(fields.keys()).every((key) => supported.has(key))) return false;
    if (fields.get(2) !== kind || fields.get(3) !== 1 || !Number.isInteger(fields.get(4))) return false;
    if (fields.has(5) && typeof fields.get(5) !== "string") return false;
    if (kind === BlueKeyItemMessageBudgets.login.kind) {
        if (typeof fields.get(11) !== "string" || !Array.isArray(fields.get(12)) ||
            !Array.isArray(fields.get(15)) || !fields.get(15).every((tag) => typeof tag === "string") ||
            !Array.isArray(fields.get(16))) return false;
        if (fields.has(10) && typeof fields.get(10) !== "string") return false;
        if (fields.has(13) && typeof fields.get(13) !== "string") return false;
        if (fields.has(14) && (!(fields.get(14) instanceof Uint8Array) || fields.get(14).length !== 16)) return false;
        if (!fields.get(12).every((target) => target instanceof Map && [0, 1, 2, 3].includes(target.get(1)) &&
            typeof target.get(2) === "string" && [0, 1, 2, 3, 4, 5].includes(target.get(4)) &&
            (!target.has(3) || typeof target.get(3) === "string"))) return false;
        if (!fields.get(16).every((extra) => extra instanceof Map && [0, 1, 2, 3, 4, 5].includes(extra.get(1)) &&
            typeof extra.get(2) === "string" && typeof extra.get(3) === "string")) return false;
    } else if (kind === BlueKeyItemMessageBudgets.creditCard.kind) {
        if (typeof fields.get(22) !== "string" || !/^\d{1,24}$/.test(fields.get(22))) return false;
        for (const key of [20, 21, 25, 26]) if (fields.has(key) && typeof fields.get(key) !== "string") return false;
        if (fields.has(23)) {
            const expiry = fields.get(23);
            if (!(expiry instanceof Map) || !Number.isInteger(expiry.get(1)) || expiry.get(1) < 1000 ||
                expiry.get(1) > 9999 || !Number.isInteger(expiry.get(2)) || expiry.get(2) < 1 || expiry.get(2) > 12) return false;
        }
        if (fields.has(24) && (typeof fields.get(24) !== "string" || !/^\d{3,6}$/.test(fields.get(24)))) return false;
    } else if ((fields.has(30) && ![0, 1].includes(fields.get(30))) || typeof fields.get(31) !== "string") return false;
    return true;
}

function fieldLimit(capability, name, key, fallback) {
    const definitions = capability?.get(5);
    const definition = Array.isArray(definitions)
        ? definitions.find((field) => field instanceof Map && field.get(1) === name) : undefined;
    const value = definition?.get(key);
    return Number.isInteger(value) && value >= 0 ? value : fallback;
}

function optionalText(map, key, input, wasPresent) {
    if (input.value !== "" || wasPresent) map.set(key, input.value);
}

function validateText(value, label, maxBytes, { minBytes = 0, required = false } = {}) {
    const length = utf8.encode(value).length;
    if ((required && !length) || length < minBytes || length > maxBytes) {
        throw Error(isEnglish()
            ? `${label} must be ${minBytes ? `${minBytes} to ` : "at most "}${maxBytes} UTF-8 bytes`
            : label + "须为 " + (minBytes ? minBytes + " 至 " : "不超过 ") + maxBytes + " 个 UTF-8 字节");
    }
}

function validateFields(kind, values, capability) {
    const maxBytes = (name, fallback) => fieldLimit(capability, name, 2, fallback);
    const maxItems = (name, fallback) => fieldLimit(capability, name, 3, fallback);
    const maximum = (name, fallback) => fieldLimit(capability, name, 5, fallback);
    const minimum = (name, fallback) => fieldLimit(capability, name, 4, fallback);
    const minBytes = (name, fallback) => fieldLimit(capability, name, 7, fallback);
    if (values.has(5)) validateText(values.get(5), t("标题", "Title"), maxBytes("title", 128));
    if (kind === BlueKeyItemMessageBudgets.login.kind) {
        if (values.has(10)) validateText(values.get(10), t("账号", "Username"), maxBytes("username", 1024));
        validateText(values.get(11), t("密码", "Password"), maxBytes("password", 1024));
        const targets = values.get(12);
        const maxTargets = maxItems("targets", 8);
        if (!Array.isArray(targets) || targets.length > maxTargets) {
            throw Error(isEnglish() ? `Up to ${maxTargets} websites allowed` : "关联网站最多为 " + maxTargets + " 项");
        }
        for (const target of targets) {
            if (!Number.isInteger(target.get(1)) || target.get(1) < minimum("targets.item.kind", 0) ||
                target.get(1) > maximum("targets.item.kind", 3) || !Number.isInteger(target.get(4)) ||
                target.get(4) < minimum("targets.item.mode", 0) || target.get(4) > maximum("targets.item.mode", 5)) {
                throw Error(t("网站或应用的类型、匹配规则无效", "Invalid target type or match mode"));
            }
            validateText(target.get(2), t("网站或应用", "Website or app"), maxBytes("targets.item.reference", 2048));
            if (target.has(3)) validateText(target.get(3), t("网站标签", "Website label"), maxBytes("targets.item.label", 64));
        }
        if (values.has(13)) validateText(values.get(13), t("备注", "Notes"), maxBytes("notes", 1024));
        const tags = values.get(15);
        const maxTags = maxItems("tags", 16);
        if (!Array.isArray(tags) || tags.length > maxTags) {
            throw Error(isEnglish() ? `Up to ${maxTags} tags allowed` : "标签最多为 " + maxTags + " 项");
        }
        for (const tag of tags) validateText(tag, t("标签", "Tag"), maxBytes("tags.item", 64));
        const extras = values.get(16);
        const maxExtras = maxItems("extra", 16);
        if (!Array.isArray(extras) || extras.length > maxExtras) {
            throw Error(isEnglish() ? `Up to ${maxExtras} custom fields allowed` : "自定义字段最多为 " + maxExtras + " 项");
        }
        for (const extra of extras) {
            if (!(extra instanceof Map) || !Number.isInteger(extra.get(1)) || extra.get(1) < minimum("extra.item.kind", 0) ||
                extra.get(1) > maximum("extra.item.kind", 5)) throw Error(t("自定义字段类型无效", "Invalid custom field type"));
            validateText(extra.get(2), t("自定义字段名称", "Custom field name"), maxBytes("extra.item.label", 64));
            validateText(extra.get(3), t("自定义字段值", "Custom field value"), maxBytes("extra.item.value", 1024));
        }
    } else if (kind === BlueKeyItemMessageBudgets.creditCard.kind) {
        for (const [key, label, name, limit] of [
            [20, t("持卡人", "Cardholder"), "cardholder", 128],
            [21, t("卡组织", "Network"), "network", 32],
            [25, t("发卡机构", "Issuer"), "issuer", 128],
            [26, t("备注", "Notes"), "notes", 1024],
        ]) {
            if (values.has(key)) validateText(values.get(key), label, maxBytes(name, limit));
        }
        const number = values.get(22);
        validateText(number, t("卡号", "Card number"), maxBytes("number", 24), { minBytes: minBytes("number", 1), required: true });
        if (!/^\d+$/.test(number)) throw Error(t("卡号只能包含数字", "Card number must contain digits only"));
        if (values.has(23)) {
            const expiry = values.get(23);
            if (!Number.isInteger(expiry.get(1)) || expiry.get(1) < minimum("expiry.year", 1000) || expiry.get(1) > maximum("expiry.year", 9999) ||
                !Number.isInteger(expiry.get(2)) || expiry.get(2) < minimum("expiry.month", 1) || expiry.get(2) > maximum("expiry.month", 12)) {
                throw Error(t("有效期年份或月份无效", "Invalid expiration year or month"));
            }
        }
        if (values.has(24) && (utf8.encode(values.get(24)).length < minBytes("cvv", 3) ||
            utf8.encode(values.get(24)).length > maxBytes("cvv", 6) || !/^\d+$/.test(values.get(24)))) {
            const minCvv = minBytes("cvv", 3), maxCvv = maxBytes("cvv", 6);
            throw Error(isEnglish()
                ? `Security code must be ${minCvv} to ${maxCvv} digits`
                : "安全码须为 " + minCvv + " 至 " + maxCvv + " 位数字");
        }
    } else {
        if (values.get(30) !== 0) {
            throw Error(t("笔记仅支持纯文本格式", "Only plain text notes are supported"));
        }
        validateText(values.get(31), t("正文", "Body"), maxBytes("body", 16384));
    }
}

function inputValue(form, name) {
    return form.elements.namedItem(name)?.value ?? "";
}

function masked(value, suffix = 4) {
    const visible = suffix > 0 ? Array.from(value).slice(-suffix).join("") : "";
    return "•".repeat(Math.max(4, Math.min(12, Array.from(value).length - visible.length))) + visible;
}

function textNode(tag, className, value) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    node.textContent = value;
    return node;
}

export class ItemManager {
    constructor({ root, client, getBoard, getToken, confirm, run, status, onCapabilities, onKindUnsupported }) {
        this.root = root;
        this.client = client;
        this.getBoard = getBoard;
        this.getToken = getToken;
        this.confirm = confirm;
        this.run = run;
        this.status = status;
        this.onCapabilities = onCapabilities;
        this.onKindUnsupported = onKindUnsupported;
        this.kind = itemKinds[0].kind;
        this.currentCapability = undefined;
        this.catalogs = new Map(itemKinds.map((item) => [item.kind, { entries: [], revision: undefined, loaded: false, loading: false, complete: false, query: "", scrollTop: 0 }]));
        this.selected = undefined;
        this.record = undefined;
        this.epoch = 0;
        this.build();
    }

    build() {
        this.list = this.root.querySelector("[data-item-list]");
        this.detail = this.root.querySelector("[data-item-detail]");
        this.statusLine = this.root.querySelector("[data-item-status]");
        this.query = this.root.querySelector("[data-item-search]");
        disableAutofill(this.query);
        this.dialog = this.root.querySelector("[data-item-dialog]");
        this.form = this.root.querySelector("[data-item-form]");
        disableAutofill(this.form);
        this.createButton = this.root.querySelector("[data-item-create]");
        this.createButton.disabled = true;
        this.refreshButton = this.root.querySelector("[data-item-refresh]");
        this.revokeButton = this.root.querySelector("[data-item-revoke]");
        this.detailBack = this.root.querySelector("[data-item-back]");
        this.list.addEventListener("scroll", () => {
            this.catalogs.get(this.kind).scrollTop = this.list.scrollTop;
        }, { passive: true });
        this.createButton.addEventListener("click", () => this.openEditor());
        this.refreshButton.addEventListener("click", () => this.run(() => this.load(true)));
        this.revokeButton.addEventListener("click", () => this.run(() => this.revokeView()));
        this.detailBack.addEventListener("click", () => this.showList());
        this.query.addEventListener("input", () => {
            const catalog = this.catalogs.get(this.kind);
            catalog.query = this.query.value;
            this.renderList();
        });
        this.form.addEventListener("submit", (event) => {
            event.preventDefault();
            void this.run(() => this.submitEditor());
        });
        this.dialog.querySelector("[data-item-dialog-close]").addEventListener("click", () => this.closeEditor());
        this.dialog.addEventListener("cancel", (event) => {
            event.preventDefault();
            void this.closeEditor();
        });
        this.dialog.addEventListener("close", () => {
            this.form.reset();
            this.form.replaceChildren();
            if (this.editorReturnFocus?.isConnected) this.editorReturnFocus.focus();
            this.editorReturnFocus = undefined;
        });
        this.updateCategories();
        this.renderList();
        this.renderDetailEmpty();
    }

    clearSession() {
        this.epoch++;
        this.client.clearSession();
        this.catalogs = new Map(itemKinds.map((item) => [item.kind, { entries: [], revision: undefined, loaded: false, loading: false, complete: false, query: "", scrollTop: 0 }]));
        this.query.value = "";
        this.selected = undefined;
        this.record = undefined;
        this.currentCapability = undefined;
        this.enabledKinds = undefined;
        this.updateCategories();
        this.createButton.disabled = true;
        if (this.dialog.open) this.dialog.close();
        this.form.reset();
        this.form.replaceChildren();
        this.renderList();
        this.renderDetailEmpty();
        this.statusLine.textContent = t("短按 BlueKey 授权查看当前分类。", "Short-press BlueKey to authorize viewing this category.");
        this.root.querySelector("[data-item-count]").textContent = t("未读取", "Not loaded");
        this.updateRevokeButton();
    }

    refreshLocale() {
        this.updateCategories();
        const catalog = this.catalogs.get(this.kind);
        if (catalog.limitText !== undefined) {
            const used = this.currentCapability?.get(3);
            if (used !== undefined) {
                catalog.limitText = isEnglish() ? ` · ${used} saved` : ` · 已存 ${used} 条`;
            }
        }
        const countNode = this.root.querySelector("[data-item-count]");
        if (countNode) {
            countNode.textContent = catalog.loaded
                ? (isEnglish() ? `${catalog.entries.length}` : `${catalog.entries.length} 条`) + (catalog.limitText ?? "")
                : (catalog.loading ? t("读取中", "Loading") : t("未读取", "Not loaded")) + (catalog.limitText ?? "");
        }
        if (!catalog.loaded && !catalog.loading) {
            this.statusLine.textContent = isEnglish()
                ? `Short-press BlueKey to view ${kindLabel(this.kind)}.`
                : `短按 BlueKey，查看${kindLabel(this.kind)}。`;
        } else if (catalog.complete && !catalog.loading) {
            this.statusLine.textContent = isEnglish()
                ? `Loaded ${catalog.entries.length}${catalog.limitText ?? ""}`
                : `已读取 ${catalog.entries.length} 条${catalog.limitText ?? ""}`;
        }
        this.renderList();
        if (this.record) this.renderDetail(this.record);
        else this.renderDetailEmpty();
    }

    hideSensitive() {
        this.epoch++;
        this.selected = undefined;
        this.record = undefined;
        if (this.dialog.open) this.dialog.close();
        this.renderDetailEmpty();
    }

    isActive(kind = this.kind, epoch = this.epoch, board = this.getBoard(), token = this.getToken()) {
        return Boolean(this.root.closest("[data-active]") && this.kind === kind && this.epoch === epoch &&
            this.getBoard() === board && this.getToken() === token);
    }

    updateCategories() {
        const label = kindLabel(this.kind);
        const pageTitle = this.root.querySelector("[data-item-page-title]");
        if (pageTitle) pageTitle.textContent = label;
        this.root.querySelector("[data-item-kind-label]").textContent = label;
        this.onCapabilities?.(this.enabledKinds);
    }

    setKind(kind) {
        if (!kindByValue.has(kind)) return;
        if (kind !== this.kind) {
            this.epoch++;
            this.kind = kind;
            this.currentCapability = undefined;
            this.createButton.disabled = true;
            const catalog = this.catalogs.get(kind);
            catalog.entries = [];
            catalog.loaded = false;
            catalog.complete = false;
            this.selected = undefined;
            this.record = undefined;
            if (this.dialog.open) this.dialog.close();
            this.query.value = catalog.query;
            this.showList();
            this.renderList();
            this.renderDetailEmpty();
            this.statusLine.textContent = isEnglish()
                ? `Short-press BlueKey to view ${kindLabel(kind)}.`
                : `短按 BlueKey，查看${kindLabel(kind)}。`;
            this.root.querySelector("[data-item-count]").textContent = t("未读取", "Not loaded") + (catalog.limitText ?? "");
        }
        this.updateCategories();
        this.updateRevokeButton();
    }

    async selectKind(kind) {
        if (!kindByValue.has(kind)) return;
        this.setKind(kind);
        await this.load();
    }

    async load(force = false) {
        if (!this.getBoard() || !this.getToken() || !this.root.closest("[data-active]")) return;
        const kind = this.kind;
        const epoch = ++this.epoch;
        const board = this.getBoard();
        const token = this.getToken();
        const active = () => this.isActive(kind, epoch, board, token);
        const catalog = this.catalogs.get(kind);
        this.currentCapability = undefined;
        this.createButton.disabled = true;
        catalog.loading = true;
        catalog.complete = false;
        if (force) {
            catalog.entries = [];
            catalog.loaded = false;
            catalog.scrollTop = 0;
            this.selected = undefined;
            this.record = undefined;
            this.renderDetailEmpty();
            this.showList();
        }
        this.renderList();
        try {
            this.statusLine.textContent = t("正在检查设备容量…", "Checking device capacity…");
            const capabilities = await this.client.getCapabilities();
            if (!active()) return;
            this.enabledKinds = capabilities;
            this.updateCategories();
            const capability = capabilities.get(kind);
            if (!capability) {
                const fallbackKind = capabilities.keys().next().value;
                this.onKindUnsupported?.(fallbackKind);
                return await this.selectKind(fallbackKind);
            }
            this.currentCapability = capability;
            const limit = capability.get(2);
            const used = capability.get(3);
            const limitText = isEnglish() ? ` · ${used} saved` : " · 已存 " + used + " 条";
            catalog.limitText = limitText;
            this.root.querySelector("[data-item-count]").textContent = catalog.loaded
                ? (isEnglish() ? `${catalog.entries.length}` : `${catalog.entries.length} 条`) + limitText
                : t("读取中", "Loading") + limitText;
            this.createButton.disabled = limit !== null && used >= limit;
            this.statusLine.textContent = this.client.grants.has(kind)
                ? t("正在读取完整目录…", "Loading full directory…")
                : (isEnglish() ? `Short-press BlueKey to view ${kindLabel(kind)}.` : "短按 BlueKey，查看" + kindLabel(kind) + "。");
            const entries = await this.client.list(kind, {
                isActive: active,
                onPage: (partial) => {
                    if (!active()) return;
                    catalog.entries = partial;
                    catalog.loaded = true;
                    this.root.querySelector("[data-item-count]").textContent =
                        (isEnglish() ? `${partial.length}` : `${partial.length} 条`) + limitText;
                    this.renderList();
                },
            });
            if (!active()) return;
            catalog.entries = entries;
            catalog.loaded = true;
            catalog.complete = true;
            catalog.loadError = undefined;
            this.statusLine.textContent = isEnglish()
                ? `Loaded ${entries.length}${limitText}`
                : "已读取 " + entries.length + " 条" + limitText;
            this.revokeButton.hidden = !this.client.grants.has(kind);
            this.updateRevokeButton();
        } catch (error) {
            if (active() && !this.client.grants.has(kind)) {
                catalog.entries = [];
                catalog.loaded = false;
                catalog.complete = false;
                catalog.loadError = error.message;
            }
            if (active() && error.code === 230) {
                this.client.clearGrant(kind);
                catalog.entries = [];
                catalog.loaded = false;
                catalog.complete = false;
                catalog.loadError = error.message;
                this.statusLine.textContent = t(
                    "此分类的查看令牌已失效。固件可能只保留了最后打开的一类授权，请刷新并重新短按。",
                    "The view token for this category expired. The firmware may only keep the last opened grant; refresh and press the button again."
                );
            } else if (active() && error.code === 231) {
                this.statusLine.textContent = t(
                    "凭据存储处于只读状态。请用新 PIN 重新解锁以继续恢复；当前不能写入条目。",
                    "Vault storage is read-only. Unlock with the new PIN to continue recovery; items cannot be written right now."
                );
            } else if (active() && !board.connected) {
                this.statusLine.textContent = t(
                    "连接已断开。重新连接并解锁后，可继续读取已授权分类。",
                    "Disconnected. Reconnect and unlock to access authorized categories."
                );
            } else if (active()) {
                this.statusLine.textContent = error.message || t("无法读取此分类。请刷新后重试。", "Failed to load this category. Refresh and try again.");
            }
            this.revokeButton.hidden = !this.client.grants.has(kind);
            throw error;
        } finally {
            if (active()) {
                catalog.loading = false;
                this.root.querySelector("[data-item-count]").textContent = catalog.loaded
                    ? (isEnglish() ? `${catalog.entries.length}` : `${catalog.entries.length} 条`) + (catalog.limitText ?? "")
                    : t("未读取", "Not loaded") + (catalog.limitText ?? "");
                this.renderList();
            }
        }
    }

    renderList() {
        const catalog = this.catalogs.get(this.kind);
        const scrollTop = catalog.scrollTop;
        const query = catalog.query.trim().toLocaleLowerCase();
        const visible = catalog.entries.filter((entry) => this.searchableText(entry).toLocaleLowerCase().includes(query));
        this.list.replaceChildren();
        if (!catalog.loaded) {
            this.list.append(textNode("li", "item-empty", catalog.loading
                ? t("正在读取已授权分类…", "Loading authorized category…")
                : t("选择本分类后，网页会请求一次短按授权并读取列表。", "Opening this category requests a button confirmation to read the list.")));
            this.list.scrollTop = scrollTop;
            return;
        }
        if (!visible.length) {
            const label = catalog.loading
                ? (query ? t("正在查找后续条目…", "Searching more entries…") : t("正在读取后续条目…", "Loading more entries…"))
                : !catalog.complete
                    ? (catalog.loadError ? t("目录未完整读取，刷新后重试", "Directory load incomplete; refresh to retry") : t("目录尚未完整读取", "Directory not fully loaded"))
                    : query ? t("没有匹配的条目", "No matching entries") : t("此分类还没有条目", "No entries in this category yet");
            this.list.append(textNode("li", "item-empty", label));
            this.list.scrollTop = scrollTop;
            return;
        }
        for (const entry of visible) {
            const buttonNode = document.createElement("button");
            buttonNode.type = "button";
            buttonNode.className = "item-row";
            buttonNode.setAttribute("aria-current", String(this.selected === entry));
            const summary = entry.get(5);
            const declaredTitle = summary instanceof Map ? summary.get(5) : "";
            const primary = summary instanceof Map ? summary.get(6) : "";
            const secondary = summary instanceof Map ? summary.get(7) : "";
            const fallback = this.kind === BlueKeyItemMessageBudgets.login.kind
                ? (typeof primary === "string" && primary ? primary : typeof secondary === "string" ? secondary : t("登录信息", "Login"))
                : this.kind === BlueKeyItemMessageBudgets.creditCard.kind
                    ? (typeof primary === "string" && primary ? primary : t("支付卡", "Card")) : t("安全笔记", "Secure Note");
            buttonNode.append(textNode("strong", "item-row-title", typeof declaredTitle === "string" && declaredTitle ? declaredTitle : fallback));
            if (entry.get(90) !== undefined || (summary instanceof Map && summary.has(90))) {
                buttonNode.append(textNode("span", "item-row-warning", t("记录无法读取", "Unreadable record")));
            }
            else {
                const cardTail = this.kind === BlueKeyItemMessageBudgets.creditCard.kind && typeof secondary === "string" && secondary
                    ? "••••" + secondary : secondary;
                const detail = typeof primary === "number" ? (isEnglish() ? `${primary} bytes` : primary + " 字节")
                    : [primary, cardTail].filter((value) => typeof value === "string" && value).join(" · ");
                if (detail) buttonNode.append(textNode("span", "item-row-meta", detail));
            }
            buttonNode.addEventListener("click", () => this.run(() => this.showDetail(entry)));
            this.list.append(buttonNode);
        }
        this.list.scrollTop = scrollTop;
    }

    searchableText(entry) {
        const summary = entry.get(5);
        if (!(summary instanceof Map)) return "";
        return [summary.get(5), summary.get(6), summary.get(7)].filter((value) => typeof value === "string").join(" ");
    }

    async showDetail(entry) {
        if (entry.get(90) !== undefined || entry.get(5)?.has?.(90)) {
            this.statusLine.textContent = t("此条记录无法读取。其他条目仍可使用。", "This record cannot be read. Other entries remain usable.");
            return;
        }
        this.selected = entry;
        this.record = undefined;
        const kind = this.kind;
        const epoch = ++this.epoch;
        const board = this.getBoard();
        const token = this.getToken();
        this.showDetailPanel();
        this.renderDetailLoading();
        try {
            const record = await this.client.read(kind, entry, () => this.isActive(kind, epoch, board, token));
            if (!record || !this.isActive(kind, epoch, board, token)) return;
            this.record = record;
            this.renderDetail(record);
        } catch (error) {
            if (this.isActive(kind, epoch, board, token)) {
                const detailError = error.code === 230
                    ? new Error(t("此分类的查看授权已失效。请刷新并重新短按授权。", "Category view grant expired. Refresh and confirm again."))
                    : error.code === 228
                        ? new Error(t("此条记录无法读取。其他条目仍可使用。", "This record cannot be read. Other entries remain usable."))
                        : error;
                this.renderDetailError(detailError);
                this.revokeButton.hidden = !this.client.grants.has(kind);
            }
            throw error;
        }
    }

    renderDetailEmpty() {
        this.detail.replaceChildren(textNode("p", "item-empty", t("选择一条记录查看详情。", "Select an entry to view details.")));
    }

    renderDetailLoading() {
        this.detail.replaceChildren(textNode("p", "item-empty", t("正在接收详情；长笔记可能需要片刻。", "Loading details; long notes may take a moment.")));
    }

    renderDetailError(error) {
        this.detail.replaceChildren(textNode("p", "item-error", error.message || t("无法读取详情", "Unable to load details")));
    }

    renderDetail(record) {
        this.detail.replaceChildren();
        const info = record.fields;
        if (!info) {
            this.detail.append(textNode("p", "item-error", t(
                "记录详情存在缺失或已确认损坏的数据区间。网页只显示可读内容，不能把部分内容保存覆盖原记录。",
                "This record has missing or damaged ranges. Only readable data is shown; partial content cannot overwrite the original."
            )));
            for (const gap of record.gaps) {
                this.detail.append(textNode("p", "item-gap", isEnglish()
                    ? `Offset ${gap.offset}, length ${gap.length} bytes`
                    : "偏移 " + gap.offset + "，长度 " + gap.length + " 字节"));
            }
            this.addDetailActions(record, false);
            return;
        }
        const editable = !record.partial && canEditRecord(this.kind, info);
        if (!editable && !record.partial) {
            this.detail.append(textNode("p", "item-error", t(
                "此记录包含当前网页版本不支持的字段。可查看和复制已知字段；为避免丢失数据，网页不会覆盖保存。",
                "This record contains fields unsupported by this web version. Known fields can be viewed and copied, but saving is disabled to prevent data loss."
            )));
        }
        if (record.partial) {
            this.detail.append(textNode("p", "item-error", t(
                "部分内容无法读取。下方标出仍可读取的区间；不能用部分内容覆盖原记录。",
                "Some content could not be read. Readable ranges are shown below; partial content cannot overwrite the original."
            )));
        }
        const itemTitle = info.get(5);
        const title = typeof itemTitle === "string" && itemTitle ? itemTitle : t("未命名", "Untitled");
        this.detail.append(textNode("h2", "item-detail-title", title));
        const body = document.createElement("div");
        body.className = "item-detail-fields";
        const matchModes = getMatchModeLabels();
        if (this.kind === BlueKeyItemMessageBudgets.login.kind) {
            this.appendValue(body, t("账号", "Username"), info.get(10) ?? "");
            this.appendValue(body, t("密码", "Password"), info.get(11) ?? "", { secret: true });
            const targets = info.get(12) ?? [];
            for (const [index, target] of targets.entries()) {
                if (target instanceof Map) {
                    const kindValue = target.get(1);
                    const modeLabel = matchModes.get(target.get(4)) ?? t("未知规则", "Unknown mode");
                    const prefix = targets.length > 1
                        ? (isEnglish() ? `Website ${index + 1}` : `网站 ${index + 1}`)
                        : t("网站", "Website");
                    const labelSuffix = kindValue !== 0
                        ? `${targetKindLabel(kindValue)} · ${modeLabel}`
                        : modeLabel;
                    const fieldLabel = isEnglish() ? `${prefix} (${labelSuffix})` : `${prefix}（${labelSuffix}）`;
                    this.appendValue(body, fieldLabel, target.get(2) ?? "", { link: kindValue === 0 });
                }
            }
            if (info.has(13)) this.appendValue(body, t("备注", "Notes"), info.get(13), { secret: true, multiline: true });
            if (info.has(15) && info.get(15).length) this.appendValue(body, t("标签", "Tags"), info.get(15).join(" · "));
            if (info.has(16) && info.get(16).length) {
                for (const extra of info.get(16)) if (extra instanceof Map) {
                    const kind = extra.get(1);
                    const knownKind = Number.isInteger(kind) && [0, 1, 2, 3, 4, 5].includes(kind);
                    const label = knownKind
                        ? extra.get(2) || t("自定义字段", "Custom field")
                        : (isEnglish() ? `Custom field (type ${String(kind)})` : "自定义字段（未知类型 " + String(kind) + "）");
                    this.appendValue(body, label, extra.get(3) ?? "", { secret: kind === 1 || !knownKind, suffix: knownKind ? 4 : 0 });
                }
            }
        } else if (this.kind === BlueKeyItemMessageBudgets.creditCard.kind) {
            this.appendValue(body, t("持卡人", "Cardholder"), info.get(20) ?? "");
            this.appendValue(body, t("卡组织", "Network"), info.get(21) ?? "");
            this.appendValue(body, t("卡号", "Card number"), info.get(22) ?? "", { secret: true, suffix: 4 });
            const expiry = info.get(23);
            if (expiry instanceof Map) {
                this.appendValue(body, t("有效期", "Expiration"), String(expiry.get(1)).padStart(4, "0") + " / " + String(expiry.get(2)).padStart(2, "0"));
                const now = new Date();
                if (expiry.get(1) < now.getFullYear() || (expiry.get(1) === now.getFullYear() && expiry.get(2) < now.getMonth() + 1)) {
                    body.append(textNode("p", "item-expired", t("此卡片已过期，仍可查看和保存。", "This card has expired, but can still be viewed and saved.")));
                }
            }
            if (info.has(24)) this.appendValue(body, t("安全码", "CVV"), info.get(24), { secret: true, suffix: 0 });
            if (info.has(25)) this.appendValue(body, t("发卡机构", "Issuer"), info.get(25));
            if (info.has(26)) this.appendValue(body, t("备注", "Notes"), info.get(26), { secret: true, multiline: true });
        } else {
            this.appendValue(body, t("正文", "Body"), info.get(31) ?? "", { secret: true, multiline: true });
        }
        this.detail.append(body);
        this.addDetailActions(record, editable);
    }

    async copyValue(value, label) {
        try {
            await navigator.clipboard.writeText(value);
            this.status(isEnglish() ? `Copied ${label}` : "已复制" + label);
        } catch { this.status(t("无法写入系统剪贴板", "Could not write to clipboard"), true); }
    }

    appendValue(parent, label, value, { secret = false, suffix = 4, multiline = false, link = false } = {}) {
        const row = document.createElement("div");
        row.className = "item-value";
        row.append(textNode("span", "item-value-label", label));
        const output = textNode(multiline ? "pre" : "span", "item-value-text",
            value?.partial ? t("部分内容存在缺口", "Partial content missing") : secret ? masked(String(value), suffix) : String(value));
        row.append(output);
        const showValue = () => {
            if (!value?.partial) return;
            output.replaceChildren();
            let fragment = 0;
            for (const segment of value.segments) {
                if (segment === undefined) output.append(textNode("span", "item-missing-range", t("〔缺失或损坏的数据〕", "[missing or damaged data]")));
                else {
                    fragment++;
                    output.append(textNode("span", "", segment));
                    if (segment.length) {
                        const copyFragLabel = isEnglish() ? `Copy fragment ${fragment}` : "复制可读片段 " + fragment;
                        const copiedFragLabel = isEnglish() ? `${label} fragment` : label + "可读片段";
                        row.append(button(copyFragLabel, () => this.copyValue(segment, copiedFragLabel), "item-text-action"));
                    }
                }
            }
        };
        const reveal = secret ? button(value?.partial ? t("显示可读内容", "Show readable content") : t("显示", "Show"), () => {
            if (value?.partial) {
                showValue();
                reveal.hidden = true;
                return;
            }
            const shown = reveal.getAttribute("aria-pressed") !== "true";
            output.textContent = shown ? String(value) : masked(String(value), suffix);
            reveal.setAttribute("aria-pressed", String(shown));
            reveal.textContent = shown ? t("隐藏", "Hide") : t("显示", "Show");
        }, "item-text-action") : undefined;
        if (reveal) row.append(reveal);
        if (!value?.partial && String(value)) {
            row.append(button(isEnglish() ? `Copy ${label}` : "复制" + label, () => this.copyValue(String(value), label), "item-text-action"));
        }
        const href = link && !value?.partial ? safeWebUrl(String(value)) : undefined;
        if (href) row.append(button(t("打开网站", "Open URL"), () => window.open(href, "_blank", "noopener,noreferrer"), "item-text-action"));
        parent.append(row);
    }

    addDetailActions(record, editable) {
        const actions = document.createElement("div");
        actions.className = "item-detail-actions";
        if (editable) actions.append(button(t("编辑", "Edit"), () => this.openEditor(record), "btn btn-primary"));
        actions.append(button(t("删除", "Delete"), () => this.run(() => this.deleteItem(this.selected)), "btn btn-danger"));
        this.detail.append(actions);
    }

    showList() {
        this.root.dataset.mobileView = "list";
        this.renderList();
        this.list.scrollTop = this.catalogs.get(this.kind).scrollTop;
        this.list.querySelector('.item-row[aria-current="true"]')?.focus({ preventScroll: true });
    }

    showDetailPanel() {
        this.root.dataset.mobileView = "detail";
        this.list.querySelector("[aria-current=true]")?.setAttribute("aria-current", "false");
    }

    async revokeView() {
        const kind = this.kind;
        const title = kindLabel(kind);
        if (!(await this.confirm(isEnglish() ? `Revoke view access for ${title}?` : "关闭" + title + "查看授权？"))) return;
        try { await this.client.closeView(kind); }
        catch (error) {
            if (error.code !== 230) throw error;
            this.catalogs.get(kind).loaded = false;
            this.catalogs.get(kind).entries = [];
            this.selected = undefined;
            this.record = undefined;
            this.renderList();
            this.renderDetailEmpty();
            this.updateRevokeButton();
            this.statusLine.textContent = isEnglish()
                ? `${title} view access had already expired. Cleared cached entries.`
                : title + "查看授权此前已失效。网页已清除此分类内容。";
            return;
        }
        this.catalogs.get(kind).loaded = false;
        this.catalogs.get(kind).entries = [];
        this.catalogs.get(kind).scrollTop = 0;
        this.selected = undefined;
        this.record = undefined;
        this.renderList();
        this.renderDetailEmpty();
        this.updateRevokeButton();
        this.statusLine.textContent = isEnglish()
            ? `${title} view access revoked. Other category tokens are kept and checked separately by the device.`
            : title + "查看授权已关闭。网页保留其他分类令牌，设备会分别检查其有效性。";
        this.status(isEnglish() ? `Revoked ${title} view access` : "已关闭" + title + "查看授权");
    }

    targetRow(target = mapFields([1, 0], [2, ""], [4, 0]), originalIndex = -1) {
        const row = document.createElement("div");
        row.className = "item-target-simple-row";
        row.dataset.targetRow = "true";
        row.dataset.originalIndex = String(originalIndex);
        const initialKind = target.get(1) ?? 0;
        const initialMode = target.get(4) ?? (initialKind === 1 || initialKind === 2 ? 4 : initialKind === 3 ? 5 : 0);
        const baseOptions = initialKind === 1 || initialKind === 2 ? getAppMatchOptions()
            : initialKind === 3 ? getLinkOnlyMatchOptions() : getWebMatchOptions();
        const matchModes = getMatchModeLabels();
        const hasPreferred = baseOptions.some(([value]) => value === initialMode);
        const options = hasPreferred ? baseOptions
            : [...baseOptions, ...(initialMode !== undefined && matchModes.has(initialMode)
                ? [[initialMode, matchModes.get(initialMode)]] : [])];
        const modeSelect = document.createElement("select");
        modeSelect.name = "target-mode";
        modeSelect.setAttribute("aria-label", t("匹配规则", "Match mode"));
        disableAutofill(modeSelect);
        for (const [optionValue, optionLabel] of options) modeSelect.append(new Option(optionLabel, String(optionValue)));
        modeSelect.value = String(hasPreferred || (initialMode !== undefined && matchModes.has(initialMode))
            ? initialMode : baseOptions[0][0]);

        const input = document.createElement("input");
        input.type = "text";
        input.name = "target-reference";
        input.value = target.get(2) ?? "";
        disableAutofill(input);
        input.spellcheck = false;
        input.placeholder = t("例如：github.com 或 https://github.com", "e.g. github.com or https://github.com");
        input.setAttribute("aria-label", t("关联网址", "Website URL"));
        input.dataset.maxBytes = String(fieldLimit(this.currentCapability, "targets.item.reference", 2, 2048));
        row.append(
            input,
            modeSelect,
            button(t("移除", "Remove"), () => row.remove(), "btn btn-ghost btn-sm item-remove-btn", "trash"),
        );
        return row;
    }

    extraRow(extra = mapFields([1, 0], [2, t("自定义字段", "Custom field")], [3, ""]), originalIndex = -1, onRemove) {
        const row = document.createElement("div");
        row.className = "item-subcard item-extra-row";
        row.dataset.extraRow = "true";
        row.dataset.originalIndex = String(originalIndex);
        const kind = selectField(t("类型", "Type"), "extra-kind", extra.get(1) ?? 0, getCustomFieldOptions());
        const isSecret = extra.get(1) === 1;
        const { wrapper: valueField, input: valueInput, toggle: valueToggle } = secretField(t("值", "Value"), "extra-value", extra.get(3) ?? "", {
            maxLength: fieldLimit(this.currentCapability, "extra.item.value", 2, 1024),
            placeholder: t("输入字段值", "Enter field value"),
        });
        if (!isSecret) {
            valueInput.type = "text";
            valueToggle.hidden = true;
        }
        kind.querySelector("select").addEventListener("change", (event) => {
            const secret = Number(event.target.value) === 1;
            valueInput.type = secret ? "password" : "text";
            valueToggle.hidden = !secret;
            valueToggle.setAttribute("aria-pressed", "false");
            valueToggle.setAttribute("aria-label", t("显示值", "Show value"));
        });
        const top = document.createElement("div");
        top.className = "item-extra-top";
        top.append(
            kind,
            field(t("名称", "Label"), "extra-label", extra.get(2) ?? "", {
                maxLength: fieldLimit(this.currentCapability, "extra.item.label", 2, 64),
                placeholder: t("例如：恢复码", "e.g. Recovery code"),
            }),
            button(t("移除", "Remove"), () => {
                row.remove();
                onRemove?.();
            }, "btn btn-ghost btn-sm item-remove-btn", "trash"),
        );
        row.append(top, valueField);
        return row;
    }

    addByteCounter(wrapper, input, maximum = 16384) {
        const counter = textNode("span", "item-byte-counter", isEnglish()
            ? `${maximum.toLocaleString()} UTF-8 bytes remaining`
            : "剩余 " + maximum.toLocaleString() + " UTF-8 字节");
        const update = () => {
            const bytes = utf8.encode(input.value).length;
            counter.textContent = bytes <= maximum
                ? (isEnglish()
                    ? `${bytes.toLocaleString()} used, ${(maximum - bytes).toLocaleString()} / ${maximum.toLocaleString()} UTF-8 bytes left`
                    : "已用 " + bytes.toLocaleString() + "，剩余 " + (maximum - bytes).toLocaleString() + " / " + maximum.toLocaleString() + " UTF-8 字节")
                : (isEnglish()
                    ? `${(bytes - maximum).toLocaleString()} bytes over ${maximum.toLocaleString()} UTF-8 byte limit`
                    : "已超出 " + (bytes - maximum).toLocaleString() + " / " + maximum.toLocaleString() + " UTF-8 字节");
            counter.classList.toggle("item-error", bytes > maximum);
        };
        input.addEventListener("input", update);
        update();
        wrapper.append(counter);
    }

    formSignature() {
        return JSON.stringify(Array.from(new FormData(this.form).entries(), ([name, value]) => [name, String(value)]));
    }

    async closeEditor() {
        if (this.form.dataset.initialSignature && this.formSignature() !== this.form.dataset.initialSignature &&
            !(await this.confirm(t("放弃尚未保存的修改？", "Discard unsaved changes?")))) return;
        this.dialog.close();
    }

    openEditor(record = undefined) {
        if (!this.currentCapability) {
            this.statusLine.textContent = t("正在读取设备字段能力，请稍后再新建或编辑。", "Loading device field capabilities; please wait before creating or editing.");
            return;
        }
        const kind = this.kind;
        const fields = record?.fields;
        if (record && !fields) return;
        this.editorReturnFocus = document.activeElement;
        this.form.replaceChildren();
        this.form.dataset.editing = record ? "true" : "false";
        this.form.dataset.recordId = record ? itemIdKey(record.id) : "";
        const titleNode = this.root.querySelector("[data-item-dialog-title]");
        if (titleNode) {
            titleNode.textContent = record
                ? (isEnglish() ? `Edit ${kindLabel(kind)}` : "编辑" + kindLabel(kind))
                : (isEnglish() ? `New ${kindLabel(kind)}` : "新建" + kindLabel(kind));
        }
        const desc = this.root.querySelector("[data-item-dialog-desc]");
        if (desc) desc.textContent = record
            ? t("修改后将加密保存到 BlueKey，保存前会检查字段长度。", "Changes are encrypted and saved to BlueKey after validating field limits.")
            : t("填写后将加密保存到 BlueKey，保存前会检查字段长度。", "Entries are encrypted and saved to BlueKey after validating field limits.");
        const body = document.createElement("div");
        body.className = "item-modal-scroll stack";
        if (kind === BlueKeyItemMessageBudgets.login.kind) {
            const topGrid = document.createElement("div");
            topGrid.className = "form-grid";
            topGrid.append(
                field(t("标题", "Title"), "title", fields?.get(5) ?? "", {
                    maxLength: fieldLimit(this.currentCapability, "title", 2, 128),
                    placeholder: t("例如：GitHub", "e.g. GitHub"),
                }),
                field(t("账号", "Username"), "username", fields?.get(10) ?? "", {
                    maxLength: fieldLimit(this.currentCapability, "username", 2, 1024),
                    placeholder: t("用户名、邮箱或手机号", "Username, email, or phone"),
                }),
            );
            body.append(topGrid);
            const generateBtn = button(t("生成密码", "Generate"), () => {
                passwordInput.value = generatePassword();
                passwordInput.dispatchEvent(new Event("input", { bubbles: true }));
                passwordInput.type = "text";
                passwordToggle.setAttribute("aria-pressed", "true");
                passwordToggle.setAttribute("aria-label", t("隐藏密码", "Hide password"));
                passwordInput.focus();
            }, "btn btn-secondary item-gen-btn", "sparkles");
            const { wrapper: password, input: passwordInput, toggle: passwordToggle } = secretField(t("密码", "Password"), "password", fields?.get(11) ?? "", {
                maxLength: fieldLimit(this.currentCapability, "password", 2, 1024),
                placeholder: t("输入或生成强密码", "Enter or generate a strong password"),
                actionButton: generateBtn,
            });
            body.append(password);
            const targets = (fields?.get(12) ?? []).filter((target) => target instanceof Map);
            const targetsList = document.createElement("div");
            targetsList.className = "item-complex-list";
            targets.forEach((target, index) => {
                targetsList.append(this.targetRow(target, index));
            });
            if (!targetsList.childElementCount) targetsList.append(this.targetRow());
            const targetsGroup = formGroup(t("关联网站", "Websites"), "item-target-group", button(t("添加网址", "Add URL"), () => {
                if (targetsList.childElementCount >= fieldLimit(this.currentCapability, "targets", 3, 8)) return;
                targetsList.append(this.targetRow());
            }, "btn btn-secondary btn-sm", "plus"));
            targetsGroup.append(
                targetsList,
                textNode("small", "item-group-hint", t(
                    "直接填写域名（如 github.com）或完整网址，基础域名与主机名精准匹配均忽略协议。",
                    "Enter a domain (e.g. github.com) or full URL. Base domain and exact host matching ignore protocol."
                )),
            );
            body.append(targetsGroup);
            body.append(field(t("备注", "Notes"), "notes", fields?.get(13) ?? "", {
                multiline: true, maxLength: fieldLimit(this.currentCapability, "notes", 2, 1024),
                placeholder: t("补充说明或恢复提示", "Additional notes or recovery hints"),
            }));
            const extrasList = document.createElement("div");
            extrasList.className = "item-complex-list";
            const extrasEmpty = textNode("p", "item-group-empty", t("暂无自定义字段，可按需添加。", "No custom fields yet."));
            const syncExtrasEmpty = () => { extrasEmpty.hidden = extrasList.childElementCount > 0; };
            (fields?.get(16) ?? []).forEach((extra, index) => {
                if (extra instanceof Map) extrasList.append(this.extraRow(extra, index, syncExtrasEmpty));
            });
            syncExtrasEmpty();
            const extras = formGroup(t("自定义字段", "Custom fields"), "item-extra-group", button(t("添加自定义字段", "Add field"), () => {
                if (extrasList.childElementCount >= fieldLimit(this.currentCapability, "extra", 3, 16)) return;
                extrasList.append(this.extraRow(undefined, -1, syncExtrasEmpty));
                syncExtrasEmpty();
            }, "btn btn-secondary btn-sm", "plus"));
            extras.append(extrasEmpty, extrasList);
            body.append(extras);
        } else if (kind === BlueKeyItemMessageBudgets.creditCard.kind) {
            const currentNetwork = fields?.get(21) ?? "";
            const baseNetworks = getCardNetworkOptions();
            const networkOptions = currentNetwork && !baseNetworks.some(([value]) => value === currentNetwork)
                ? [...baseNetworks, [currentNetwork, currentNetwork]]
                : baseNetworks;
            const cardHead = document.createElement("div");
            cardHead.className = "form-grid";
            cardHead.append(
                field(t("标题", "Title"), "title", fields?.get(5) ?? "", {
                    maxLength: fieldLimit(this.currentCapability, "title", 2, 128),
                    placeholder: t("例如：招商银行信用卡", "e.g. Visa Platinum"),
                }),
                selectField(t("卡组织", "Network"), "network", currentNetwork, networkOptions),
            );
            const cardHolderNumber = document.createElement("div");
            cardHolderNumber.className = "form-grid item-card-holder-number";
            cardHolderNumber.append(
                field(t("持卡人", "Cardholder"), "cardholder", fields?.get(20) ?? "", {
                    maxLength: fieldLimit(this.currentCapability, "cardholder", 2, 128),
                    placeholder: t("卡面姓名", "Name on card"),
                }),
                field(t("卡号", "Card number"), "number", fields?.get(22) ?? "", {
                    required: true, maxLength: fieldLimit(this.currentCapability, "number", 2, 24),
                    placeholder: t("输入卡号数字", "Card digits"), inputMode: "numeric",
                }),
            );
            const expiry = fields?.get(23);
            const cardMeta = document.createElement("div");
            cardMeta.className = "form-grid item-card-meta-row";
            cardMeta.append(
                field(t("有效期年份", "Exp. year"), "year", expiry instanceof Map ? expiry.get(1) : "", {
                    type: "number", maxLength: 4, min: 1000, max: 9999, placeholder: "YYYY", inputMode: "numeric",
                }),
                field(t("有效期月份", "Exp. month"), "month", expiry instanceof Map ? expiry.get(2) : "", {
                    type: "number", maxLength: 2, min: 1, max: 12, placeholder: "MM", inputMode: "numeric",
                }),
                secretField(t("安全码", "CVV"), "cvv", fields?.get(24) ?? "", {
                    maxLength: fieldLimit(this.currentCapability, "cvv", 2, 6),
                    placeholder: t("3–6 位", "3–6 digits"), inputMode: "numeric",
                }).wrapper,
                field(t("发卡机构（可选）", "Issuer (optional)"), "issuer", fields?.get(25) ?? "", {
                    maxLength: fieldLimit(this.currentCapability, "issuer", 2, 128),
                    placeholder: t("例如：招商银行", "e.g. Chase"),
                }),
            );
            body.append(cardHead, cardHolderNumber, cardMeta);
            if (fields?.has(23) || fields?.has(24)) {
                const clearRow = document.createElement("div");
                clearRow.className = "item-clear-row";
                if (fields?.has(23)) {
                    const clearExpiry = document.createElement("label");
                    clearExpiry.className = "check";
                    clearExpiry.append(Object.assign(document.createElement("input"), { type: "checkbox", name: "clear-expiry" }),
                        textNode("span", "", t("清除有效期", "Clear expiration")));
                    clearRow.append(clearExpiry);
                }
                if (fields?.has(24)) {
                    const clearCVV = document.createElement("label");
                    clearCVV.className = "check";
                    clearCVV.append(Object.assign(document.createElement("input"), { type: "checkbox", name: "clear-cvv" }),
                        textNode("span", "", t("清除安全码", "Clear CVV")));
                    clearRow.append(clearCVV);
                }
                body.append(clearRow);
            }
            body.append(field(t("备注", "Notes"), "notes", fields?.get(26) ?? "", {
                multiline: true, maxLength: fieldLimit(this.currentCapability, "notes", 2, 1024),
                placeholder: t("账单日、客服电话或用途说明", "Billing date, support number, or notes"),
            }));
        } else {
            const noteBody = field(t("正文", "Body"), "body", fields?.get(31) ?? "", {
                multiline: true,
                placeholder: t("输入需要加密保存的纯文本笔记内容", "Enter plain text note content to encrypt and save"),
            });
            this.addByteCounter(noteBody, noteBody.querySelector("textarea"), fieldLimit(this.currentCapability, "body", 2, 16384));
            body.append(
                field(t("标题", "Title"), "title", fields?.get(5) ?? "", {
                    maxLength: fieldLimit(this.currentCapability, "title", 2, 128),
                    placeholder: t("例如：服务器恢复密钥", "e.g. Server recovery key"),
                }),
                noteBody,
            );
        }
        const actions = document.createElement("div");
        actions.className = "modal-footer item-modal-footer";
        const save = document.createElement("button");
        save.type = "submit";
        save.className = "btn btn-primary";
        save.textContent = record ? t("保存修改", "Save changes") : t("创建条目", "Create entry");
        actions.append(button(t("取消", "Cancel"), () => this.closeEditor(), "btn btn-ghost"), save);
        this.form.append(body, actions);
        this.form.dataset.initialSignature = this.formSignature();
        this.dialog.showModal();
        this.form.querySelector("input,textarea,select")?.focus();
    }

    createFields(form, existing) {
        const kind = this.kind;
        const values = new Map();
        const title = inputValue(form, "title");
        if (title || existing?.has(5)) values.set(5, title);
        if (kind === BlueKeyItemMessageBudgets.login.kind) {
            const username = inputValue(form, "username");
            optionalText(values, 10, { value: username }, existing?.has(10));
            values.set(11, inputValue(form, "password"));
            const currentTargets = existing?.get(12) ?? [];
            const targets = Array.from(form.querySelectorAll("[data-target-row]"), (row) => {
                const rawReference = row.querySelector('[name="target-reference"]').value.trim();
                const originalIndex = Number(row.dataset.originalIndex);
                if (!rawReference) return undefined;
                const original = currentTargets[originalIndex];
                const target = original instanceof Map ? new Map(original) : mapFields([1, 0], [2, ""], [4, 0]);
                let targetKind = original instanceof Map ? original.get(1) : 0;
                let targetMode = Number(row.querySelector('[name="target-mode"]').value);
                const lower = rawReference.toLowerCase();
                if (lower.startsWith("androidapp://")) {
                    targetKind = 1;
                    if (targetMode !== 5) targetMode = 4;
                } else if (lower.startsWith("iosapp://")) {
                    targetKind = 2;
                    if (targetMode !== 5) targetMode = 4;
                }
                target.set(1, targetKind);
                target.set(2, rawReference);
                target.set(4, targetMode);
                if (!(original instanceof Map) || !original.has(3)) target.delete(3);
                return target;
            }).filter(Boolean);
            values.set(12, targets);
            const notes = inputValue(form, "notes");
            optionalText(values, 13, { value: notes }, existing?.has(13));
            if (existing?.has(14)) values.set(14, existing.get(14));
            const originalTags = existing?.get(15);
            values.set(15, Array.isArray(originalTags) ? [...originalTags] : []);
            const currentExtras = existing?.get(16) ?? [];
            const extras = Array.from(form.querySelectorAll("[data-extra-row]"), (row) => {
                const label = row.querySelector('[name="extra-label"]').value;
                const value = row.querySelector('[name="extra-value"]').value;
                const originalIndex = Number(row.dataset.originalIndex);
                if (!label && !value && originalIndex < 0) return undefined;
                const original = currentExtras[originalIndex];
                const extra = original instanceof Map ? new Map(original) : mapFields([1, 0], [2, ""], [3, ""]);
                extra.set(1, Number(row.querySelector('[name="extra-kind"]').value));
                extra.set(2, label);
                extra.set(3, value);
                return extra;
            }).filter(Boolean);
            values.set(16, extras);
        } else if (kind === BlueKeyItemMessageBudgets.creditCard.kind) {
            optionalText(values, 20, { value: inputValue(form, "cardholder") }, existing?.has(20));
            optionalText(values, 21, { value: inputValue(form, "network") }, existing?.has(21));
            const number = inputValue(form, "number").replace(/[ -]/g, "");
            values.set(22, number);
            const year = inputValue(form, "year");
            const month = inputValue(form, "month");
            if (!form.elements.namedItem("clear-expiry")?.checked && (year || month || existing?.has(23))) {
                if (!year || !month) throw Error(t("请同时填写有效期年份和月份", "Enter both expiration year and month"));
                values.set(23, mapFields([1, Number(year)], [2, Number(month)]));
            }
            const cvv = inputValue(form, "cvv");
            if (!form.elements.namedItem("clear-cvv")?.checked) {
                if (cvv) values.set(24, cvv);
                else if (existing?.has(24)) values.set(24, existing.get(24));
            }
            optionalText(values, 25, { value: inputValue(form, "issuer") }, existing?.has(25));
            optionalText(values, 26, { value: inputValue(form, "notes") }, existing?.has(26));
        } else {
            values.set(30, 0);
            values.set(31, inputValue(form, "body"));
        }
        const canonical = canonicalMap(values);
        validateFields(kind, canonical, this.currentCapability);
        return canonical;
    }

    async submitEditor() {
        const kind = this.kind;
        const board = this.getBoard();
        const token = this.getToken();
        const editing = this.form.dataset.editing === "true";
        const existing = editing ? this.record?.fields : undefined;
        const item = editing ? this.selected : undefined;
        if (editing && (!existing || !item)) throw Error(t("要编辑的条目已失效，请重新读取", "The item being edited is stale. Reload and try again."));
        const values = this.createFields(this.form, existing);
        let result;
        try {
            result = await this.client.save(kind, values, item);
        } catch (error) {
            this.updateRevokeButton();
            this.showWriteError(t("保存", "Save"), error);
            throw error;
        }
        this.dialog.close();
        if (kind !== this.kind || board !== this.getBoard() || token !== this.getToken()) {
            const catalog = this.catalogs.get(kind);
            catalog.loaded = false;
            catalog.complete = false;
            return;
        }
        this.selected = undefined;
        await this.load(true);
        const match = this.catalogs.get(kind).entries.find((entry) => itemIdKey(entry.get(1)) === itemIdKey(result.id));
        if (match) await this.showDetail(match);
        this.status(t("条目已保存", "Item saved"));
    }

    async deleteItem(item) {
        const kind = this.kind;
        const board = this.getBoard();
        const token = this.getToken();
        const summary = item.get(5);
        const title = summary instanceof Map && typeof summary.get(5) === "string" && summary.get(5) ? summary.get(5) : t("未命名", "Untitled");
        if (!(await this.confirm(isEnglish()
            ? `Delete “${title}” (${kindLabel(this.kind)})? This cannot be undone.`
            : "删除「" + title + "」这条" + kindLabel(this.kind) + "？删除后无法恢复。"))) return;
        if (kind !== this.kind || board !== this.getBoard() || token !== this.getToken()) {
            throw Error(t("页面或管理会话已变化，请重新读取条目后再操作", "Page or session changed. Reload items before trying again."));
        }
        try { await this.client.remove(kind, item); }
        catch (error) {
            this.updateRevokeButton();
            this.showWriteError(t("删除", "Delete"), error);
            throw error;
        }
        if (kind !== this.kind || board !== this.getBoard() || token !== this.getToken()) {
            const catalog = this.catalogs.get(kind);
            catalog.loaded = false;
            catalog.complete = false;
            return;
        }
        this.selected = undefined;
        this.record = undefined;
        this.showList();
        await this.load(true);
        this.status(t("条目已删除", "Item deleted"));
    }

    showWriteError(action, error) {
        if (error.outcomeUnknown || error.code === 233) {
            this.statusLine.textContent = isEnglish()
                ? `${action} outcome could not be confirmed. Reconnect and refresh the list to check, or retry.`
                : action + "结果未确认。重连后可刷新列表检查，也可以重新操作。";
        } else if (error.code === 232) {
            this.statusLine.textContent = t(
                "条目已变化或已删除。当前表单仍保留；刷新列表并重新读取后再对照修改。",
                "This item changed or was deleted. Your form input is kept; refresh and reload before editing again."
            );
        } else if (error.code === 231) {
            this.statusLine.textContent = t(
                "凭据存储处于只读状态。请用新 PIN 重新解锁以继续恢复；没有写入条目。",
                "Vault storage is read-only. Unlock with the new PIN to continue recovery; nothing was written."
            );
        } else if (error.code === 230) {
            this.statusLine.textContent = t(
                "此分类查看授权已失效。请重新短按授权后再试；条目没有更改。",
                "Category view grant expired. Re-authorize on the device and try again; nothing was changed."
            );
        } else {
            this.statusLine.textContent = error.message || (isEnglish()
                ? `${action} failed. Check your input and try again.`
                : action + "失败。请检查输入并重试。");
        }
    }

    updateRevokeButton() {
        this.revokeButton.hidden = !this.client.grants.has(this.kind);
    }
}

export { itemKinds, decodeCbor, resultRecord, masked, canEditRecord, generatePassword, canonicalMap };
