import {
    BLUEKEY_STATUS_CODE, BlueKeyPrivateErrorContextByStatus, BlueKeyResponseEnvelope,
} from "./bluekey_protocol.generated.js";

const privateMessages = Object.freeze({
    1: "BlueKey固件还未支持这项操作",
    2: "请检查输入参数",
    39: "PIN 尝试过多，请等 30 秒至 3 分钟后再试。重启不会缩短等待。",
    40: "记录已满",
    45: "操作已取消",
    46: "没有这条记录",
    47: "等待按键确认超时",
    48: "当前状态下无法执行这项操作",
    49: "PIN 不正确",
    50: "PIN 已锁定",
    52: "请按 RST 重启BlueKey后再试",
    53: "BlueKey尚未设置 PIN",
    54: "管理会话已结束，请重新解锁",
    55: "PIN 不符合长度要求",
    127: "BlueKey无法完成操作",
    224: "新 PIN 与当前 PIN 相同",
    225: "换 PIN 尚未完成，请用新 PIN 解锁以继续",
    226: "板端确认窗口已结束。请重新发起操作，登录时需重新五击 BOOT。",
    227: "设备正在等待另一项确认，请先完成或取消该操作。",
    228: "记录认证或格式检查失败",
    229: "记录版本不受支持",
    230: "验证码页面授权已结束，请点击刷新并按键确认",
    231: "凭据存储处于只读状态。请用新 PIN 重新解锁以继续恢复。",
    232: "目录已更新，请刷新后重试。",
    233: "设备尚未确认这笔操作的结果，请查询原操作 ID。",
    234: "这笔操作已提交。",
    236: "设备空间不足。",
    237: "这笔操作未提交。",
});

const privateStatusCodes = new Map(Object.entries(BLUEKEY_STATUS_CODE).map(([name, code]) => [name, code]));
const contextSchema = BlueKeyResponseEnvelope.errorContext;

function cborHeadLength(size) {
    if (size < 24) return 1;
    if (size <= 0xff) return 2;
    if (size <= 0xffff) return 3;
    if (size <= 0xffffffff) return 5;
    return 9;
}

function cborUnsignedLength(value) {
    const integer = typeof value === "bigint" ? value : BigInt(value);
    return cborHeadLength(Number(integer));
}

function cborTextLength(value) {
    const length = new TextEncoder().encode(value).length;
    return cborHeadLength(length) + length;
}

/** Parse only fields generated as legal for this status; invalid context degrades to an empty map. */
export function sanitizeErrorContext(status, rawContext, allowedByStatus) {
    const allowed = allowedByStatus?.[status];
    if (!(rawContext instanceof Map) || !Array.isArray(allowed) || !allowed.length ||
        rawContext.size > contextSchema.maxEntries) return new Map();
    const filtered = new Map();
    for (const [key, value] of rawContext) {
        if (typeof key !== "string" || !allowed.includes(key)) continue;
        const field = contextSchema.fields[key];
        if (!field) continue;
        if (field.type === "text") {
            if (typeof value !== "string" || new TextEncoder().encode(value).length > field.maxBytes) continue;
        } else if (field.type === "uint") {
            if ((typeof value !== "number" && typeof value !== "bigint") ||
                (typeof value === "number" && (!Number.isSafeInteger(value) || value < 0)) ||
                (typeof value === "bigint" && value < 0n) || BigInt(value) > BigInt(field.max)) continue;
        } else {
            continue;
        }
        filtered.set(key, value);
    }
    let encodedBytes = cborHeadLength(filtered.size);
    for (const [key, value] of filtered) {
        encodedBytes += cborTextLength(key);
        encodedBytes += typeof value === "string" ? cborTextLength(value) : cborUnsignedLength(value);
    }
    return encodedBytes <= contextSchema.maxBytes ? filtered : new Map();
}

export class BlueKeyError extends Error {
    constructor(message, { kind = "protocol", domain = "management", status, code, source, cause } = {}) {
        super(message, cause === undefined ? undefined : { cause });
        this.name = "BlueKeyError";
        this.kind = kind;
        this.domain = domain;
        if (status !== undefined) this.status = status;
        if (code !== undefined) this.code = code;
        if (source !== undefined) this.source = source;
    }
}

function privateStatusCode(status) {
    if (Number.isInteger(status) && status >= 0 && status <= 255) return status;
    return privateStatusCodes.get(status) ?? BLUEKEY_STATUS_CODE.other;
}

/** The single decoder for private-management status failures. Undefined means success. */
export function decodePrivateStatus(status, { stage = "operation", errorContext } = {}) {
    if (status === "ok" || status === BLUEKEY_STATUS_CODE.ok) return undefined;
    const code = privateStatusCode(status);
    const message = privateMessages[code] ?? privateMessages[BLUEKEY_STATUS_CODE.other];
    const prefix = stage === "handshake" ? "BlueKey 握手失败：" : "";
    const context = sanitizeErrorContext(status, errorContext, BlueKeyPrivateErrorContextByStatus);
    let contextualMessage = message;
    if (status === "spaceInsufficient" && context.has("requiredBytes") && context.has("availableBytes")) {
        contextualMessage += `（需要 ${context.get("requiredBytes")} 字节，可用 ${context.get("availableBytes")} 字节）`;
    } else if ((status === "invalidArgument" || status === "invalidLength") && context.has("field")) {
        contextualMessage += "。请检查输入字段。";
    }
    const error = new BlueKeyError(prefix + contextualMessage, {
        kind: code === BLUEKEY_STATUS_CODE.resultUnknown ? "resultUnknown" : "board",
        domain: "management",
        status: privateStatusCodes.has(status) || (Number.isInteger(status) && status >= 0 && status <= 255)
            ? status : undefined,
        code,
        source: "board",
    });
    error.definitiveStatus = true;
    error.errorContext = context;
    return error;
}

export function throwPrivateStatus(status, options) {
    const error = decodePrivateStatus(status, options);
    if (error) throw error;
}

/** Keep transport failures separate from authenticated board status replies. */
export function classifyTransportFailure(error, { outcomeUnknown = false } = {}) {
    const failure = error instanceof Error ? error : Error(String(error ?? "BlueKey 通信失败"));
    if (failure.definitiveStatus) return failure;
    failure.source = "transport";
    if (outcomeUnknown) {
        failure.kind = "resultUnknown";
        failure.outcomeUnknown = true;
        failure.message = "写入结果未知：设备可能已执行。请先检查设备状态，不要直接重试。";
    } else if (failure.kind !== "resultUnknown" && failure.kind !== "protocol") {
        failure.kind = "transport";
    }
    return failure;
}
