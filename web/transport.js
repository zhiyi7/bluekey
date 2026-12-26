import {
    STEADKEY_PRIVATE_VERSION, STEADKEY_PRIVATE_MAX_RECORD_BYTES, STEADKEY_PRIVATE_FRAME_HEADER_BYTES,
    STEADKEY_PRIVATE_MAX_RECORDS_PER_DIRECTION, STEADKEY_PRIVATE_SESSION_MAX_SECONDS,
    STEADKEY_PRIVATE_MAX_PLAINTEXT_BYTES,
    SteadKeyFragments, SteadKeyOp, SteadKeyOperationBudget, SteadKeyOperationContract, SteadKeyPinOperation,
    SteadKeyPrivateUuids, STEADKEY_STATUS_CODE,
} from "./steadkey_protocol.generated.js";
import { SteadKeyError, classifyTransportFailure, throwPrivateStatus } from "./errors.js";
import { t } from "./i18n.js";
import { mlkem768KeyGen, mlkem768Decaps, MLKEM768_CT_BYTES } from "./mlkem768.js";

export const bytes = new TextEncoder();
export const text = new TextDecoder("utf-8", { fatal: true });

export function join(...parts) {
    const result = new Uint8Array(parts.reduce((length, part) => length + part.length, 0));
    let offset = 0;
    for (const part of parts) {
        result.set(part, offset);
        offset += part.length;
    }
    return result;
}

export const fields = (...pairs) => new Map(pairs);

function deviceResetConfirmationMatches(confirmationText, operationLabel, digits) {
    if (typeof confirmationText !== "string" || typeof operationLabel !== "string" ||
        typeof digits !== "string" || digits.length !== 4 || /[^0-9]/.test(digits)) return false;
    const normalize = value => value.replace(/\s/gu, "").toLowerCase();
    const label = normalize(operationLabel);
    return label.length > 0 && normalize(confirmationText) === label + digits;
}

const pinConfirmationNames = new Map(Object.entries(SteadKeyPinOperation)
    .filter(([, name]) => ["pin.confirm.poll", "pin.confirm.cancel", "pin.confirm.login"].includes(name))
    .map(([operation, name]) => [Number(operation), name]));

export function pinConfirmationArguments(operation, confirmationId, identityToken, managementToken) {
    const name = pinConfirmationNames.get(operation);
    if (!name || !(confirmationId instanceof Uint8Array) || confirmationId.length !== 16 ||
        !(identityToken instanceof Uint8Array) || identityToken.length !== 16 ||
        (managementToken !== undefined && (!(managementToken instanceof Uint8Array) || managementToken.length !== 32)) ||
        (name === "pin.confirm.login" && managementToken !== undefined)) {
        throw Error(t("SteadKey 按键确认参数无效", "Invalid SteadKey button confirmation parameters"));
    }
    return fields([2, operation], [3, confirmationId], [97, identityToken],
        ...(managementToken ? [[99, managementToken]] : []));
}

function sameBytes(left, right) {
    return left instanceof Uint8Array && right instanceof Uint8Array && left.length === right.length &&
        left.every((byte, index) => byte === right[index]);
}

function head(type, size) {
    if ((typeof size !== "number" && typeof size !== "bigint") ||
        (typeof size === "number" && !Number.isSafeInteger(size))) throw Error("无效的整数");
    let value = BigInt(size);
    if (value < 0n) throw Error("无效的整数");
    if (value < 24n) return Uint8Array.of(type << 5 | Number(value));
    const width = value <= 255n ? 1 : value <= 65535n ? 2 : value <= 4294967295n ? 4 : 8;
    const data = new Uint8Array(1 + width);
    data[0] = type << 5 | [1, 2, 4, 8].indexOf(width) + 24;
    for (let index = width; index; index--, value >>= 8n) data[index] = Number(value & 255n);
    return data;
}

function encode(value) {
    if (typeof value === "boolean") return Uint8Array.of(value ? 245 : 244);
    if (typeof value === "bigint") return value < 0n ? head(1, -1n - value) : head(0, value);
    if (typeof value === "number") return value < 0 ? head(1, -1 - value) : head(0, value);
    if (value instanceof Uint8Array) return join(head(2, value.length), value);
    if (typeof value === "string") {
        const data = bytes.encode(value);
        return join(head(3, data.length), data);
    }
    if (Array.isArray(value)) return join(head(4, value.length), ...value.map(encode));
    if (value instanceof Map) return join(head(5, value.size), ...Array.from(value, ([key, item]) => join(encode(key), encode(item))));
    throw Error("无法编码请求");
}

export { encode as encodeCbor };

function decode(data) {
    let offset = 0;
    function get(depth = 0) {
        if (offset >= data.length || depth > 8) throw Error("SteadKey的响应不完整");
        const tag = data[offset++];
        if (tag === 246) return null;
        if (tag === 244 || tag === 245) return tag === 245;
        const type = tag >> 5;
        let size = BigInt(tag & 31);
        if (size >= 24) {
            const width = [1, 2, 4, 8][Number(size) - 24];
            if (!width || offset + width > data.length) throw Error("SteadKey返回了无效的长度");
            size = 0n;
            for (let index = 0; index < width; index++) size = (size << 8n) | BigInt(data[offset++]);
        }
        if (type === 0 || type === 1) {
            const value = type ? -1n - size : size;
            return value >= BigInt(Number.MIN_SAFE_INTEGER) && value <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(value) : value;
        }
        if (size > BigInt(Number.MAX_SAFE_INTEGER)) throw Error("SteadKey返回了超出范围的长度");
        size = Number(size);
        if (size > data.length - offset) throw Error("SteadKey的响应不完整");
        if (type === 2 || type === 3) {
            const part = data.slice(offset, offset + size);
            offset += size;
            return type === 2 ? part : text.decode(part);
        }
        if (type === 4) return Array.from({ length: size }, () => get(depth + 1));
        if (type === 5) {
            const result = new Map();
            for (let index = 0; index < size; index++) result.set(get(depth + 1), get(depth + 1));
            return result;
        }
        throw Error("SteadKey返回了未知的数据类型");
    }
    const result = get();
    if (offset !== data.length) throw Error("SteadKey返回了多余的数据");
    return result;
}

export { decode as decodeCbor };

const uuid = (name) => SteadKeyPrivateUuids[name];
const recordBudget = STEADKEY_PRIVATE_MAX_RECORD_BYTES - SteadKeyFragments.recordHeadroomBytes;
const tagBytes = 16;
const outerFixedBytes = 33;
const maxOperationBytes = 32;
const operationPattern = /^[a-z][A-Za-z0-9]*(?:\.[A-Za-z0-9]+)*$/;
const minPieceLimit = Math.min(STEADKEY_PRIVATE_MAX_PLAINTEXT_BYTES,
    recordBudget - outerFixedBytes - maxOperationBytes - SteadKeyFragments.headerBytes - tagBytes);
const maxMessageRecords = BigInt(Math.ceil(
    Math.max(SteadKeyFragments.maxRequestBytes, SteadKeyFragments.maxResponseBytes) / minPieceLimit));

function recordNonce(base, sequence) {
    const nonce = base.slice();
    const view = new DataView(nonce.buffer);
    view.setBigUint64(4, view.getBigUint64(4) ^ sequence);
    return nonce;
}

export async function sealRecords(operation, body, messageId, session) {
    const op = bytes.encode(operation);
    const maximum = session ? (SteadKeyOperationBudget[operation]?.requestMaxBytes ?? SteadKeyFragments.defaultRequestBytes)
        : SteadKeyFragments.maxPublicBytes;
    if (!op.length || op.length > maxOperationBytes || !operationPattern.test(operation) || !messageId ||
        !body.length || body.length > maximum) throw Error("SteadKey 私有消息超出范围");
    const tag = session ? tagBytes : 0;
    const outerLength = outerFixedBytes + op.length;
    const headerLength = outerLength + SteadKeyFragments.headerBytes;
    const pieceLimit = Math.min(STEADKEY_PRIVATE_MAX_PLAINTEXT_BYTES, recordBudget - headerLength - tag);
    const count = Math.ceil(body.length / pieceLimit);
    if ((!session && count !== 1) || count > SteadKeyFragments.maxFragments ||
        (session && session.txSequence + BigInt(count) > BigInt(STEADKEY_PRIVATE_MAX_RECORDS_PER_DIRECTION))) {
        throw Error("SteadKey 私有通信分片数或序号超出范围");
    }
    const records = [];
    try {
        for (let index = 0, offset = 0; index < count; index++) {
            const piece = body.subarray(offset, offset + pieceLimit);
            const header = new Uint8Array(headerLength);
            const view = new DataView(header.buffer);
            header.set(bytes.encode("SKPR"));
            header[4] = STEADKEY_PRIVATE_VERSION;
            header[5] = session ? 0 : 2;
            if (session) {
                header.set(session.sessionId, 6);
                view.setBigUint64(22, session.txSequence);
            }
            header[30] = op.length;
            header.set(op, 31);
            view.setUint16(31 + op.length, piece.length + tag);
            for (const [field, value] of [messageId, index, count, body.length, offset].entries()) {
                view.setUint32(outerLength + 4 * field, value);
            }
            if (session) {
                const nonce = recordNonce(session.txIv, session.txSequence);
                try {
                    const ciphertext = new Uint8Array(await crypto.subtle.encrypt(
                        { name: "AES-GCM", iv: nonce, additionalData: header, tagLength: 128 }, session.txKey, piece));
                    records.push(join(header, ciphertext));
                    ciphertext.fill(0);
                    session.txSequence++;
                } finally {
                    nonce.fill(0);
                }
            } else {
                records.push(join(header, piece));
            }
            offset += piece.length;
        }
        return records;
    } catch (error) {
        for (const record of records) record.fill(0);
        throw error;
    }
}

export class PrivateResponse {
    constructor(operation, messageId, session) {
        this.operation = bytes.encode(operation);
        this.maximum = session ? (SteadKeyOperationBudget[operation]?.responseMaxBytes ?? SteadKeyFragments.defaultResponseBytes)
            : SteadKeyFragments.maxPublicBytes;
        this.messageId = messageId;
        this.session = session;
        this.index = 0;
        this.offset = 0;
    }

    clear() {
        this.closed = true;
        this.body?.fill(0);
        this.body = undefined;
    }

    async open(record) {
        try {
            return await this.consume(record);
        } catch (error) {
            this.clear();
            throw error;
        }
    }

    async consume(record) {
        const session = this.session;
        const outerLength = outerFixedBytes + (record[30] ?? 0);
        const headerLength = outerLength + SteadKeyFragments.headerBytes;
        const tag = session ? tagBytes : 0;
        if (this.closed || record.length <= headerLength + tag || record.length > recordBudget ||
            text.decode(record.subarray(0, 4)) !== "SKPR" || record[4] !== STEADKEY_PRIVATE_VERSION ||
            record[5] !== (session ? 1 : 3) || record[30] !== this.operation.length ||
            this.operation.some((byte, index) => byte !== record[31 + index]) ||
            record.subarray(6, 22).some((byte, index) => byte !== (session?.sessionId[index] ?? 0))) {
            throw Error("SteadKey 私有通信响应头无效");
        }
        const view = new DataView(record.buffer, record.byteOffset, record.byteLength);
        const payloadLength = view.getUint16(outerLength - 2);
        const sequence = view.getBigUint64(22);
        if (payloadLength !== record.length - headerLength ||
            payloadLength - tag > STEADKEY_PRIVATE_MAX_PLAINTEXT_BYTES ||
            sequence !== (session?.rxSequence ?? 0n) || sequence >= BigInt(STEADKEY_PRIVATE_MAX_RECORDS_PER_DIRECTION)) {
            throw Error("SteadKey 私有通信响应长度或序号无效");
        }
        let piece = record.subarray(headerLength);
        if (session) {
            const nonce = recordNonce(session.rxIv, sequence);
            try {
                piece = new Uint8Array(await crypto.subtle.decrypt(
                    { name: "AES-GCM", iv: nonce, additionalData: record.subarray(0, headerLength), tagLength: 128 },
                    session.rxKey, piece));
                session.rxSequence++;
            } finally {
                nonce.fill(0);
            }
        }
        try {
            if (this.closed) throw Error("SteadKey 私有通信响应已取消");
            const id = view.getUint32(outerLength);
            const index = view.getUint32(outerLength + 4);
            const count = view.getUint32(outerLength + 8);
            const total = view.getUint32(outerLength + 12);
            const offset = view.getUint32(outerLength + 16);
            const remaining = total - offset - piece.length;
            const maximum = this.maximum;
            const now = performance.now();
            if (id !== this.messageId || index !== this.index || offset !== this.offset ||
                !count || count > Math.min(total, SteadKeyFragments.maxFragments) ||
                (!session && count !== 1) || index >= count || total > maximum ||
                remaining < count - index - 1 || ((index + 1 === count) !== (remaining === 0)) ||
                (this.body && (this.body.length !== total || this.count !== count ||
                    now - this.started >= SteadKeyFragments.messageTimeoutMs ||
                    now - this.last >= SteadKeyFragments.idleTimeoutMs))) {
                throw Error("SteadKey 私有通信响应分片无效");
            }
            if (!this.body) {
                this.body = new Uint8Array(total);
                this.count = count;
                this.started = now;
            }
            this.body.set(piece, offset);
            this.last = now;
            this.offset += piece.length;
            this.index++;
            if (this.index === count) {
                const completed = this.body;
                this.body = undefined;
                this.closed = true;
                return completed;
            }
        } finally {
            if (session) piece.fill(0);
        }
    }
}

const savedDeviceKey = "steadkey.bluetoothDeviceId";

export class Board {
    get carrier() { return 1; }
    get connected() { return Boolean(this.device?.gatt?.connected); }

    async connect(select = true) {
        this.clearManagementIdentity();
        const bluetooth = navigator.bluetooth;
        if (!bluetooth) throw Error(t("请在支持 Web Bluetooth 的桌面版 Chrome 或 Edge 中使用蓝牙连接，或改用 USB 连接", "Use desktop Chrome or Edge with Web Bluetooth support, or connect over USB"));
        if (select && !this.device) {
            const permitted = await bluetooth.getDevices?.().catch(() => []) ?? [];
            const savedId = localStorage.getItem(savedDeviceKey);
            this.device = savedId ? permitted.find(device => device.id === savedId)
                : permitted.length === 1 ? permitted[0] : undefined;
            if (!this.device) await this.selectDevice();
        }
        if (!this.device) throw Error(t("请先选择 SteadKey", "Select a SteadKey first"));
        if (this.disconnectHandler) this.device.removeEventListener("gattserverdisconnected", this.disconnectHandler);
        this.disconnectHandler = () => {
            this.clearManagementIdentity();
            this.clearPrivateSession();
            this.pending?.finish(undefined, Error(t("SteadKey 蓝牙连接已断开", "SteadKey Bluetooth connection lost")));
            this.onDisconnect?.();
        };
        this.device.addEventListener("gattserverdisconnected", this.disconnectHandler, { once: true });
        this.connectionStage = t("建立蓝牙连接", "Establishing Bluetooth connection");
        let gatt;
        for (let attempt = 0; ; attempt++) {
            try {
                gatt = await this.device.gatt.connect();
                break;
            } catch (error) {
                if (error.name !== "NetworkError" || attempt >= 2 || this.connected) throw error;
                await new Promise(resolve => setTimeout(resolve, 250 * (attempt + 1)));
            }
        }
        this.connectionStage = t("发现管理 GATT 服务", "Discovering management GATT service");
        const service = await gatt.getPrimaryService(uuid("service"));
        const [request, response, status] = await Promise.all(
            ["request", "response", "status"].map((name) => service.getCharacteristic(uuid(name))),
        );
        this.writer = request;
        this.chunk = 11;
        this.response?.removeEventListener("characteristicvaluechanged", this.receiveFrame);
        this.receiveFrame ??= (event) => this.onFrame(event.target.value);
        this.response = response;
        response.addEventListener("characteristicvaluechanged", this.receiveFrame);
        this.connectionStage = t("验证加密管理通道", "Verifying encrypted management channel");
        await response.startNotifications();
        for (let attempt = 0; (await status.readValue()).getUint8(0) !== 1; attempt++) {
            if (attempt === 3) throw Error(t("SteadKey 蓝牙通道尚未就绪", "SteadKey Bluetooth channel is not ready yet"));
            await new Promise(resolve => setTimeout(resolve, 120));
        }
        const name = await this.startManagement();
        localStorage.setItem(savedDeviceKey, this.device.id);
        return name;
    }

    async startManagement() {
        const info = await this.sendPlain(SteadKeyOp.device_hello, new Map());
        this.chunk = Math.max(11, Math.min(235, (info.get(2) ?? 20) - 9));
        this.vaultPhase = info.get(3) ?? 0;
        await this.openPrivateChannel();
        this.connectionStage = undefined;
        return info.get(1) ?? this.device.name ?? this.device.productName;
    }

    async selectDevice() {
        this.device = await navigator.bluetooth.requestDevice({ filters: [{ services: [uuid("service")] }] });
    }

    setManagementIdentityToken(value) {
        if (!(value instanceof Uint8Array) || value.length !== 16) throw Error("SteadKey 返回了无效的管理身份令牌");
        const changed = this.managementIdentityToken !== undefined && !sameBytes(this.managementIdentityToken, value);
        this.clearPinEntry();
        this.managementIdentityToken?.fill(0);
        this.managementIdentityToken = value.slice();
        return changed;
    }

    clearPinEntry() {
        this.pinEntry?.fill?.(0);
        this.pinEntry = undefined;
        this.pinEntryUntil = undefined;
    }

    clearManagementIdentity() {
        this.managementIdentityToken?.fill(0);
        this.managementIdentityToken = undefined;
        this.clearPinEntry();
    }

    managementArguments(args, identityToken = this.managementIdentityToken) {
        if (!(args instanceof Map) || !(identityToken instanceof Uint8Array) || identityToken.length !== 16) {
            throw Error(t("请先连接并解锁 SteadKey 管理会话", "Connect and unlock the SteadKey management session first"));
        }
        const result = new Map(args);
        result.set(97, identityToken);
        return result;
    }

    sendManagement(operation, args, ignoreMissing = false) {
        const managementToken = args instanceof Map ? args.get(99) : undefined;
        if (!(managementToken instanceof Uint8Array) || managementToken.length !== 32) {
            throw Error("SteadKey 管理操作缺少管理令牌");
        }
        return this.send(operation, this.managementArguments(args), ignoreMissing);
    }

    clearPrivateSession() {
        this.privateChannelEpoch = (this.privateChannelEpoch ?? 0) + 1;
        const session = this.privateSession;
        if (session) {
            session.sessionId.fill(0); session.txIv.fill(0); session.rxIv.fill(0);
            session.txSequence = session.rxSequence = 0n;
        }
        this.privateSession = undefined;
        this.clearManagementIdentity();
        this.backupTransportKey = undefined;
    }

    disconnect() {
        this.clearManagementIdentity();
        this.clearPrivateSession();
        this.device?.gatt?.disconnect();
    }

    async openPrivateChannel() {
        if (this.pending) throw Error("SteadKey 正在处理上一条请求，暂不能更新私有通信密钥");
        const endingManagement = this.managementIdentityToken !== undefined || this.backupTransportKey !== undefined;
        this.clearPrivateSession();
        if (endingManagement) this.onManagementSessionEnded?.();
        const epoch = this.privateChannelEpoch;
        let clientRandom, clientPublic, deviceRandom, devicePublic, sessionId;
        let kem, kemCiphertext, clientKemHash, kemCtHash;
        let sharedP256, sharedKem, shared, transcript, transcriptHash, salt, sid, c2dKey, d2cKey, c2dIv, d2cIv;
        let clientFinished, deviceFinished, clientProof, receivedProof;
        let installed = false;
        try {
            const local = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
            clientPublic = new Uint8Array(await crypto.subtle.exportKey("raw", local.publicKey));
            kem = mlkem768KeyGen();
            clientRandom = crypto.getRandomValues(new Uint8Array(32));
            const begun = await this.sendPlain(SteadKeyOp.handshake_begin, new Map([
                ["clientRandom", clientRandom], ["clientPublicKey", clientPublic],
                ["clientKemPublicKey", kem.publicKey],
            ]));
            deviceRandom = begun.get("deviceRandom");
            devicePublic = begun.get("devicePublicKey");
            kemCiphertext = begun.get("kemCiphertext");
            sessionId = begun.get("sessionId");
            if (!(deviceRandom instanceof Uint8Array) || deviceRandom.length !== 32 ||
                !(devicePublic instanceof Uint8Array) || devicePublic.length !== 65 || devicePublic[0] !== 4 ||
                !(kemCiphertext instanceof Uint8Array) || kemCiphertext.length !== MLKEM768_CT_BYTES ||
                !(sessionId instanceof Uint8Array) || sessionId.length !== 16) {
                throw Error("SteadKey 返回了无效的私有通信握手");
            }
            const deviceKey = await crypto.subtle.importKey("raw", devicePublic,
                { name: "ECDH", namedCurve: "P-256" }, false, []);
            sharedP256 = new Uint8Array(await crypto.subtle.deriveBits(
                { name: "ECDH", public: deviceKey }, local.privateKey, 256));
            sharedKem = mlkem768Decaps(kemCiphertext, kem.secretKey);
            shared = join(sharedP256, sharedKem);
            clientKemHash = await digest(kem.publicKey);
            kemCtHash = await digest(kemCiphertext);
            const prefix = bytes.encode("SteadKey-Private-v2");
            transcript = join(prefix, Uint8Array.of(0, STEADKEY_PRIVATE_VERSION, 2, this.carrier), clientRandom, deviceRandom,
                clientPublic, devicePublic, clientKemHash, kemCtHash);
            transcriptHash = await digest(transcript);
            salt = await digest(join(prefix, Uint8Array.of(0), bytes.encode("salt"), Uint8Array.of(0),
                clientRandom, deviceRandom));
            const hkdf = await crypto.subtle.importKey("raw", shared, "HKDF", false, ["deriveBits"]);
            const derive = async (label, length) => {
                const info = join(prefix, Uint8Array.of(0), bytes.encode(label), Uint8Array.of(0), transcriptHash);
                return new Uint8Array(await crypto.subtle.deriveBits(
                    { name: "HKDF", hash: "SHA-256", salt, info }, hkdf, length * 8));
            };
            // Derive sequentially so a rejected derivation never leaves sibling Promise
            // results unobserved and unwiped.
            sid = await derive("sid", 16);
            c2dKey = await derive("key c2d", 32);
            d2cKey = await derive("key d2c", 32);
            c2dIv = await derive("iv c2d", 12);
            d2cIv = await derive("iv d2c", 12);
            clientFinished = await derive("finished c", 32);
            deviceFinished = await derive("finished d", 32);
            if (sid.some((byte, index) => byte !== sessionId[index])) {
                throw Error("SteadKey 私有通信会话标识校验失败");
            }
            const clientFinishedKey = await crypto.subtle.importKey("raw", clientFinished,
                { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
            clientProof = new Uint8Array(await crypto.subtle.sign("HMAC", clientFinishedKey, transcriptHash));
            const finished = await this.sendPlain(SteadKeyOp.handshake_finish, new Map([
                ["sessionId", sessionId], ["proof", clientProof],
            ]));
            receivedProof = finished.get("proof");
            if (!(receivedProof instanceof Uint8Array) || receivedProof.length !== 32) {
                throw Error("SteadKey 返回了无效的握手确认");
            }
            const deviceFinishedKey = await crypto.subtle.importKey("raw", deviceFinished,
                { name: "HMAC", hash: "SHA-256" }, false, ["verify"]);
            const verified = await crypto.subtle.verify("HMAC", deviceFinishedKey, receivedProof, transcriptHash);
            const finishedSessionId = finished.get("sessionId");
            if (!verified || !(finishedSessionId instanceof Uint8Array) ||
                finishedSessionId.some((byte, index) => byte !== sessionId[index])) {
                throw Error("SteadKey 私有通信设备确认失败");
            }
            if (epoch !== this.privateChannelEpoch || !this.connected) {
                throw Error("SteadKey 连接已变化，旧连接的私有密钥不能复用");
            }
            const txKey = await crypto.subtle.importKey("raw", c2dKey, "AES-GCM", false, ["encrypt"]);
            const rxKey = await crypto.subtle.importKey("raw", d2cKey, "AES-GCM", false, ["decrypt"]);
            if (epoch !== this.privateChannelEpoch || !this.connected) {
                throw Error("SteadKey 连接已变化，旧连接的私有密钥不能复用");
            }
            this.privateSession = {
                sessionId, txKey, rxKey, txIv: c2dIv, rxIv: d2cIv,
                txSequence: 0n, rxSequence: 0n,
                establishedAt: performance.now(), needsRekey: false,
            };
            installed = true;
            // These three arrays are now owned by the live session and are cleared by
            // clearPrivateSession() when that session ends.
            sessionId = undefined;
            c2dIv = undefined;
            d2cIv = undefined;
        } finally {
            for (const material of [clientRandom, clientPublic, deviceRandom, devicePublic, sessionId,
                kem?.publicKey, kem?.secretKey, kemCiphertext, clientKemHash, kemCtHash,
                sharedP256, sharedKem, shared, transcript, transcriptHash, salt, sid, c2dKey, d2cKey, c2dIv, d2cIv,
                clientFinished, deviceFinished, clientProof, receivedProof]) {
                if (material instanceof Uint8Array) material.fill(0);
            }
            if (!installed && this.privateSession && epoch === this.privateChannelEpoch) this.clearPrivateSession();
        }
    }

    async ensurePrivateChannel() {
        if (!this.connected) throw Error(t("SteadKey 连接已断开", "SteadKey connection closed"));
        const session = this.privateSession;
        const renewalMarginMs = 5000;
        const expiredSoon = session && performance.now() >= session.establishedAt +
            STEADKEY_PRIVATE_SESSION_MAX_SECONDS * 1000 - renewalMarginMs;
        const recordLimit = BigInt(STEADKEY_PRIVATE_MAX_RECORDS_PER_DIRECTION);
        const exhausted = session && (session.txSequence + maxMessageRecords > recordLimit ||
            session.rxSequence + maxMessageRecords > recordLimit);
        if (session && !session.needsRekey && !expiredSoon && !exhausted) return;
        if (this.pending) throw Error("SteadKey 正在处理上一条请求，暂不能更新私有通信密钥");
        if (!this.privateRekey) {
            this.privateRekey = this.openPrivateChannel().finally(() => { this.privateRekey = undefined; });
        }
        await this.privateRekey;
    }

    async confirm(operation, args, token, label, waiter) {
        if (!(token instanceof Uint8Array) || token.length !== 32 || !(args instanceof Map)) {
            throw Error("SteadKey 管理确认参数无效");
        }
        const identityToken = this.managementIdentityToken;
        if (!(identityToken instanceof Uint8Array) || identityToken.length !== 16) {
            throw Error(t("请先连接并解锁 SteadKey 管理会话", "Connect and unlock the SteadKey management session first"));
        }
        const approvedArgs = new Map(args);
        approvedArgs.set(99, token);
        const authorizedArgs = this.managementArguments(approvedArgs, identityToken);
        const challenge = await this.send(operation, authorizedArgs);
        return await waiter(challenge, label, { identityToken, managementToken: token }, async (id) => {
            if (this.managementIdentityToken !== identityToken || identityToken.length !== 16 ||
                !sameBytes(this.managementIdentityToken, identityToken)) {
                throw Error(t("SteadKey 管理会话已变化，请重新发起操作", "SteadKey management session changed. Please retry."));
            }
            return await this.send(SteadKeyOp.pin_confirm_continue, new Map([
                ["confirmationId", id], ["identityToken", identityToken], ["managementToken", token],
                ["approvedOperation", operation], ["approvedArgs", authorizedArgs],
            ]));
        });
    }

    async submitDeviceReset(operation, challenge, confirmationText, operationLabel, managementToken) {
        if (!(challenge instanceof Map) || ![1, 2, 3].includes(operation) || challenge.get(1) !== operation) {
            throw Error("SteadKey 清除挑战参数无效");
        }
        const token = challenge.get(2);
        const digits = challenge.get(3);
        if (!(token instanceof Uint8Array) || token.length !== 16) throw Error(t("SteadKey 清除挑战参数无效", "Invalid SteadKey reset challenge parameters"));
        if (!deviceResetConfirmationMatches(confirmationText, operationLabel, digits)) {
            throw Error(t("确认文字不匹配", "Confirmation text does not match"));
        }
        return await this.sendManagement(SteadKeyOp.device_reset_submit,
            fields([2, operation], [3, token], [4, digits], [99, managementToken]));
    }

    onFrame(frame) {
        const pending = this.pending;
        if (!pending || frame.byteLength < 9 || frame.getUint32(1) !== pending.id) return;
        const kind = frame.getUint8(0);
        if (kind === 4) {
            if (frame.byteLength === 10) {
                pending.keepAlive();
                if (frame.getUint8(9) === 2) this.onTouch?.();
            }
            return;
        }
        const total = frame.getUint16(5);
        const offset = frame.getUint16(7);
        const length = frame.byteLength - 9;
        if (kind !== 3 || !length || !total || total > STEADKEY_PRIVATE_MAX_RECORD_BYTES ||
            offset !== pending.offset || offset + length > total || (pending.data && pending.data.length !== total)) {
            pending.finish(undefined, Error("SteadKey 响应帧无效"));
            return;
        }
        pending.data ??= new Uint8Array(total);
        pending.data.set(new Uint8Array(frame.buffer, frame.byteOffset + 9, length), offset);
        pending.offset += length;
        if (pending.offset === total) {
            const record = pending.data;
            pending.data = undefined;
            pending.offset = 0;
            pending.accept(record);
        }
    }

    async sendPlain(operation, args) {
        if (![SteadKeyOp.device_hello, SteadKeyOp.handshake_begin, SteadKeyOp.handshake_finish].includes(operation)) {
            throw Error("只有握手操作可使用未加密的 SteadKey 私有通信");
        }
        const request = encode(new Map([
            ["version", STEADKEY_PRIVATE_VERSION], ["operation", operation], ["args", args],
        ]));
        const messageId = crypto.getRandomValues(new Uint32Array(1))[0] || 1;
        const records = await sealRecords(operation, request, messageId);
        const receiver = new PrivateResponse(operation, messageId);
        let body, response;
        try {
            body = await this.exchange(records[0], record => receiver.open(record));
            response = decode(body);
        } finally {
            request.fill(0);
            records[0].fill(0);
            body?.fill(0);
            receiver.clear();
        }
        if (!(response instanceof Map) || response.get("version") !== STEADKEY_PRIVATE_VERSION) {
            throw Error("SteadKey 返回了无效的私有通信握手响应");
        }
        const status = response.get("status");
        throwPrivateStatus(status, { stage: "handshake" });
        return response.get("result");
    }

    async sealPrivate(operation, value, requestId) {
        const session = this.privateSession;
        if (!session) throw Error("SteadKey 私有通信会话尚未建立");
        const messageId = Number(session.txSequence) + 1;
        const body = encode(new Map([["version", STEADKEY_PRIVATE_VERSION], ["requestId", requestId], ["args", value]]));
        try {
            return { messageId, records: await sealRecords(operation, body, messageId, session) };
        } finally {
            body.fill(0);
        }
    }

    openPrivate(body, requestId) {
        let envelope;
        try {
            envelope = decode(body);
        } catch (cause) {
            throw new SteadKeyError("SteadKey 私有通信响应无效", { kind: "protocol", domain: "management", cause });
        }
        let responseId;
        try {
            responseId = envelope instanceof Map ? BigInt(envelope.get("requestId") ?? 0) : 0n;
        } catch (cause) {
            throw new SteadKeyError("SteadKey 私有通信响应关联失败", { kind: "protocol", domain: "management", cause });
        }
        if (!(envelope instanceof Map) || envelope.get("version") !== STEADKEY_PRIVATE_VERSION || responseId !== requestId) {
            throw new SteadKeyError("SteadKey 私有通信响应关联失败", { kind: "protocol", domain: "management" });
        }
        const status = envelope.get("status");
        if (status === "ok" && envelope.has("errorContext")) {
            throw new SteadKeyError("SteadKey 成功响应包含了无效的错误上下文", { kind: "protocol", domain: "management" });
        }
        throwPrivateStatus(status, { errorContext: envelope.get("errorContext") });
        return envelope.get("result");
    }

    async writeFrame(frame) {
        for (let retry = 0; ; retry++) {
            try { return await this.writer.writeValueWithResponse(frame); }
            catch (error) {
                if (!this.connected || error.name !== "NetworkError" || retry >= 20) throw error;
                await new Promise(resolve => setTimeout(resolve, 100));
            }
        }
    }

    async writeRecord(id, data) {
        if (!data.length || data.length > STEADKEY_PRIVATE_MAX_RECORD_BYTES) throw Error("SteadKey 记录长度无效");
        for (let offset = 0; offset < data.length; offset += this.chunk) {
            const body = data.subarray(offset, offset + this.chunk);
            const frame = new Uint8Array(STEADKEY_PRIVATE_FRAME_HEADER_BYTES + body.length);
            const header = new DataView(frame.buffer);
            header.setUint8(0, 1);
            header.setUint32(1, id);
            header.setUint16(5, data.length);
            header.setUint16(7, offset);
            frame.set(body, STEADKEY_PRIVATE_FRAME_HEADER_BYTES);
            try {
                await this.writeFrame(frame, offset + body.length === data.length);
            } catch (error) {
                error.steadkeyMayHaveBeenDelivered = offset + body.length === data.length;
                throw error;
            } finally {
                frame.fill(0);
            }
        }
    }

    async exchange(data, receive) {
        if (this.pending || !this.connected) throw Error(t("SteadKey 忙碌或连接已断开", "SteadKey is busy or disconnected"));
        const id = crypto.getRandomValues(new Uint32Array(1))[0] || 1;
        let pending;
        const reply = new Promise((resolve, reject) => {
            let timer, records = 0, responseDeadline = Infinity, chain = Promise.resolve();
            const finish = (result, error) => {
                if (this.pending !== pending) return;
                this.pending = undefined;
                clearTimeout(timer);
                pending.data?.fill(0);
                if (error) reject(error);
                else resolve(result);
            };
            const keepAlive = () => {
                clearTimeout(timer);
                timer = setTimeout(() => {
                    const error = Error(t("SteadKey 响应超时", "SteadKey response timed out"));
                    error.name = "TimeoutError";
                    error.steadkeyReceivedRecords = records > 0;
                    finish(undefined, error);
                }, Math.min(records ? SteadKeyFragments.idleTimeoutMs : 38000, responseDeadline - performance.now()));
            };
            pending = { id, offset: 0, keepAlive, finish, accept: (record) => {
                records++;
                if (records === 1) responseDeadline = performance.now() + SteadKeyFragments.messageTimeoutMs;
                if (records > SteadKeyFragments.maxFragments) {
                    record.fill(0);
                    finish(undefined, Error("SteadKey 响应记录过多"));
                    return;
                }
                keepAlive();
                chain = chain.then(async () => {
                    try {
                        if (this.pending !== pending) return;
                        const result = await receive(record);
                        if (result !== undefined) {
                            if (this.pending === pending) finish(result);
                            else result.fill(0);
                        }
                    } catch (error) {
                        finish(undefined, error);
                    } finally {
                        record.fill(0);
                    }
                });
            } };
            this.pending = pending;
            keepAlive();
        });
        void reply.catch(() => {});
        let written = false;
        try {
            await this.writeRecord(id, data);
            written = true;
            return await reply;
        } catch (error) {
            if (written) error.steadkeyMayHaveBeenDelivered = true;
            pending.finish(undefined, error);
            throw error;
        }
    }

    send(operation, value = new Map(), ignoreMissing = false) {
        const prior = this.sendQueue ?? Promise.resolve();
        // A management or confirmation proof belongs to the private channel
        // on which it was obtained, not the channel available when this runs.
        const bound = value instanceof Map &&
            [97, 98, 99, "identityToken", "managementToken", "confirmationId"].some(key => value.has(key));
        const epoch = bound ? this.privateChannelEpoch ?? 0 : undefined;
        const current = prior.then(() => this.sendNow(operation, value, ignoreMissing, epoch));
        this.sendQueue = current.catch(() => {});
        return current;
    }

    async sendNow(operation, value = new Map(), ignoreMissing = false, boundEpoch) {
        if (typeof operation !== "string") throw Error("SteadKey 私有命令必须使用文本操作名");
        try {
            await this.ensurePrivateChannel();
        } catch (error) {
            throw classifyTransportFailure(error);
        }
        if (boundEpoch !== undefined && boundEpoch !== (this.privateChannelEpoch ?? 0)) {
            throw new SteadKeyError(t("管理会话已更新。请重新打开管理窗口并解锁。", "Management session was replaced. Reopen the management window and unlock."), {
                kind: "protocol", code: STEADKEY_STATUS_CODE.pinRequired, source: "client",
            });
        }
        const requestIdBytes = crypto.getRandomValues(new Uint8Array(8));
        let requestId = 0n;
        for (const byte of requestIdBytes) requestId = (requestId << 8n) | BigInt(byte);
        if (requestId === 0n) requestId = 1n;
        requestIdBytes.fill(0);
        let request, receiver;
        let response;
        const operationMayMutate = SteadKeyOperationContract[operation]?.outcomeMayBeUnknownOnTransportFailure === true;
        let possibleDelivery = false;
        try {
            request = await this.sealPrivate(operation, value, requestId);
            receiver = new PrivateResponse(operation, request.messageId, this.privateSession);
            const last = request.records.at(-1);
            for (const record of request.records.slice(0, -1)) {
                const id = crypto.getRandomValues(new Uint32Array(1))[0] || 1;
                await this.writeRecord(id, record);
            }
            try {
                response = await this.exchange(last, record => receiver.open(record));
            } catch (firstError) {
                possibleDelivery ||= firstError.steadkeyMayHaveBeenDelivered === true;
                if (firstError.name !== "TimeoutError" || firstError.steadkeyReceivedRecords ||
                    !this.connected) throw firstError;
                response = await this.exchange(last, record => receiver.open(record));
            }
            possibleDelivery = true;
            return this.openPrivate(response, requestId);
        } catch (error) {
            const failure = classifyTransportFailure(error, {
                outcomeUnknown: possibleDelivery && operationMayMutate && !error?.definitiveStatus,
            });
            if (ignoreMissing && failure.code === STEADKEY_STATUS_CODE.notFound) return null;
            if (this.privateSession && !failure.definitiveStatus) this.privateSession.needsRekey = true;
            throw failure;
        } finally {
            for (const record of request?.records ?? []) record.fill(0);
            response?.fill(0);
            receiver?.clear();
        }
    }
}

const zero = new Uint8Array(16);
const digest = async (value) => new Uint8Array(await crypto.subtle.digest("SHA-256", value));

async function agreement(board) {
    const peer = (await board.send(SteadKeyOp.pin_getagreement, new Map())).get(1);
    const local = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
    const publicKey = await crypto.subtle.importKey("raw", join(Uint8Array.of(4), peer.get(-2), peer.get(-3)),
        { name: "ECDH", namedCurve: "P-256" }, false, []);
    const secret = new Uint8Array(await crypto.subtle.deriveBits({ name: "ECDH", public: publicKey }, local.privateKey, 256));
    const raw = await digest(secret);
    secret.fill(0);
    const aes = await crypto.subtle.importKey("raw", raw, "AES-CBC", false, ["encrypt", "decrypt"]);
    const hmac = await crypto.subtle.importKey("raw", raw, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    raw.fill(0);
    const localKey = new Uint8Array(await crypto.subtle.exportKey("raw", local.publicKey));
    return { aes, hmac, cose: fields([1, 2], [3, -25], [-1, 1], [-2, localKey.slice(1, 33)], [-3, localKey.slice(33)]) };
}

async function encrypt(key, data, iv = zero) {
    return new Uint8Array(await crypto.subtle.encrypt({ name: "AES-CBC", iv }, key, data)).slice(0, data.length);
}

async function decryptToken(hmac, data, sessionId, identityToken) {
    if (!(data instanceof Uint8Array) || data.length !== 60 ||
        !(sessionId instanceof Uint8Array) || sessionId.length !== 16 ||
        !(identityToken instanceof Uint8Array) || identityToken.length !== 16) {
        throw Error(t("SteadKey返回了无效的管理令牌", "SteadKey returned an invalid management token"));
    }
    const label = bytes.encode("SteadKey management token wrap v1");
    const rawWrapKey = new Uint8Array(await crypto.subtle.sign("HMAC", hmac, label));
    try {
        const wrapKey = await crypto.subtle.importKey("raw", rawWrapKey, "AES-GCM", false, ["decrypt"]);
        const additionalData = join(label, sessionId, identityToken);
        return new Uint8Array(await crypto.subtle.decrypt(
            { name: "AES-GCM", iv: data.subarray(0, 12), additionalData, tagLength: 128 },
            wrapKey, data.subarray(12)));
    } finally {
        rawWrapKey.fill(0);
    }
}

export function pinBytes(pin) {
    const data = bytes.encode(pin);
    if (Array.from(pin).length < 4 || data.length > 63 || data.includes(0)) throw Error(t("PIN 至少 4 个字符，UTF-8 最多 63 字节", "PIN must be at least 4 characters and at most 63 UTF-8 bytes"));
    return data;
}

export async function unlock(board, pin, waiter) {
    const identityToken = board.managementIdentityToken;
    const pinEntry = board.pinEntry;
    if (!(identityToken instanceof Uint8Array) || identityToken.length !== 16 ||
        !(pinEntry instanceof Uint8Array) || pinEntry.length !== 16) {
        throw Error(t("请重新打开 PIN 输入界面", "Please reopen the PIN entry prompt"));
    }
    const { aes, hmac, cose } = await agreement(board);
    const input = pinBytes(pin);
    const hash = await digest(input);
    input.fill(0);
    const checkIdentity = () => {
        if (board.managementIdentityToken !== identityToken)
            throw Error(t("SteadKey 管理会话已变化，请重新登录", "SteadKey management session changed. Please sign in again."));
    };
    let encrypted, token;
    try {
        encrypted = await encrypt(aes, hash.subarray(0, 16));
        checkIdentity();
        if (board.pinEntry !== pinEntry) throw Error(t("PIN 输入请求已失效，请重新打开 PIN 输入界面", "PIN entry request expired. Please reopen the PIN prompt."));
        const challenge = await board.send(SteadKeyOp.pin_login, fields([1, 1], [2, 5], [3, cose],
            [6, encrypted], [97, identityToken], [98, pinEntry]));
        checkIdentity();
        if (board.pinEntry !== pinEntry) throw Error(t("PIN 输入请求已失效，请重新打开 PIN 输入界面", "PIN entry request expired. Please reopen the PIN prompt."));
        board.clearPinEntry();
        const result = await waiter(challenge, t("登录管理", "Sign in to management"), { identityToken },
            id => board.send(SteadKeyOp.pin_confirm_login, pinConfirmationArguments(14, id, identityToken)));
        checkIdentity();
        token = await decryptToken(hmac, result.get(2), board.privateSession?.sessionId, identityToken);
        const transport = new Uint8Array(await crypto.subtle.sign("HMAC", hmac, bytes.encode("SteadKey backup transport v1")));
        try {
            const backupKey = await crypto.subtle.importKey("raw", transport, "AES-GCM", false, ["encrypt"]);
            checkIdentity();
            board.backupTransportKey = backupKey;
            board.backupEntropySequence = 0;
            return token;
        } finally { transport.fill(0); }
    } catch (error) {
        token?.fill(0);
        if (board.managementIdentityToken === identityToken &&
            (board.pinEntry === pinEntry || board.pinEntry === undefined)) board.clearManagementIdentity();
        throw error;
    } finally {
        hash.fill(0);
        encrypted?.fill(0);
    }
}

export async function setPIN(board, pin) {
    const identityToken = board.managementIdentityToken;
    const pinEntry = board.pinEntry;
    if (!(identityToken instanceof Uint8Array) || identityToken.length !== 16 ||
        !(pinEntry instanceof Uint8Array) || pinEntry.length !== 16) {
        throw Error(t("请重新打开 PIN 输入界面", "Please reopen the PIN entry prompt"));
    }
    const { aes, hmac, cose } = await agreement(board);
    const input = pinBytes(pin);
    const padded = new Uint8Array(64);
    padded.set(input);
    input.fill(0);
    let encrypted, proof;
    try {
        encrypted = await encrypt(aes, padded);
        proof = new Uint8Array(await crypto.subtle.sign("HMAC", hmac, encrypted)).subarray(0, 16);
        if (board.managementIdentityToken !== identityToken || board.pinEntry !== pinEntry) {
            throw Error(t("PIN 输入请求已失效，请重新打开 PIN 输入界面", "PIN entry request expired. Please reopen the PIN prompt."));
        }
        await board.send(SteadKeyOp.pin_set, fields([1, 1], [2, 3], [3, cose], [4, proof],
            [5, encrypted], [97, identityToken], [98, pinEntry]));
    } finally {
        padded.fill(0);
        encrypted?.fill(0);
        // Clear the whole HMAC result, not only its transmitted prefix.
        if (proof) new Uint8Array(proof.buffer).fill(0);
    }
}

export async function isPINConfigured(board) {
    const response = await board.send(SteadKeyOp.ctap_forward, new Map([["request", Uint8Array.of(0x04)]]));
    if (!(response instanceof Uint8Array) || !response.length || response[0] !== 0) return undefined;
    const info = decode(response.subarray(1));
    const options = info instanceof Map ? info.get(4) : undefined;
    const clientPin = options instanceof Map ? options.get("clientPin") : undefined;
    return typeof clientPin === "boolean" ? clientPin : undefined;
}

export async function changePIN(board, token, oldPin, newPin, waiter) {
    const current = pinBytes(oldPin);
    const replacement = pinBytes(newPin);
    const { aes, hmac, cose } = await agreement(board);
    const hash = await digest(current);
    const padded = new Uint8Array(64);
    padded.set(replacement);
    current.fill(0);
    replacement.fill(0);
    try {
        const oldCipher = await encrypt(aes, hash.subarray(0, 16));
        const newCipher = await encrypt(aes, padded);
        const proof = new Uint8Array(await crypto.subtle.sign("HMAC", hmac, join(newCipher, oldCipher))).slice(0, 16);
        await board.confirm(SteadKeyOp.pin_change,
            fields([1, 1], [2, 4], [3, cose], [4, proof], [5, newCipher], [6, oldCipher], [99, token]),
            token, t("更改 PIN", "Change PIN"), waiter);
    } finally {
        hash.fill(0);
        padded.fill(0);
    }
}
