// Compact, zero-dependency, constant-time FIPS 203 ML-KEM-768 client module.
// Provides ephemeral key generation and decapsulation for SteadKey private
// handshake suite 2 (P-256 + ML-KEM-768 / HKDF-SHA-256 / AES-256-GCM).

const N = 256;
const K = 3;
const Q = 3329;
const QINV = -3327;
const MONT_SQ = 1353;
const INVNTT_F = 1441;
const POLY_BYTES = 384;
const POLY_VEC_BYTES = K * POLY_BYTES;
const COMP_U_BYTES = 320;
const COMP_V_BYTES = 128;

export const MLKEM768_PK_BYTES = 1184;
export const MLKEM768_SK_BYTES = 2400;
export const MLKEM768_CT_BYTES = 1088;
export const MLKEM768_SS_BYTES = 32;

const ZETAS = new Int16Array([
    -1044,  -758,  -359, -1517,  1493,  1422,   287,   202,  -171,   622,  1577,   182,   962, -1202, -1474,  1468,
      573, -1325,   264,   383,  -829,  1458, -1602,  -130,  -681,  1017,   732,   608, -1542,   411,  -205, -1571,
     1223,   652,  -552,  1015, -1293,  1491,  -282, -1544,   516,    -8,  -320,  -666, -1618, -1162,   126,  1469,
     -853,   -90,  -271,   830,   107, -1421,  -247,  -951,  -398,   961, -1508,  -725,   448, -1065,   677, -1275,
    -1103,   430,   555,   843, -1251,   871,  1550,   105,   422,   587,   177,  -235,  -291,  -460,  1574,  1653,
     -246,   778,  1159,  -147,  -777,  1483,  -602,  1119, -1590,   644,  -872,   349,   418,   329,  -156,   -75,
      817,  1097,   603,   610,  1322, -1285, -1465,   384, -1215,  -136,  1218, -1335,  -874,   220, -1187, -1659,
    -1185, -1530, -1278,   794, -1510,  -854,  -870,   478,  -108,  -308,   996,   991,   958, -1460,  1522,  1628,
]);

// ---------------- Compact Keccak-f[1600] (32-bit split lanes) ----------------

const RC_L = new Uint32Array([
    0x00000001, 0x00008082, 0x0000808a, 0x80008000, 0x0000808b, 0x80000001, 0x80008081, 0x00008009,
    0x0000008a, 0x00000088, 0x80008009, 0x8000000a, 0x8000808b, 0x0000008b, 0x00008089, 0x00008003,
    0x00008002, 0x00000080, 0x0000800a, 0x8000000a, 0x80008081, 0x00008080, 0x80000001, 0x80008008,
]);
const RC_H = new Uint32Array([
    0x00000000, 0x00000000, 0x80000000, 0x80000000, 0x00000000, 0x00000000, 0x80000000, 0x80000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x80000000, 0x80000000, 0x80000000,
    0x80000000, 0x80000000, 0x00000000, 0x80000000, 0x80000000, 0x80000000, 0x00000000, 0x80000000,
]);
const RHO = [1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44];
const PI = [10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1];

function keccakF1600(sL, sH) {
    const bcL = new Uint32Array(5);
    const bcH = new Uint32Array(5);
    for (let r = 0; r < 24; r++) {
        for (let i = 0; i < 5; i++) {
            bcL[i] = sL[i] ^ sL[i + 5] ^ sL[i + 10] ^ sL[i + 15] ^ sL[i + 20];
            bcH[i] = sH[i] ^ sH[i + 5] ^ sH[i + 10] ^ sH[i + 15] ^ sH[i + 20];
        }
        for (let i = 0; i < 5; i++) {
            const p = (i + 4) % 5;
            const n = (i + 1) % 5;
            const tL = bcL[p] ^ ((bcL[n] << 1) | (bcH[n] >>> 31));
            const tH = bcH[p] ^ ((bcH[n] << 1) | (bcL[n] >>> 31));
            for (let j = 0; j < 25; j += 5) { sL[j + i] ^= tL; sH[j + i] ^= tH; }
        }
        let tL = sL[1], tH = sH[1];
        for (let i = 0; i < 24; i++) {
            const j = PI[i], n = RHO[i];
            const bL = sL[j], bH = sH[j];
            if (n < 32) {
                sL[j] = (tL << n) | (tH >>> (32 - n));
                sH[j] = (tH << n) | (tL >>> (32 - n));
            } else {
                const m = n - 32;
                sL[j] = (tH << m) | (tL >>> (32 - m));
                sH[j] = (tL << m) | (tH >>> (32 - m));
            }
            tL = bL; tH = bH;
        }
        for (let j = 0; j < 25; j += 5) {
            for (let i = 0; i < 5; i++) { bcL[i] = sL[j + i]; bcH[i] = sH[j + i]; }
            for (let i = 0; i < 5; i++) {
                const i1 = (i + 1) % 5, i2 = (i + 2) % 5;
                sL[j + i] ^= (~bcL[i1]) & bcL[i2];
                sH[j + i] ^= (~bcH[i1]) & bcH[i2];
            }
        }
        sL[0] ^= RC_L[r];
        sH[0] ^= RC_H[r];
    }
}

class Keccak {
    constructor(rate) {
        this.sL = new Uint32Array(25);
        this.sH = new Uint32Array(25);
        this.rate = rate;
        this.pos = 0;
    }
    absorb(data) {
        for (let i = 0; i < data.length; i++) {
            const idx = this.pos++;
            const lane = idx >>> 3;
            const sh = (idx & 7) * 8;
            if (sh < 32) this.sL[lane] ^= data[i] << sh;
            else this.sH[lane] ^= data[i] << (sh - 32);
            if (this.pos === this.rate) {
                keccakF1600(this.sL, this.sH);
                this.pos = 0;
            }
        }
    }
    finalize(domain) {
        const idx = this.pos;
        const lane = idx >>> 3, sh = (idx & 7) * 8;
        if (sh < 32) this.sL[lane] ^= domain << sh;
        else this.sH[lane] ^= domain << (sh - 32);
        const end = this.rate - 1;
        const eLane = end >>> 3, eSh = (end & 7) * 8;
        if (eSh < 32) this.sL[eLane] ^= 0x80 << eSh;
        else this.sH[eLane] ^= 0x80 << (eSh - 32);
        keccakF1600(this.sL, this.sH);
        this.pos = 0;
    }
    squeeze(out) {
        for (let i = 0; i < out.length; i++) {
            if (this.pos === this.rate) {
                keccakF1600(this.sL, this.sH);
                this.pos = 0;
            }
            const idx = this.pos++;
            const lane = idx >>> 3, sh = (idx & 7) * 8;
            out[i] = (sh < 32 ? this.sL[lane] >>> sh : this.sH[lane] >>> (sh - 32)) & 0xff;
        }
        return out;
    }
    clear() {
        this.sL.fill(0);
        this.sH.fill(0);
        this.pos = 0;
    }
}

function sha3_256(a) {
    const k = new Keccak(136);
    k.absorb(a);
    k.finalize(0x06);
    const out = k.squeeze(new Uint8Array(32));
    k.clear();
    return out;
}

function sha3_512Pair(a, b) {
    const k = new Keccak(72);
    k.absorb(a);
    k.absorb(b);
    k.finalize(0x06);
    const out = k.squeeze(new Uint8Array(64));
    k.clear();
    return out;
}

function prfEta2(seed, nonce) {
    const k = new Keccak(136);
    k.absorb(seed);
    k.absorb(Uint8Array.of(nonce));
    k.finalize(0x1f);
    const out = k.squeeze(new Uint8Array(128));
    k.clear();
    return out;
}

function shake256J(z, ct) {
    const k = new Keccak(136);
    k.absorb(z);
    k.absorb(ct);
    k.finalize(0x1f);
    const out = k.squeeze(new Uint8Array(32));
    k.clear();
    return out;
}

// ---------------- Polynomial Arithmetic (FIPS 203, q = 3329) ----------------

const toI16 = (x) => (x << 16) >> 16;

function montgomeryReduce(a) {
    const t = toI16(Math.imul(toI16(a), QINV));
    return toI16((a - Math.imul(t, Q)) >> 16);
}

function barrettReduce(a) {
    const t = (Math.imul(20159, a) + (1 << 25)) >> 26;
    return toI16(a - Math.imul(t, Q));
}

const fqmul = (a, b) => montgomeryReduce(Math.imul(a, b));

function toCanonical(a) {
    let r = barrettReduce(a);
    r += (r >> 15) & Q;
    return r;
}

function polyAdd(r, a, b) { for (let i = 0; i < N; i++) r[i] = toI16(a[i] + b[i]); }
function polySub(r, a, b) { for (let i = 0; i < N; i++) r[i] = toI16(a[i] - b[i]); }
function polyToMont(p) { for (let i = 0; i < N; i++) p[i] = fqmul(p[i], MONT_SQ); }

function polyNTT(p) {
    let k = 1;
    for (let len = 128; len >= 2; len >>= 1) {
        for (let start = 0; start < N; start += len << 1) {
            const zeta = ZETAS[k++];
            for (let j = start; j < start + len; j++) {
                const t = fqmul(zeta, p[j + len]);
                p[j + len] = toI16(p[j] - t);
                p[j] = toI16(p[j] + t);
            }
        }
    }
    for (let i = 0; i < N; i++) p[i] = barrettReduce(p[i]);
}

function polyInvNTT(p) {
    let k = 127;
    for (let len = 2; len <= 128; len <<= 1) {
        for (let start = 0; start < N; start += len << 1) {
            const zeta = ZETAS[k--];
            for (let j = start; j < start + len; j++) {
                const t = p[j];
                p[j] = barrettReduce(toI16(t + p[j + len]));
                p[j + len] = fqmul(zeta, toI16(p[j + len] - t));
            }
        }
    }
    for (let i = 0; i < N; i++) p[i] = fqmul(p[i], INVNTT_F);
}

function polyBasemulAcc(acc, a, b, accumulate) {
    for (let i = 0; i < N / 4; i++) {
        const zeta = ZETAS[64 + i];
        const base = i * 4;
        const r0 = toI16(fqmul(fqmul(a[base + 1], b[base + 1]), zeta) + fqmul(a[base], b[base]));
        const r1 = toI16(fqmul(a[base], b[base + 1]) + fqmul(a[base + 1], b[base]));
        const r2 = toI16(fqmul(fqmul(a[base + 3], b[base + 3]), -zeta) + fqmul(a[base + 2], b[base + 2]));
        const r3 = toI16(fqmul(a[base + 2], b[base + 3]) + fqmul(a[base + 3], b[base + 2]));
        if (accumulate) {
            acc[base] = toI16(acc[base] + r0);
            acc[base + 1] = toI16(acc[base + 1] + r1);
            acc[base + 2] = toI16(acc[base + 2] + r2);
            acc[base + 3] = toI16(acc[base + 3] + r3);
        } else {
            acc[base] = r0;
            acc[base + 1] = r1;
            acc[base + 2] = r2;
            acc[base + 3] = r3;
        }
    }
}

const COMPRESS_M = 1290168n;
function compressD(a, d) {
    const u = BigInt(toCanonical(a));
    return Number((((u << BigInt(d)) + 1664n) * COMPRESS_M) >> 32n) & ((1 << d) - 1);
}

function sampleNTT(out, rho, x, y) {
    const k = new Keccak(168);
    k.absorb(rho);
    k.absorb(Uint8Array.of(x, y));
    k.finalize(0x1f);
    const buf = new Uint8Array(3);
    let ctr = 0;
    while (ctr < N) {
        k.squeeze(buf);
        const d1 = buf[0] | ((buf[1] & 0x0f) << 8);
        const d2 = (buf[1] >>> 4) | (buf[2] << 4);
        if (d1 < Q) out[ctr++] = d1;
        if (d2 < Q && ctr < N) out[ctr++] = d2;
    }
    k.clear();
}

function sampleCBD2(out, seed, nonce) {
    const buf = prfEta2(seed, nonce);
    for (let i = 0; i < N / 8; i++) {
        const t = (buf[4 * i] | (buf[4 * i + 1] << 8) | (buf[4 * i + 2] << 16) | (buf[4 * i + 3] << 24)) >>> 0;
        const d = ((t & 0x55555555) + ((t >>> 1) & 0x55555555)) >>> 0;
        for (let j = 0; j < 8; j++) {
            const a = (d >>> (4 * j)) & 3;
            const b = (d >>> (4 * j + 2)) & 3;
            out[8 * i + j] = a - b;
        }
    }
    buf.fill(0);
}

function polyToBytes12(out, offset, p) {
    for (let i = 0; i < N / 2; i++) {
        const t0 = toCanonical(p[2 * i]);
        const t1 = toCanonical(p[2 * i + 1]);
        out[offset + 3 * i] = t0 & 0xff;
        out[offset + 3 * i + 1] = ((t0 >>> 8) | (t1 << 4)) & 0xff;
        out[offset + 3 * i + 2] = (t1 >>> 4) & 0xff;
    }
}

function polyFromBytes12(out, input, offset, checkModulus) {
    for (let i = 0; i < N / 2; i++) {
        const t0 = input[offset + 3 * i] | ((input[offset + 3 * i + 1] & 0x0f) << 8);
        const t1 = (input[offset + 3 * i + 1] >>> 4) | (input[offset + 3 * i + 2] << 4);
        if (checkModulus && (t0 >= Q || t1 >= Q)) return false;
        out[2 * i] = t0;
        out[2 * i + 1] = t1;
    }
    return true;
}

function polyFromMsg(out, msg) {
    for (let i = 0; i < 32; i++) {
        for (let j = 0; j < 8; j++) {
            const mask = -((msg[i] >>> j) & 1);
            out[8 * i + j] = mask & ((Q + 1) >> 1);
        }
    }
}

function polyToMsg(out, p) {
    out.fill(0);
    for (let i = 0; i < N; i++) {
        out[i >>> 3] |= compressD(p[i], 1) << (i & 7);
    }
}

function polyCompress10(out, offset, p) {
    for (let i = 0; i < N / 4; i++) {
        const t0 = compressD(p[4 * i], 10);
        const t1 = compressD(p[4 * i + 1], 10);
        const t2 = compressD(p[4 * i + 2], 10);
        const t3 = compressD(p[4 * i + 3], 10);
        out[offset + 5 * i] = t0 & 0xff;
        out[offset + 5 * i + 1] = ((t0 >>> 8) | (t1 << 2)) & 0xff;
        out[offset + 5 * i + 2] = ((t1 >>> 6) | (t2 << 4)) & 0xff;
        out[offset + 5 * i + 3] = ((t2 >>> 4) | (t3 << 6)) & 0xff;
        out[offset + 5 * i + 4] = (t3 >>> 2) & 0xff;
    }
}

function polyDecompress10(out, input, offset) {
    for (let i = 0; i < N / 4; i++) {
        const t0 = input[offset + 5 * i] | ((input[offset + 5 * i + 1] & 0x03) << 8);
        const t1 = (input[offset + 5 * i + 1] >>> 2) | ((input[offset + 5 * i + 2] & 0x0f) << 6);
        const t2 = (input[offset + 5 * i + 2] >>> 4) | ((input[offset + 5 * i + 3] & 0x3f) << 4);
        const t3 = (input[offset + 5 * i + 3] >>> 6) | (input[offset + 5 * i + 4] << 2);
        out[4 * i] = (t0 * Q + 512) >>> 10;
        out[4 * i + 1] = (t1 * Q + 512) >>> 10;
        out[4 * i + 2] = (t2 * Q + 512) >>> 10;
        out[4 * i + 3] = (t3 * Q + 512) >>> 10;
    }
}

function polyCompress4(out, offset, p) {
    for (let i = 0; i < N / 2; i++) {
        const t0 = compressD(p[2 * i], 4);
        const t1 = compressD(p[2 * i + 1], 4);
        out[offset + i] = (t0 | (t1 << 4)) & 0xff;
    }
}

function polyDecompress4(out, input, offset) {
    for (let i = 0; i < N / 2; i++) {
        out[2 * i] = ((input[offset + i] & 0x0f) * Q + 8) >>> 4;
        out[2 * i + 1] = ((input[offset + i] >>> 4) * Q + 8) >>> 4;
    }
}

function kpkeEncrypt(ct, ek, msg, coins, checkEk) {
    const rho = ek.subarray(POLY_VEC_BYTES);
    const r = [new Int16Array(N), new Int16Array(N), new Int16Array(N)];
    const acc = new Int16Array(N);
    const a = new Int16Array(N);
    const tmp = new Int16Array(N);
    try {
        for (let i = 0; i < K; i++) {
            if (!polyFromBytes12(tmp, ek, i * POLY_BYTES, checkEk)) return false;
        }
        for (let i = 0; i < K; i++) {
            sampleCBD2(r[i], coins, i);
            polyNTT(r[i]);
        }
        for (let i = 0; i < K; i++) {
            for (let j = 0; j < K; j++) {
                sampleNTT(a, rho, i, j);
                polyBasemulAcc(acc, a, r[j], j !== 0);
            }
            polyInvNTT(acc);
            sampleCBD2(tmp, coins, K + i);
            polyAdd(acc, acc, tmp);
            polyCompress10(ct, i * COMP_U_BYTES, acc);
        }
        for (let j = 0; j < K; j++) {
            polyFromBytes12(a, ek, j * POLY_BYTES, false);
            polyBasemulAcc(acc, a, r[j], j !== 0);
        }
        polyInvNTT(acc);
        sampleCBD2(tmp, coins, 2 * K);
        polyAdd(acc, acc, tmp);
        polyFromMsg(tmp, msg);
        polyAdd(acc, acc, tmp);
        polyCompress4(ct, K * COMP_U_BYTES, acc);
        return true;
    } finally {
        for (const p of r) p.fill(0);
        acc.fill(0); a.fill(0); tmp.fill(0);
    }
}

export function mlkem768KeyGenDerand(d, z) {
    if (!(d instanceof Uint8Array) || d.length !== 32 || !(z instanceof Uint8Array) || z.length !== 32) {
        throw Error("ML-KEM-768 keygen seeds must be 32 bytes each");
    }
    const seed = sha3_512Pair(d, Uint8Array.of(K));
    const rho = seed.subarray(0, 32);
    const sigma = seed.subarray(32, 64);
    const ek = new Uint8Array(MLKEM768_PK_BYTES);
    const dk = new Uint8Array(MLKEM768_SK_BYTES);
    const s = [new Int16Array(N), new Int16Array(N), new Int16Array(N)];
    const acc = new Int16Array(N);
    const a = new Int16Array(N);
    const e = new Int16Array(N);
    try {
        for (let i = 0; i < K; i++) {
            sampleCBD2(s[i], sigma, i);
            polyNTT(s[i]);
            polyToBytes12(dk, i * POLY_BYTES, s[i]);
        }
        for (let i = 0; i < K; i++) {
            for (let j = 0; j < K; j++) {
                sampleNTT(a, rho, j, i);
                polyBasemulAcc(acc, a, s[j], j !== 0);
            }
            polyToMont(acc);
            sampleCBD2(e, sigma, K + i);
            polyNTT(e);
            polyAdd(acc, acc, e);
            polyToBytes12(ek, i * POLY_BYTES, acc);
        }
        ek.set(rho, POLY_VEC_BYTES);
        dk.set(ek, POLY_VEC_BYTES);
        dk.set(sha3_256(ek), POLY_VEC_BYTES + MLKEM768_PK_BYTES);
        dk.set(z, POLY_VEC_BYTES + MLKEM768_PK_BYTES + 32);
        return { publicKey: ek, secretKey: dk };
    } finally {
        seed.fill(0);
        for (const p of s) p.fill(0);
        acc.fill(0); a.fill(0); e.fill(0);
    }
}

export function mlkem768KeyGen() {
    const d = crypto.getRandomValues(new Uint8Array(32));
    const z = crypto.getRandomValues(new Uint8Array(32));
    try {
        return mlkem768KeyGenDerand(d, z);
    } finally {
        d.fill(0);
        z.fill(0);
    }
}

export function mlkem768EncapsDerand(ek, coins) {
    if (!(ek instanceof Uint8Array) || ek.length !== MLKEM768_PK_BYTES ||
        !(coins instanceof Uint8Array) || coins.length !== 32) {
        throw Error("Invalid ML-KEM-768 encapsulation input");
    }
    const ekHash = sha3_256(ek);
    const kr = sha3_512Pair(coins, ekHash);
    const ct = new Uint8Array(MLKEM768_CT_BYTES);
    try {
        if (!kpkeEncrypt(ct, ek, coins, kr.subarray(32), true)) {
            throw Error("Invalid ML-KEM-768 encapsulation key");
        }
        return { ciphertext: ct, sharedSecret: kr.slice(0, MLKEM768_SS_BYTES) };
    } finally {
        ekHash.fill(0);
        kr.fill(0);
    }
}

export function mlkem768Decaps(ct, dk) {
    if (!(ct instanceof Uint8Array) || ct.length !== MLKEM768_CT_BYTES ||
        !(dk instanceof Uint8Array) || dk.length !== MLKEM768_SK_BYTES) {
        throw Error("Invalid ML-KEM-768 decapsulation input");
    }
    const ek = dk.subarray(POLY_VEC_BYTES, POLY_VEC_BYTES + MLKEM768_PK_BYTES);
    const h = dk.subarray(POLY_VEC_BYTES + MLKEM768_PK_BYTES, POLY_VEC_BYTES + MLKEM768_PK_BYTES + 32);
    const z = dk.subarray(POLY_VEC_BYTES + MLKEM768_PK_BYTES + 32, MLKEM768_SK_BYTES);
    const s = new Int16Array(N);
    const u = new Int16Array(N);
    const acc = new Int16Array(N);
    const msg = new Uint8Array(32);
    const cCheck = new Uint8Array(MLKEM768_CT_BYTES);
    let kr, kbar;
    try {
        for (let i = 0; i < K; i++) {
            polyFromBytes12(s, dk, i * POLY_BYTES, false);
            polyDecompress10(u, ct, i * COMP_U_BYTES);
            polyNTT(u);
            polyBasemulAcc(acc, s, u, i !== 0);
        }
        polyInvNTT(acc);
        polyDecompress4(u, ct, K * COMP_U_BYTES);
        polySub(u, u, acc);
        polyToMsg(msg, u);
        kr = sha3_512Pair(msg, h);
        kbar = shake256J(z, ct);
        kpkeEncrypt(cCheck, ek, msg, kr.subarray(32), false);

        let diff = 0;
        for (let i = 0; i < MLKEM768_CT_BYTES; i++) diff |= ct[i] ^ cCheck[i];
        const mask = -(((diff | -diff) >>> 31) & 1) & 0xff;
        const ss = new Uint8Array(MLKEM768_SS_BYTES);
        for (let i = 0; i < MLKEM768_SS_BYTES; i++) {
            ss[i] = kr[i] ^ (mask & (kr[i] ^ kbar[i]));
        }
        return ss;
    } finally {
        s.fill(0); u.fill(0); acc.fill(0);
        msg.fill(0); cCheck.fill(0);
        kr?.fill(0); kbar?.fill(0);
    }
}
