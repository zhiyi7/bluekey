#include "common/piv_certificate.h"
#include "common/card_identity.h"
#include "common/card_key.h"
#include "common/es256_der.h"
#include <string.h>

/* Minimal DER builder for Yubico PIV attestation X.509v3 certificates. */
typedef struct { uint8_t *buf; size_t len, cap; bool bad; } der_buf;

static void der_put_bytes(der_buf *d, const void *src, size_t n)
{
    if (d->bad || n > d->cap - d->len) { d->bad = true; return; }
    if (n) memmove(d->buf + d->len, src, n);
    d->len += n;
}

static void der_put_len(der_buf *d, size_t n)
{
    if (n < 128) {
        const uint8_t b = (uint8_t)n;
        der_put_bytes(d, &b, 1);
    } else if (n < 256) {
        const uint8_t b[2] = {0x81, (uint8_t)n};
        der_put_bytes(d, b, 2);
    } else {
        const uint8_t b[3] = {0x82, (uint8_t)(n >> 8), (uint8_t)n};
        der_put_bytes(d, b, 3);
    }
}

static void der_tlv(der_buf *d, uint8_t tag, const void *val, size_t len)
{
    der_put_bytes(d, &tag, 1);
    der_put_len(d, len);
    der_put_bytes(d, val, len);
}

static void der_uint32(der_buf *d, uint32_t value)
{
    uint8_t raw[5] = {0, (uint8_t)(value >> 24), (uint8_t)(value >> 16), (uint8_t)(value >> 8), (uint8_t)value};
    size_t start = 1;
    while (start < 4 && raw[start] == 0) ++start;
    if (raw[start] & 0x80u) --start;
    der_tlv(d, 0x02, raw + start, 5 - start);
}

static void der_cn(der_buf *d, const char *cn)
{
    uint8_t attr[64], rdn[72];
    der_buf a = {attr, 0, sizeof(attr), false}, r = {rdn, 0, sizeof(rdn), false};
    static const uint8_t oid_cn[] = {0x55, 0x04, 0x03};
    der_tlv(&a, 0x06, oid_cn, sizeof(oid_cn));
    der_tlv(&a, 0x0c, cn, strlen(cn));
    der_tlv(&r, 0x30, a.buf, a.len);
    uint8_t name[80];
    der_buf n = {name, 0, sizeof(name), false};
    der_tlv(&n, 0x31, r.buf, r.len);
    if (a.bad || r.bad || n.bad) { d->bad = true; return; }
    der_tlv(d, 0x30, n.buf, n.len);
}

static void der_spki(der_buf *d, uint8_t alg, const uint8_t *pub, size_t pub_len)
{
    static const uint8_t alg_p256[] = {0x06, 7, 0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1,
                                       0x06, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7};
    static const uint8_t alg_ed25519[] = {0x06, 3, 0x2b, 0x65, 0x70};
    static const uint8_t alg_x25519[] = {0x06, 3, 0x2b, 0x65, 0x6e};
    static const uint8_t alg_p384[] = {6, 7, 0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1,
                                       6, 5, 0x2b, 0x81, 4, 0, 0x22};
    static const uint8_t alg_rsa[] = {6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 1, 5, 0};
    uint8_t inner[560], bitstr[528];
    der_buf b = {inner, 0, sizeof(inner), false};
    if (alg == STEADKEY_PIV_ED25519) der_tlv(&b, 0x30, alg_ed25519, sizeof(alg_ed25519));
    else if (alg == STEADKEY_PIV_X25519) der_tlv(&b, 0x30, alg_x25519, sizeof(alg_x25519));
    else if (alg == STEADKEY_PIV_P384) der_tlv(&b, 0x30, alg_p384, sizeof(alg_p384));
    else if (piv_rsa_bytes(alg)) {
        if (pub_len != piv_rsa_bytes(alg)) { d->bad = true; return; }
        der_tlv(&b, 0x30, alg_rsa, sizeof(alg_rsa));
        der_buf rsa = {bitstr + 1, 0, sizeof(bitstr) - 1, false};
        const uint8_t prefix[] = {0x30, 0x82, (pub_len + 10) >> 8, (uint8_t)(pub_len + 10),
                                  2, 0x82, (pub_len + 1) >> 8, (uint8_t)(pub_len + 1), 0};
        der_put_bytes(&rsa, prefix, sizeof(prefix));
        der_put_bytes(&rsa, pub, pub_len);
        der_uint32(&rsa, 65537);
        if (rsa.bad) { d->bad = true; return; }
        pub = rsa.buf;
        pub_len = rsa.len;
    }
    else der_tlv(&b, 0x30, alg_p256, sizeof(alg_p256));
    if (pub_len > sizeof(bitstr) - 1) { d->bad = true; return; }
    bitstr[0] = 0;
    memmove(bitstr + 1, pub, pub_len);
    der_tlv(&b, 0x03, bitstr, (size_t)pub_len + 1);
    if (b.bad) { d->bad = true; return; }
    der_tlv(d, 0x30, b.buf, b.len);
}

static void der_ext(der_buf *d, const uint8_t oid_last, const uint8_t *val, size_t val_len)
{
    uint8_t oid[9] = {0x2b, 6, 1, 4, 1, 0x82, 0xc4, 0x0a, 3};
    uint8_t oid_full[10];
    memcpy(oid_full, oid, sizeof(oid));
    oid_full[9] = oid_last;
    uint8_t seq[48];
    der_buf s = {seq, 0, sizeof(seq), false};
    der_tlv(&s, 0x06, oid_full, sizeof(oid_full));
    der_tlv(&s, 0x04, val, val_len);
    if (s.bad) { d->bad = true; return; }
    der_tlv(d, 0x30, s.buf, s.len);
}

steadkey_result piv_certificate_encode(uint8_t signer_alg, piv_certificate_sign sign, const void *context,
    bool self_signed, uint8_t target_slot, uint8_t target_alg, const uint8_t *target_pub, size_t target_pub_len,
    uint8_t pin_pol, uint8_t touch_pol, uint32_t serial_num, const uint8_t serial[16],
    uint8_t *out, size_t capacity, size_t *out_len)
{
    static const uint8_t sig_p256[] = {0x06, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 2};
    static const uint8_t sig_ed25519[] = {0x06, 3, 0x2b, 0x65, 0x70};
    static const uint8_t sig_rsa[] = {6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 11, 5, 0};
    const size_t rsa = piv_rsa_bytes(signer_alg);
    const bool ed = signer_alg == STEADKEY_PIV_ED25519;
    const uint8_t *sig_oid = rsa ? sig_rsa : ed ? sig_ed25519 : sig_p256;
    const size_t oid_len = rsa ? sizeof(sig_rsa) : ed ? sizeof(sig_ed25519) : sizeof(sig_p256);
    if (!rsa && !ed && signer_alg != STEADKEY_PIV_P256 && signer_alg != STEADKEY_PIV_P384)
        return STEADKEY_ERR_INVALID_ARGUMENT;
    uint8_t tbs_inner[896], tbs[900];
    der_buf t = {tbs_inner, 0, sizeof(tbs_inner), false};
    static const uint8_t v3[] = {0x02, 1, 2};
    der_tlv(&t, 0xa0, v3, sizeof(v3));
    der_tlv(&t, 0x02, serial, 16);
    der_tlv(&t, 0x30, sig_oid, oid_len);
    der_cn(&t, "SteadKey PIV Attestation");
    static const uint8_t validity[] = {
        0x17, 13, '2','0','0','1','0','1','0','0','0','0','0','0','Z',
        0x18, 15, '2','0','9','9','1','2','3','1','2','3','5','9','5','9','Z',
    };
    der_tlv(&t, 0x30, validity, sizeof(validity));
    if (self_signed) {
        der_cn(&t, "SteadKey PIV Attestation");
    } else {
        static const char hex[] = "0123456789ABCDEF";
        char subj[] = "SteadKey PIV Slot XX";
        subj[18] = hex[target_slot >> 4];
        subj[19] = hex[target_slot & 15];
        der_cn(&t, subj);
    }
    der_spki(&t, target_alg, target_pub, target_pub_len);
    if (self_signed) {
        /* Critical basicConstraints CA:TRUE and keyUsage keyCertSign for the local issuer. */
        static const uint8_t ca[] = {
            0x30, 0x21,
            0x30, 15, 6, 3, 0x55, 0x1d, 0x13, 1, 1, 0xff, 4, 5, 0x30, 3, 1, 1, 0xff,
            0x30, 14, 6, 3, 0x55, 0x1d, 0x0f, 1, 1, 0xff, 4, 4, 3, 2, 2, 0x04,
        };
        der_tlv(&t, 0xa3, ca, sizeof(ca));
    } else {
        uint8_t exts[128], exts_seq[140];
        der_buf e = {exts, 0, sizeof(exts), false}, es = {exts_seq, 0, sizeof(exts_seq), false};
        static const uint8_t fw[3] = {STEADKEY_CARD_VERSION_BYTES};
        der_ext(&e, 3, fw, sizeof(fw));
        uint8_t ser_der[8];
        der_buf sd = {ser_der, 0, sizeof(ser_der), false};
        der_uint32(&sd, serial_num);
        der_ext(&e, 7, sd.buf, sd.len);
        const uint8_t pol[2] = {pin_pol, touch_pol};
        der_ext(&e, 8, pol, sizeof(pol));
        const uint8_t ff[1] = {STEADKEY_CARD_FORM_FACTOR};
        der_ext(&e, 9, ff, sizeof(ff));
        der_tlv(&es, 0x30, e.buf, e.len);
        if (e.bad || sd.bad || es.bad) return STEADKEY_ERR_BUFFER_TOO_SMALL;
        der_tlv(&t, 0xa3, es.buf, es.len);
    }
    if (t.bad) return STEADKEY_ERR_BUFFER_TOO_SMALL;
    der_buf tb = {tbs, 0, sizeof(tbs), false};
    der_tlv(&tb, 0x30, t.buf, t.len);
    if (tb.bad) return STEADKEY_ERR_BUFFER_TOO_SMALL;

    uint8_t raw[512], sig_bytes[513];
    const steadkey_result rc = sign(context, tb.buf, tb.len, raw);
    if (rc != STEADKEY_OK) return rc;
    size_t sig_len;
    if (rsa || ed) {
        sig_len = rsa ? rsa : 64;
        memcpy(sig_bytes + 1, raw, sig_len);
    } else {
        sig_len = steadkey_ecdsa_encode_der(sig_bytes + 1, raw, signer_alg == STEADKEY_PIV_P384 ? 48 : 32);
    }
    sig_bytes[0] = 0;

    uint8_t cert_inner[1440];
    der_buf ci = {cert_inner, 0, sizeof(cert_inner), false};
    der_put_bytes(&ci, tb.buf, tb.len);
    der_tlv(&ci, 0x30, sig_oid, oid_len);
    der_tlv(&ci, 0x03, sig_bytes, sig_len + 1);
    if (ci.bad) return STEADKEY_ERR_BUFFER_TOO_SMALL;
    der_buf final_out = {out, 0, capacity, false};
    der_tlv(&final_out, 0x30, ci.buf, ci.len);
    if (final_out.bad) return STEADKEY_ERR_BUFFER_TOO_SMALL;
    *out_len = final_out.len;
    return STEADKEY_OK;
}

steadkey_result piv_certificate_object(const uint8_t *der, size_t length,
    uint8_t *out, size_t capacity, size_t *written)
{
    uint8_t contents[528];
    der_buf inner = {contents, 0, sizeof(contents), false}, wrap = {out, 0, capacity, false};
    const uint8_t zero = 0;
    der_tlv(&inner, 0x70, der, length);
    der_tlv(&inner, 0x71, &zero, 1);
    der_tlv(&inner, 0xfe, NULL, 0);
    if (inner.bad) return STEADKEY_ERR_BUFFER_TOO_SMALL;
    der_tlv(&wrap, 0x53, inner.buf, inner.len);
    if (wrap.bad) return STEADKEY_ERR_BUFFER_TOO_SMALL;
    *written = wrap.len;
    return STEADKEY_OK;
}
