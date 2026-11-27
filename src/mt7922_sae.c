/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * MT7922 OS/2 - WPA3-Personal SAE, ECC group 19 (see mt7922_sae.h).
 * (c) Sigurd Fastenrath - 2026
 *
 * Field arithmetic mod p with 8 x 32-bit limbs and Montgomery
 * multiplication (CIOS; for P-256 the constant -p^-1 mod 2^32 is 1).
 * 32 x 32 -> 64 bit products are built from 16-bit halves, so the code
 * needs no 64-bit type (Open Watcom C89 and host gcc -std=c89).
 * Points in Jacobian coordinates (a = -3 doubling, add-2007-bl).
 */
#include "mt7922_sae.h"
#include "mt7922_wpa.h"

typedef MT7922_SAE_BN BN;
typedef struct { BN x, y, z; } PT;              /* Jacobian, Montgomery form, z = 0: infinity */

static const BN kP = {{ 0xFFFFFFFFUL, 0xFFFFFFFFUL, 0xFFFFFFFFUL, 0x00000000UL,
                        0x00000000UL, 0x00000000UL, 0x00000001UL, 0xFFFFFFFFUL }};
static const BN kR = {{ 0xFC632551UL, 0xF3B9CAC2UL, 0xA7179E84UL, 0xBCE6FAADUL,
                        0xFFFFFFFFUL, 0xFFFFFFFFUL, 0x00000000UL, 0xFFFFFFFFUL }};
static const BN kB = {{ 0x27D2604BUL, 0x3BCE3C3EUL, 0xCC53B0F6UL, 0x651D06B0UL,
                        0x769886BCUL, 0xB3EBBD55UL, 0xAA3A93E7UL, 0x5AC635D8UL }};

static BN gR2, gOneM, gBM, gExpInv, gExpSqrt, gExpLeg;
static BN gZM, gC1M, gC2M;                       /* R0.9.9.4 SSWU: Z = -10, -b/a, b/(Z*a) */
static int gReady = 0;

/* ------------------------------------------------------------ integers */
static void Mul32(MT7922_FW_U32 a, MT7922_FW_U32 b, MT7922_FW_U32 *hi, MT7922_FW_U32 *lo)
{
    MT7922_FW_U32 al = a & 0xFFFFUL, ah = (a >> 16) & 0xFFFFUL;
    MT7922_FW_U32 bl = b & 0xFFFFUL, bh = (b >> 16) & 0xFFFFUL;
    MT7922_FW_U32 ll = al * bl, lh = al * bh, hl = ah * bl, hh = ah * bh;
    MT7922_FW_U32 mid = (ll >> 16) + (lh & 0xFFFFUL) + (hl & 0xFFFFUL);
    *lo = ((ll & 0xFFFFUL) | (mid << 16)) & 0xFFFFFFFFUL;
    *hi = (hh + (lh >> 16) + (hl >> 16) + (mid >> 16)) & 0xFFFFFFFFUL;
}

/* (hi, lo) = a * b + c + d; never overflows 64 bits */
static void MulAdd(MT7922_FW_U32 a, MT7922_FW_U32 b, MT7922_FW_U32 c, MT7922_FW_U32 d,
                   MT7922_FW_U32 *hi, MT7922_FW_U32 *lo)
{
    MT7922_FW_U32 h, l, t;
    Mul32(a, b, &h, &l);
    t = (l + c) & 0xFFFFFFFFUL; if (t < l) ++h; l = t;
    t = (l + d) & 0xFFFFFFFFUL; if (t < l) ++h; l = t;
    *hi = h & 0xFFFFFFFFUL; *lo = l;
}

static MT7922_FW_U32 BnAdd(BN *r, const BN *a, const BN *b)
{
    MT7922_FW_U32 c = 0, s, t;
    int i;
    for (i = 0; i < 8; ++i) {
        s = (a->w[i] + c) & 0xFFFFFFFFUL; c = (s < c) ? 1UL : 0UL;
        t = (s + b->w[i]) & 0xFFFFFFFFUL; if (t < s) c = 1UL;
        r->w[i] = t;
    }
    return c;
}

static MT7922_FW_U32 BnSub(BN *r, const BN *a, const BN *b)
{
    MT7922_FW_U32 br = 0, x, y;
    int i;
    for (i = 0; i < 8; ++i) {
        x = a->w[i]; y = (b->w[i] + br) & 0xFFFFFFFFUL;
        br = (y < br || x < y) ? 1UL : 0UL;
        r->w[i] = (x - y) & 0xFFFFFFFFUL;
    }
    return br;
}

static int BnCmp(const BN *a, const BN *b)
{
    int i;
    for (i = 7; i >= 0; --i)
        if (a->w[i] != b->w[i]) return (a->w[i] < b->w[i]) ? -1 : 1;
    return 0;
}

static int BnIsZero(const BN *a)
{
    int i;
    for (i = 0; i < 8; ++i) if (a->w[i] != 0UL) return 0;
    return 1;
}

static void BnSet(BN *a, MT7922_FW_U32 v)
{
    int i;
    for (i = 0; i < 8; ++i) a->w[i] = 0UL;
    a->w[0] = v;
}

static void BnShr(BN *a, int n)                  /* n < 32 */
{
    int i;
    for (i = 0; i < 8; ++i) {
        a->w[i] = (a->w[i] >> n) & 0xFFFFFFFFUL;
        if (i < 7) a->w[i] |= (a->w[i + 1] << (32 - n)) & 0xFFFFFFFFUL;
    }
}

static int BnBit(const BN *a, int bit) { return (int)((a->w[bit / 32] >> (bit % 32)) & 1UL); }

static void BnFromBytes(BN *a, const MT7922_FW_U8 b[32])
{
    int i;
    for (i = 0; i < 8; ++i)
        a->w[i] = ((MT7922_FW_U32)b[31 - 4 * i]) | ((MT7922_FW_U32)b[30 - 4 * i] << 8) |
                  ((MT7922_FW_U32)b[29 - 4 * i] << 16) | ((MT7922_FW_U32)b[28 - 4 * i] << 24);
}

static void BnToBytes(MT7922_FW_U8 b[32], const BN *a)
{
    int i;
    for (i = 0; i < 8; ++i) {
        b[31 - 4 * i] = (MT7922_FW_U8)a->w[i];
        b[30 - 4 * i] = (MT7922_FW_U8)(a->w[i] >> 8);
        b[29 - 4 * i] = (MT7922_FW_U8)(a->w[i] >> 16);
        b[28 - 4 * i] = (MT7922_FW_U8)(a->w[i] >> 24);
    }
}

/* --------------------------------------------------------- field mod p */
static void FAdd(BN *r, const BN *a, const BN *b)
{
    if (BnAdd(r, a, b) != 0UL || BnCmp(r, &kP) >= 0) (void)BnSub(r, r, &kP);
}

static void FSub(BN *r, const BN *a, const BN *b)
{
    if (BnSub(r, a, b) != 0UL) (void)BnAdd(r, r, &kP);
}

static void FMul(BN *r, const BN *a, const BN *b)  /* Montgomery: a * b / 2^256 mod p */
{
    MT7922_FW_U32 t[10], c, hi, lo, m;
    int i, j;
    BN out;
    for (i = 0; i < 10; ++i) t[i] = 0UL;
    for (i = 0; i < 8; ++i) {
        c = 0UL;
        for (j = 0; j < 8; ++j) { MulAdd(a->w[j], b->w[i], t[j], c, &hi, &lo); t[j] = lo; c = hi; }
        lo = (t[8] + c) & 0xFFFFFFFFUL; t[9] = (lo < c) ? 1UL : 0UL; t[8] = lo;
        m = t[0];                                  /* m = t0 * (-p^-1 mod 2^32) = t0 */
        MulAdd(m, kP.w[0], t[0], 0UL, &hi, &lo); c = hi;
        for (j = 1; j < 8; ++j) { MulAdd(m, kP.w[j], t[j], c, &hi, &lo); t[j - 1] = lo; c = hi; }
        lo = (t[8] + c) & 0xFFFFFFFFUL; t[7] = lo;
        t[8] = (t[9] + ((lo < c) ? 1UL : 0UL)) & 0xFFFFFFFFUL;
    }
    for (i = 0; i < 8; ++i) out.w[i] = t[i];
    if (t[8] != 0UL || BnCmp(&out, &kP) >= 0) (void)BnSub(&out, &out, &kP);
    *r = out;
}

static void FSqr(BN *r, const BN *a) { FMul(r, a, a); }

static void ToMont(BN *r, const BN *a) { FMul(r, a, &gR2); }

static void FromMont(BN *r, const BN *a)
{
    BN one;
    BnSet(&one, 1UL);
    FMul(r, a, &one);
}

static void FPow(BN *r, const BN *a, const BN *e)  /* a in Montgomery form, e plain */
{
    BN acc = gOneM;
    int i;
    for (i = 255; i >= 0; --i) {
        FSqr(&acc, &acc);
        if (BnBit(e, i)) FMul(&acc, &acc, a);
    }
    *r = acc;
}

static void Init(void)
{
    BN t;
    int i;
    if (gReady) return;
    BnSet(&gR2, 1UL);
    for (i = 0; i < 512; ++i) FAdd(&gR2, &gR2, &gR2);    /* 2^512 mod p */
    BnSet(&t, 1UL);
    ToMont(&gOneM, &t);
    ToMont(&gBM, &kB);
    BnSet(&t, 2UL);
    (void)BnSub(&gExpInv, &kP, &t);                     /* p - 2 */
    BnSet(&t, 1UL);
    (void)BnSub(&gExpLeg, &kP, &t); BnShr(&gExpLeg, 1); /* (p - 1) / 2 */
    (void)BnAdd(&gExpSqrt, &kP, &t); BnShr(&gExpSqrt, 2); /* (p + 1) / 4, p + 1 < 2^256 */
    {
        BN aM, inv;
        BnSet(&t, 10UL); (void)BnSub(&t, &kP, &t); ToMont(&gZM, &t);     /* Z = -10 */
        BnSet(&t, 3UL);  (void)BnSub(&t, &kP, &t); ToMont(&aM, &t);      /* a = -3 */
        FPow(&inv, &aM, &gExpInv);
        FMul(&gC1M, &gBM, &inv);
        FSub(&gC1M, &kP, &gC1M);                                         /* -b/a */
        FMul(&t, &gZM, &aM);
        FPow(&inv, &t, &gExpInv);
        FMul(&gC2M, &gBM, &inv);                                         /* b/(Z*a) */
    }
    gReady = 1;
}

/* y^2 = x^3 - 3x + b, all Montgomery */
static void CurveRhs(BN *r, const BN *x)
{
    BN t, x3;
    FSqr(&t, x);
    FMul(&t, &t, x);
    FAdd(&x3, x, x);
    FAdd(&x3, &x3, x);
    FSub(&t, &t, &x3);
    FAdd(r, &t, &gBM);
}

/* --------------------------------------------------------------- points */
static void PtDouble(PT *r, const PT *p)
{
    BN delta, gamma, beta, alpha, t1, t2, x3, y3, z3;
    if (BnIsZero(&p->z) || BnIsZero(&p->y)) { BnSet(&r->z, 0UL); r->x = gOneM; r->y = gOneM; return; }
    FSqr(&delta, &p->z);
    FSqr(&gamma, &p->y);
    FMul(&beta, &p->x, &gamma);
    FSub(&t1, &p->x, &delta);
    FAdd(&t2, &p->x, &delta);
    FMul(&alpha, &t1, &t2);
    FAdd(&t1, &alpha, &alpha);
    FAdd(&alpha, &t1, &alpha);                     /* 3 (x - d)(x + d) */
    FSqr(&x3, &alpha);
    FAdd(&t1, &beta, &beta);                       /* 2 beta */
    FAdd(&t1, &t1, &t1);                           /* 4 beta */
    FAdd(&t2, &t1, &t1);                           /* 8 beta */
    FSub(&x3, &x3, &t2);
    FAdd(&z3, &p->y, &p->z);
    FSqr(&z3, &z3);
    FSub(&z3, &z3, &gamma);
    FSub(&z3, &z3, &delta);
    FSub(&t1, &t1, &x3);
    FMul(&y3, &alpha, &t1);
    FSqr(&t2, &gamma);
    FAdd(&t2, &t2, &t2);
    FAdd(&t2, &t2, &t2);
    FAdd(&t2, &t2, &t2);                           /* 8 gamma^2 */
    FSub(&y3, &y3, &t2);
    r->x = x3; r->y = y3; r->z = z3;
}

static void PtAdd(PT *r, const PT *p, const PT *q)
{
    BN z1z1, z2z2, u1, u2, s1, s2, h, i, j, rr, v, x3, y3, z3, t;
    if (BnIsZero(&p->z)) { *r = *q; return; }
    if (BnIsZero(&q->z)) { *r = *p; return; }
    FSqr(&z1z1, &p->z);
    FSqr(&z2z2, &q->z);
    FMul(&u1, &p->x, &z2z2);
    FMul(&u2, &q->x, &z1z1);
    FMul(&s1, &p->y, &q->z); FMul(&s1, &s1, &z2z2);
    FMul(&s2, &q->y, &p->z); FMul(&s2, &s2, &z1z1);
    FSub(&h, &u2, &u1);
    FSub(&rr, &s2, &s1);
    if (BnIsZero(&h)) {
        if (BnIsZero(&rr)) { PtDouble(r, p); return; }
        BnSet(&r->z, 0UL); r->x = gOneM; r->y = gOneM;
        return;
    }
    FAdd(&i, &h, &h); FSqr(&i, &i);
    FMul(&j, &h, &i);
    FAdd(&rr, &rr, &rr);
    FMul(&v, &u1, &i);
    FSqr(&x3, &rr);
    FSub(&x3, &x3, &j);
    FSub(&x3, &x3, &v);
    FSub(&x3, &x3, &v);
    FSub(&t, &v, &x3);
    FMul(&y3, &rr, &t);
    FMul(&t, &s1, &j);
    FAdd(&t, &t, &t);
    FSub(&y3, &y3, &t);
    FAdd(&z3, &p->z, &q->z);
    FSqr(&z3, &z3);
    FSub(&z3, &z3, &z1z1);
    FSub(&z3, &z3, &z2z2);
    FMul(&z3, &z3, &h);
    r->x = x3; r->y = y3; r->z = z3;
}

static void PtMul(PT *r, const BN *k, const PT *p)   /* k plain, left to right */
{
    PT acc;
    int i;
    BnSet(&acc.z, 0UL); acc.x = gOneM; acc.y = gOneM;
    for (i = 255; i >= 0; --i) {
        PtDouble(&acc, &acc);
        if (BnBit(k, i)) PtAdd(&acc, &acc, p);
    }
    *r = acc;
}

/* affine coordinates, still Montgomery; -1 for infinity */
static int PtAffine(BN *x, BN *y, const PT *p)
{
    BN zi, zi2;
    if (BnIsZero(&p->z)) return -1;
    FPow(&zi, &p->z, &gExpInv);
    FSqr(&zi2, &zi);
    FMul(x, &p->x, &zi2);
    FMul(&zi2, &zi2, &zi);
    FMul(y, &p->y, &zi2);
    return 0;
}

static void PtFromAffine(PT *r, const BN *x, const BN *y)
{
    r->x = *x; r->y = *y; r->z = gOneM;
}

/* plain coordinates -> Montgomery point, checks x, y < p and the curve */
static int PtDecode(PT *r, const MT7922_FW_U8 xy[64])
{
    BN x, y, xm, ym, lhs, rhs;
    BnFromBytes(&x, xy);
    BnFromBytes(&y, xy + 32);
    if (BnCmp(&x, &kP) >= 0 || BnCmp(&y, &kP) >= 0) return -1;
    ToMont(&xm, &x);
    ToMont(&ym, &y);
    FSqr(&lhs, &ym);
    CurveRhs(&rhs, &xm);
    if (BnCmp(&lhs, &rhs) != 0) return -2;
    PtFromAffine(r, &xm, &ym);
    return 0;
}

static void PtEncode(MT7922_FW_U8 xy[64], const BN *xm, const BN *ym)
{
    BN t;
    FromMont(&t, xm); BnToBytes(xy, &t);
    FromMont(&t, ym); BnToBytes(xy + 32, &t);
}

/* ----------------------------------------------------------------- SAE */
static void Wipe(void *p, MT7922_FW_U32 n)
{
    volatile MT7922_FW_U8 *b = (volatile MT7922_FW_U8 *)p;
    while (n--) *b++ = 0;
}

void mt7922_sae_clear(MT7922_SAE *s)
{
    if (s != 0) Wipe(s, sizeof(*s));
}

int mt7922_sae_derive_pwe(MT7922_SAE *s, const MT7922_FW_U8 own[6], const MT7922_FW_U8 peer[6],
                          const MT7922_FW_U8 *password, MT7922_FW_U32 password_length)
{
    MT7922_FW_U8 key[12], seed[32], value[32], pbytes[32], ctr;
    const MT7922_FW_U8 *addr[2];
    MT7922_FW_U32 len[2], i;
    BN x, xm, rhs, leg, savedX, ym, y;
    int found = 0, cmp = 0, savedLsb = 0;
    if (s == 0 || own == 0 || peer == 0 || password == 0 ||
        password_length == 0UL || password_length > 255UL) return -1;
    Init();
    for (i = 0; i < 6UL && cmp == 0; ++i)
        if (own[i] != peer[i]) cmp = (own[i] > peer[i]) ? 1 : -1;
    for (i = 0; i < 6UL; ++i) {
        key[i] = (cmp > 0) ? own[i] : peer[i];      /* max(addr) || min(addr) */
        key[6 + i] = (cmp > 0) ? peer[i] : own[i];
    }
    BnToBytes(pbytes, &kP);
    BnSet(&savedX, 0UL);
    addr[0] = password; len[0] = password_length;
    addr[1] = &ctr; len[1] = 1UL;
    for (ctr = 1; ctr <= 40; ++ctr) {               /* always 40 rounds */
        mt7922_hmac_sha256_vec(key, 12UL, 2UL, addr, len, seed);
        mt7922_kdf_sha256(seed, 32UL, "SAE Hunting and Pecking", pbytes, 32UL, value, 256UL);
        BnFromBytes(&x, value);
        if (BnCmp(&x, &kP) >= 0) continue;
        ToMont(&xm, &x);
        CurveRhs(&rhs, &xm);
        FPow(&leg, &rhs, &gExpLeg);
        if (BnCmp(&leg, &gOneM) == 0 && !found) {
            savedX = xm;
            savedLsb = seed[31] & 1;
            s->pwe_rounds = ctr;
            found = 1;
        }
    }
    Wipe(seed, sizeof(seed)); Wipe(value, sizeof(value));
    if (!found) return -2;
    CurveRhs(&rhs, &savedX);
    FPow(&ym, &rhs, &gExpSqrt);
    FromMont(&y, &ym);
    if ((int)(y.w[0] & 1UL) != savedLsb) FSub(&ym, &kP, &ym);   /* p - y (Montgomery of -y) */
    s->pwe_x = savedX;
    s->pwe_y = ym;
    s->have_pwe = 1;
    s->h2e = 0;
    s->have_commit = s->have_keys = 0;
    return 0;
}

static int InOpenRange(const BN *v)              /* 1 < v < r */
{
    BN one;
    BnSet(&one, 1UL);
    return BnCmp(v, &one) > 0 && BnCmp(v, &kR) < 0;
}

static void ScalarAdd(BN *r, const BN *a, const BN *b)   /* (a + b) mod r, a, b < r */
{
    if (BnAdd(r, a, b) != 0UL || BnCmp(r, &kR) >= 0) (void)BnSub(r, r, &kR);
}

int mt7922_sae_make_commit(MT7922_SAE *s, const MT7922_FW_U8 rand[32], const MT7922_FW_U8 mask[32])
{
    BN sc, xm, ym;
    PT pwe, e;
    if (s == 0 || rand == 0 || mask == 0 || !s->have_pwe) return -1;
    BnFromBytes(&s->rand, rand);
    BnFromBytes(&s->mask, mask);
    if (!InOpenRange(&s->rand) || !InOpenRange(&s->mask)) return -2;
    ScalarAdd(&sc, &s->rand, &s->mask);
    if (!InOpenRange(&sc)) return -2;
    PtFromAffine(&pwe, &s->pwe_x, &s->pwe_y);
    PtMul(&e, &s->mask, &pwe);
    if (PtAffine(&xm, &ym, &e) != 0) return -2;
    FSub(&ym, &kP, &ym);                           /* -(mask * PWE) */
    if (BnCmp(&ym, &kP) == 0) BnSet(&ym, 0UL);
    BnToBytes(s->own_scalar, &sc);
    PtEncode(s->own_element, &xm, &ym);
    s->send_confirm = 0;
    s->have_commit = 1;
    s->have_keys = 0;
    return 0;
}

int mt7922_sae_build_commit(const MT7922_SAE *s, const MT7922_FW_U8 *token, MT7922_FW_U32 token_length,
                            MT7922_FW_U8 *out, MT7922_FW_U32 capacity, MT7922_FW_U32 *out_length)
{
    MT7922_FW_U32 n = 0, i;
    if (s == 0 || out == 0 || out_length == 0 || !s->have_commit) return -1;
    if (token == 0) token_length = 0UL;
    if (capacity < 6UL + MT7922_SAE_COMMIT_BYTES + token_length) return -1;
    out[n++] = MT7922_SAE_AUTH_ALG; out[n++] = 0;  /* algorithm 3 = SAE */
    out[n++] = 1; out[n++] = 0;                    /* transaction 1 = Commit */
    if (s->h2e) { out[n++] = MT7922_SAE_STATUS_H2E; out[n++] = 0; }   /* R0.9.9.4: 126 = H2E */
    else { out[n++] = 0; out[n++] = 0; }           /* status 0 (hunting-and-pecking) */
    out[n++] = MT7922_SAE_GROUP; out[n++] = 0;
    for (i = 0; i < token_length; ++i) out[n++] = token[i];
    for (i = 0; i < 32UL; ++i) out[n++] = s->own_scalar[i];
    for (i = 0; i < 64UL; ++i) out[n++] = s->own_element[i];
    *out_length = n;
    return 0;
}

int mt7922_sae_process_commit(MT7922_SAE *s, const MT7922_FW_U8 *data, MT7922_FW_U32 length)
{
    BN ps, own, ctx, kx, ky, kplain;
    PT pwe, pe, t;
    MT7922_FW_U8 k[32], keyseed[32], zero[32], ctxb[32], km[64];
    MT7922_FW_U32 i;
    if (s == 0 || data == 0 || !s->have_commit) return -1;
    if (length < MT7922_SAE_COMMIT_BYTES) return -2;
    if (data[0] != MT7922_SAE_GROUP || data[1] != 0U) return -3;
    BnFromBytes(&ps, data + 2);
    if (!InOpenRange(&ps)) return -4;
    if (PtDecode(&pe, data + 34) != 0) return -5;
    for (i = 0; i < 32UL && data[2 + i] == s->own_scalar[i]; ++i) ;
    if (i == 32UL) {
        for (i = 0; i < 64UL && data[34 + i] == s->own_element[i]; ++i) ;
        if (i == 64UL) return -6;                  /* reflected own commit */
    }
    PtFromAffine(&pwe, &s->pwe_x, &s->pwe_y);
    PtMul(&t, &ps, &pwe);
    PtAdd(&t, &t, &pe);
    PtMul(&t, &s->rand, &t);
    if (PtAffine(&kx, &ky, &t) != 0) return -7;
    FromMont(&kplain, &kx);
    BnToBytes(k, &kplain);
    for (i = 0; i < 32UL; ++i) zero[i] = 0;
    mt7922_hmac_sha256(zero, 32UL, k, 32UL, keyseed);
    BnFromBytes(&own, s->own_scalar);
    ScalarAdd(&ctx, &own, &ps);
    BnToBytes(ctxb, &ctx);
    mt7922_kdf_sha256(keyseed, 32UL, "SAE KCK and PMK", ctxb, 32UL, km, 512UL);
    for (i = 0; i < 32UL; ++i) { s->kck[i] = km[i]; s->pmk[i] = km[32 + i]; }
    for (i = 0; i < 16UL; ++i) s->pmkid[i] = ctxb[i];
    for (i = 0; i < 32UL; ++i) s->peer_scalar[i] = data[2 + i];
    for (i = 0; i < 64UL; ++i) s->peer_element[i] = data[34 + i];
    Wipe(k, sizeof(k)); Wipe(keyseed, sizeof(keyseed)); Wipe(km, sizeof(km));
    s->have_keys = 1;
    return 0;
}

static void ConfirmHash(const MT7922_SAE *s, MT7922_FW_U16 sc, int own_first, MT7922_FW_U8 out[32])
{
    MT7922_FW_U8 scb[2];
    const MT7922_FW_U8 *a[5];
    MT7922_FW_U32 l[5];
    scb[0] = (MT7922_FW_U8)sc; scb[1] = (MT7922_FW_U8)(sc >> 8);
    a[0] = scb; l[0] = 2UL;
    a[1] = own_first ? s->own_scalar : s->peer_scalar; l[1] = 32UL;
    a[2] = own_first ? s->own_element : s->peer_element; l[2] = 64UL;
    a[3] = own_first ? s->peer_scalar : s->own_scalar; l[3] = 32UL;
    a[4] = own_first ? s->peer_element : s->own_element; l[4] = 64UL;
    mt7922_hmac_sha256_vec(s->kck, 32UL, 5UL, a, l, out);
}

int mt7922_sae_build_confirm(MT7922_SAE *s, MT7922_FW_U8 *out, MT7922_FW_U32 capacity,
                             MT7922_FW_U32 *out_length)
{
    MT7922_FW_U8 c[32];
    MT7922_FW_U32 i;
    if (s == 0 || out == 0 || out_length == 0 || !s->have_keys ||
        capacity < 6UL + MT7922_SAE_CONFIRM_BYTES) return -1;
    if (s->send_confirm < 0xFFFFU) ++s->send_confirm;
    ConfirmHash(s, s->send_confirm, 1, c);
    out[0] = MT7922_SAE_AUTH_ALG; out[1] = 0;
    out[2] = 2; out[3] = 0;                        /* transaction 2 = Confirm */
    out[4] = 0; out[5] = 0;
    out[6] = (MT7922_FW_U8)s->send_confirm; out[7] = (MT7922_FW_U8)(s->send_confirm >> 8);
    for (i = 0; i < 32UL; ++i) out[8 + i] = c[i];
    *out_length = 6UL + MT7922_SAE_CONFIRM_BYTES;
    return 0;
}

int mt7922_sae_verify_confirm(const MT7922_SAE *s, const MT7922_FW_U8 *data, MT7922_FW_U32 length)
{
    MT7922_FW_U8 c[32], diff = 0;
    MT7922_FW_U32 i;
    if (s == 0 || data == 0 || !s->have_keys) return -1;
    if (length < MT7922_SAE_CONFIRM_BYTES) return -2;
    ConfirmHash(s, (MT7922_FW_U16)(data[0] | (data[1] << 8)), 0, c);
    for (i = 0; i < 32UL; ++i) diff |= (MT7922_FW_U8)(c[i] ^ data[2 + i]);
    return diff == 0 ? 0 : -3;
}

/* ------------------------------------------- R0.9.9.4: hash-to-element (H2E) */
/* IEEE 802.11-2020 12.4.4.2.3 and RFC 9380 6.6.2 (simplified SWU, Z = -10).
 * Checked against RFC 9380 (P256_XMD:SHA-256_SSWU_RO_ map outputs) and the
 * IEEE 802.11 H2E vector (SSID "byteme", identifier "psk4internet"). */
static void HkdfExpand48(const MT7922_FW_U8 prk[32], const char *info, MT7922_FW_U8 out[48])
{
    MT7922_FW_U8 t[32], c;
    const MT7922_FW_U8 *a[3];
    MT7922_FW_U32 l[3], n = 0, i;
    while (info[n] != 0) ++n;
    c = 1;
    a[0] = (const MT7922_FW_U8 *)info; l[0] = n;
    a[1] = &c; l[1] = 1UL;
    mt7922_hmac_sha256_vec(prk, 32UL, 2UL, a, l, t);          /* T(1) */
    for (i = 0; i < 32UL; ++i) out[i] = t[i];
    c = 2;
    a[0] = t; l[0] = 32UL;
    a[1] = (const MT7922_FW_U8 *)info; l[1] = n;
    a[2] = &c; l[2] = 1UL;
    mt7922_hmac_sha256_vec(prk, 32UL, 3UL, a, l, t);          /* T(2) */
    for (i = 0; i < 16UL; ++i) out[32 + i] = t[i];
}

/* 384-bit big-endian value mod p, result in Montgomery form; also the LSB of
 * the plain residue (needed for the y parity rule). */
static void Field48(BN *outM, int *lsb, const MT7922_FW_U8 v[48])
{
    MT7922_FW_U8 hi[32];
    BN h, lo, hr, sum;
    MT7922_FW_U32 i;
    for (i = 0; i < 16UL; ++i) hi[i] = 0;
    for (i = 0; i < 16UL; ++i) hi[16 + i] = v[i];
    BnFromBytes(&h, hi);                      /* < 2^128 < p */
    BnFromBytes(&lo, v + 16);
    if (BnCmp(&lo, &kP) >= 0) (void)BnSub(&lo, &lo, &kP);
    ToMont(&hr, &h);                          /* plain value h * 2^256 mod p */
    FAdd(&sum, &hr, &lo);                     /* plain residue of the 384-bit value */
    *lsb = (int)(sum.w[0] & 1UL);
    ToMont(outM, &sum);
}

static void Sswu(BN *xOut, BN *yOut, const BN *u, int uLsb)
{
    BN u2, zu2, tv, x1, x2, gx1, gx2, leg, x, y, yp;
    FSqr(&u2, u);
    FMul(&zu2, &gZM, &u2);
    FSqr(&tv, &zu2);
    FAdd(&tv, &tv, &zu2);                     /* Z^2 u^4 + Z u^2 */
    if (BnIsZero(&tv)) {
        x1 = gC2M;
    } else {
        FPow(&x1, &tv, &gExpInv);
        FAdd(&x1, &x1, &gOneM);
        FMul(&x1, &x1, &gC1M);                /* -b/a * (1 + 1/tv) */
    }
    CurveRhs(&gx1, &x1);
    FMul(&x2, &zu2, &x1);
    CurveRhs(&gx2, &x2);
    FPow(&leg, &gx1, &gExpLeg);
    if (BnIsZero(&gx1) || BnCmp(&leg, &gOneM) == 0) {
        x = x1; FPow(&y, &gx1, &gExpSqrt);
    } else {
        x = x2; FPow(&y, &gx2, &gExpSqrt);
    }
    FromMont(&yp, &y);
    if ((int)(yp.w[0] & 1UL) != uLsb) FSub(&y, &kP, &y);
    *xOut = x; *yOut = y;
}

int mt7922_sae_derive_pwe_h2e(MT7922_SAE *s, const MT7922_FW_U8 own[6], const MT7922_FW_U8 peer[6],
                              const MT7922_FW_U8 *ssid, MT7922_FW_U32 ssid_length,
                              const MT7922_FW_U8 *password, MT7922_FW_U32 password_length,
                              const MT7922_FW_U8 *identifier, MT7922_FW_U32 identifier_length)
{
    MT7922_FW_U8 seed[32], v[48], key[12], zero[32], hv[32];
    const MT7922_FW_U8 *a[2];
    MT7922_FW_U32 l[2], i;
    BN u, x1, y1, x2, y2, val, rm1, one, px, py;
    PT p1, p2, pt, pwe;
    int lsb, cmp = 0;
    if (s == 0 || own == 0 || peer == 0 || ssid == 0 || password == 0 ||
        ssid_length == 0UL || ssid_length > 32UL || password_length == 0UL ||
        password_length > 255UL || (identifier == 0 && identifier_length != 0UL)) return -1;
    Init();
    a[0] = password; l[0] = password_length;
    a[1] = identifier; l[1] = identifier_length;
    mt7922_hmac_sha256_vec(ssid, ssid_length, identifier_length ? 2UL : 1UL, a, l, seed);  /* HKDF-Extract */
    HkdfExpand48(seed, "SAE Hash to Element u1 P1", v);
    Field48(&u, &lsb, v);
    Sswu(&x1, &y1, &u, lsb);
    HkdfExpand48(seed, "SAE Hash to Element u2 P2", v);
    Field48(&u, &lsb, v);
    Sswu(&x2, &y2, &u, lsb);
    PtFromAffine(&p1, &x1, &y1);
    PtFromAffine(&p2, &x2, &y2);
    PtAdd(&pt, &p1, &p2);                                     /* PT */
    for (i = 0; i < 6UL && cmp == 0; ++i)
        if (own[i] != peer[i]) cmp = (own[i] > peer[i]) ? 1 : -1;
    for (i = 0; i < 6UL; ++i) {
        key[i] = (cmp > 0) ? own[i] : peer[i];
        key[6 + i] = (cmp > 0) ? peer[i] : own[i];
    }
    for (i = 0; i < 32UL; ++i) zero[i] = 0;
    mt7922_hmac_sha256(zero, 32UL, key, 12UL, hv);            /* val = H(0, max || min) */
    BnFromBytes(&val, hv);
    BnSet(&one, 1UL);
    (void)BnSub(&rm1, &kR, &one);
    if (BnCmp(&val, &rm1) >= 0) (void)BnSub(&val, &val, &rm1);  /* 2^256 < 2 (r - 1) */
    (void)BnAdd(&val, &val, &one);                            /* val mod (r-1) + 1 */
    PtMul(&pwe, &val, &pt);
    Wipe(seed, sizeof(seed)); Wipe(v, sizeof(v));
    if (PtAffine(&px, &py, &pwe) != 0) return -2;
    s->pwe_x = px;
    s->pwe_y = py;
    s->have_pwe = 1;
    s->h2e = 1;
    s->pwe_rounds = 0;
    s->have_commit = s->have_keys = 0;
    return 0;
}

void mt7922_sae_pwe_bytes(const MT7922_SAE *s, MT7922_FW_U8 xy[64])
{
    Init();
    PtEncode(xy, &s->pwe_x, &s->pwe_y);
}

/* ------------------------------------------- IEEE 802.11-2020 Annex J.10 */
int mt7922_sae_selftest(void)
{
    static const MT7922_FW_U8 own[6] = { 0x4d, 0x3f, 0x2f, 0xff, 0xe3, 0x87 };
    static const MT7922_FW_U8 peer[6] = { 0xa5, 0xd8, 0xaa, 0x95, 0x8e, 0x3c };
    static const MT7922_FW_U8 rnd[32] = {
        0x99,0x24,0x65,0xfd,0x3d,0xaa,0x3c,0x60,0xaa,0x65,0x65,0xb7,0xf6,0x2a,0x2a,0x7f,
        0x2e,0x12,0xdd,0x12,0xf1,0x98,0xfa,0xf4,0xfb,0xed,0x89,0xd7,0xff,0x1a,0xce,0x94 };
    static const MT7922_FW_U8 msk[32] = {
        0x95,0x07,0xa9,0x0f,0x77,0x7a,0x04,0x4d,0x6a,0x08,0x30,0xb9,0x1e,0xa3,0xd5,0xdd,
        0x70,0xbe,0xce,0x44,0xe1,0xac,0xff,0xb8,0x69,0x83,0xb5,0xe1,0xbf,0x9f,0xb3,0x22 };
    static const MT7922_FW_U8 localCommit[98] = {
        0x13,0x00,0x2e,0x2c,0x0f,0x0d,0xb5,0x24,0x40,0xad,0x14,0x6d,0x96,0x71,0x14,0xce,
        0x00,0x5c,0xe1,0xea,0xb0,0xaa,0x2c,0x2e,0x5c,0x28,0x71,0xb7,0x74,0xf6,0xc2,0x57,
        0x5c,0x65,0xd5,0xad,0x9e,0x00,0x82,0x97,0x07,0xaa,0x36,0xba,0x8b,0x85,0x97,0x38,
        0xfc,0x96,0x1d,0x08,0x24,0x35,0x05,0xf4,0x7c,0x03,0x53,0x76,0xd7,0xac,0x4b,0xc8,
        0xd7,0xb9,0x50,0x83,0xbf,0x43,0x82,0x7d,0x0f,0xc3,0x1e,0xd7,0x78,0xdd,0x36,0x71,
        0xfd,0x21,0xa4,0x6d,0x10,0x91,0xd6,0x4b,0x6f,0x9a,0x1e,0x12,0x72,0x62,0x13,0x25,
        0xdb,0xe1 };
    static const MT7922_FW_U8 peerCommit[98] = {
        0x13,0x00,0x59,0x1b,0x96,0xf3,0x39,0x7f,0xb9,0x45,0x10,0x08,0x48,0xe7,0xb5,0x50,
        0x54,0x3b,0x67,0x20,0xd8,0x83,0x37,0xee,0x93,0xfc,0x49,0xfd,0x6d,0xf7,0xe0,0x8b,
        0x52,0x23,0xe7,0x1b,0x9b,0xb0,0x48,0xd3,0x87,0x3f,0x20,0x55,0x69,0x53,0xa9,0x6c,
        0x91,0x53,0x6f,0xd8,0xee,0x6c,0xa9,0xb4,0xa6,0x8a,0x14,0x8b,0x05,0x6a,0x90,0x9b,
        0xe0,0x3e,0x83,0xae,0x20,0x8f,0x60,0xf8,0xef,0x55,0x37,0x85,0x80,0x74,0xdb,0x06,
        0x68,0x70,0x32,0x39,0x98,0x62,0x99,0x9b,0x51,0x1e,0x0a,0x15,0x52,0xa5,0xfe,0xa3,
        0x17,0xc2 };
    static const MT7922_FW_U8 kck[32] = {
        0x1e,0x73,0x3f,0x6d,0x9b,0xd5,0x32,0x56,0x28,0x73,0x04,0x33,0x88,0x31,0xb0,0x9a,
        0x39,0x40,0x6d,0x12,0x10,0x17,0x07,0x3a,0x5c,0x30,0xdb,0x36,0xf3,0x6c,0xb8,0x1a };
    static const MT7922_FW_U8 pmk[32] = {
        0x4e,0x4d,0xfa,0xb1,0xa2,0xdd,0x8a,0xc1,0xa9,0x17,0x90,0xf9,0x53,0xfa,0xaa,0x45,
        0x2a,0xe5,0xc6,0x87,0x3a,0xb7,0x5b,0x63,0x60,0x5b,0xa6,0x63,0xf8,0xa7,0xfe,0x59 };
    static const MT7922_FW_U8 pmkid[16] = {
        0x87,0x47,0xa6,0x00,0xee,0xa3,0xf9,0xf2,0x24,0x75,0xdf,0x58,0xca,0x1e,0x54,0x98 };
    static MT7922_SAE s;
    MT7922_FW_U8 body[110];
    MT7922_FW_U32 n, i;
    int rc = 0;
    mt7922_sae_clear(&s);
    if (mt7922_sae_derive_pwe(&s, own, peer, (const MT7922_FW_U8 *)"mekmitasdigoat", 14UL) != 0) rc = -1;
    else if (mt7922_sae_make_commit(&s, rnd, msk) != 0) rc = -2;
    else if (mt7922_sae_build_commit(&s, 0, 0UL, body, sizeof(body), &n) != 0 || n != 104UL) rc = -3;
    else {
        for (i = 0; i < 98UL; ++i) if (body[6 + i] != localCommit[i]) rc = -4;
        if (rc == 0 && mt7922_sae_process_commit(&s, peerCommit, 98UL) != 0) rc = -5;
        for (i = 0; rc == 0 && i < 32UL; ++i) if (s.kck[i] != kck[i] || s.pmk[i] != pmk[i]) rc = -6;
        for (i = 0; rc == 0 && i < 16UL; ++i) if (s.pmkid[i] != pmkid[i]) rc = -7;
    }
    if (rc == 0) {                     /* R0.9.9.4: H2E vector (IEEE 802.11, via hostapd tests) */
        static const MT7922_FW_U8 a1[6] = { 0x00, 0x09, 0x5b, 0x66, 0xec, 0x1e };
        static const MT7922_FW_U8 a2[6] = { 0x00, 0x0b, 0x6b, 0xd9, 0x02, 0x46 };
        static const MT7922_FW_U8 pweX[32] = {
            0xc9,0x30,0x49,0xb9,0xe6,0x40,0x00,0xf8,0x48,0x20,0x16,0x49,0xe9,0x99,0xf2,0xb5,
            0xc2,0x2d,0xea,0x69,0xb5,0x63,0x2c,0x9d,0xf4,0xd6,0x33,0xb8,0xaa,0x1f,0x6c,0x1e };
        static const MT7922_FW_U8 pweY[32] = {
            0x73,0x63,0x4e,0x94,0xb5,0x3d,0x82,0xe7,0x38,0x3a,0x8d,0x25,0x81,0x99,0xd9,0xdc,
            0x1a,0x5e,0xe8,0x26,0x9d,0x06,0x03,0x82,0xcc,0xbf,0x33,0xe6,0x14,0xff,0x59,0xa0 };
        MT7922_FW_U8 xy[64];
        if (mt7922_sae_derive_pwe_h2e(&s, a1, a2, (const MT7922_FW_U8 *)"byteme", 6UL,
                                      (const MT7922_FW_U8 *)"mekmitasdigoat", 14UL,
                                      (const MT7922_FW_U8 *)"psk4internet", 12UL) != 0) rc = -8;
        else {
            PtEncode(xy, &s.pwe_x, &s.pwe_y);
            for (i = 0; i < 32UL; ++i) if (xy[i] != pweX[i] || xy[32 + i] != pweY[i]) rc = -9;
        }
    }
    mt7922_sae_clear(&s);
    return rc;
}
