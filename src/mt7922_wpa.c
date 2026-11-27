/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * MT7922 OS/2 - WPA2-Personal supplicant primitives (see mt7922_wpa.h).
 * (c) Sigurd Fastenrath - 2026
 */
#include "mt7922_wpa.h"

/* ---------------------------------------------------------------- SHA-1 */
typedef struct {
    MT7922_FW_U32 h[5];
    MT7922_FW_U32 count_lo;
    MT7922_FW_U32 count_hi;
    MT7922_FW_U8 buf[64];
    MT7922_FW_U32 used;
} SHA1_CTX;

#define ROL32(x, n) ((((x) << (n)) | ((x) >> (32 - (n)))) & 0xFFFFFFFFUL)

static void Sha1Block(SHA1_CTX *c, const MT7922_FW_U8 *p)
{
    MT7922_FW_U32 w[80], a, b, d, e, f, k, t, cc;
    int i;
    for (i = 0; i < 16; ++i)
        w[i] = ((MT7922_FW_U32)p[4 * i] << 24) | ((MT7922_FW_U32)p[4 * i + 1] << 16) |
               ((MT7922_FW_U32)p[4 * i + 2] << 8) | (MT7922_FW_U32)p[4 * i + 3];
    for (i = 16; i < 80; ++i) w[i] = ROL32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    a = c->h[0]; b = c->h[1]; cc = c->h[2]; d = c->h[3]; e = c->h[4];
    for (i = 0; i < 80; ++i) {
        if (i < 20) { f = (b & cc) | ((~b) & d); k = 0x5A827999UL; }
        else if (i < 40) { f = b ^ cc ^ d; k = 0x6ED9EBA1UL; }
        else if (i < 60) { f = (b & cc) | (b & d) | (cc & d); k = 0x8F1BBCDCUL; }
        else { f = b ^ cc ^ d; k = 0xCA62C1D6UL; }
        t = (ROL32(a, 5) + (f & 0xFFFFFFFFUL) + e + k + w[i]) & 0xFFFFFFFFUL;
        e = d; d = cc; cc = ROL32(b, 30); b = a; a = t;
    }
    c->h[0] = (c->h[0] + a) & 0xFFFFFFFFUL;
    c->h[1] = (c->h[1] + b) & 0xFFFFFFFFUL;
    c->h[2] = (c->h[2] + cc) & 0xFFFFFFFFUL;
    c->h[3] = (c->h[3] + d) & 0xFFFFFFFFUL;
    c->h[4] = (c->h[4] + e) & 0xFFFFFFFFUL;
}

static void Sha1Init(SHA1_CTX *c)
{
    c->h[0] = 0x67452301UL; c->h[1] = 0xEFCDAB89UL; c->h[2] = 0x98BADCFEUL;
    c->h[3] = 0x10325476UL; c->h[4] = 0xC3D2E1F0UL;
    c->count_lo = c->count_hi = 0; c->used = 0;
}

static void Sha1Update(SHA1_CTX *c, const MT7922_FW_U8 *p, MT7922_FW_U32 n)
{
    MT7922_FW_U32 i;
    for (i = 0; i < n; ++i) {
        c->buf[c->used++] = p[i];
        c->count_lo = (c->count_lo + 8UL) & 0xFFFFFFFFUL;
        if (c->count_lo < 8UL) ++c->count_hi;
        if (c->used == 64UL) { Sha1Block(c, c->buf); c->used = 0; }
    }
}

static void Sha1Final(SHA1_CTX *c, MT7922_FW_U8 out[20])
{
    MT7922_FW_U8 len[8];
    MT7922_FW_U8 pad = 0x80U, zero = 0U;
    int i;
    for (i = 0; i < 4; ++i) {
        len[i] = (MT7922_FW_U8)(c->count_hi >> (24 - 8 * i));
        len[4 + i] = (MT7922_FW_U8)(c->count_lo >> (24 - 8 * i));
    }
    {
        MT7922_FW_U32 lo = c->count_lo, hi = c->count_hi;
        Sha1Update(c, &pad, 1);
        while (c->used != 56UL) Sha1Update(c, &zero, 1);
        c->count_lo = lo; c->count_hi = hi;
    }
    for (i = 0; i < 8; ++i) { c->buf[c->used++] = len[i]; }
    Sha1Block(c, c->buf);
    for (i = 0; i < 5; ++i) {
        out[4 * i] = (MT7922_FW_U8)(c->h[i] >> 24);
        out[4 * i + 1] = (MT7922_FW_U8)(c->h[i] >> 16);
        out[4 * i + 2] = (MT7922_FW_U8)(c->h[i] >> 8);
        out[4 * i + 3] = (MT7922_FW_U8)c->h[i];
    }
}

void mt7922_sha1(const MT7922_FW_U8 *data, MT7922_FW_U32 length, MT7922_FW_U8 out[20])
{
    SHA1_CTX c;
    Sha1Init(&c);
    Sha1Update(&c, data, length);
    Sha1Final(&c, out);
}

void mt7922_hmac_sha1_vec(const MT7922_FW_U8 *key, MT7922_FW_U32 key_length,
                          MT7922_FW_U32 count, const MT7922_FW_U8 *const *addr,
                          const MT7922_FW_U32 *lengths, MT7922_FW_U8 out[20])
{
    MT7922_FW_U8 k[64], pad[64], inner[20], tk[20];
    SHA1_CTX c;
    MT7922_FW_U32 i;
    for (i = 0; i < 64UL; ++i) k[i] = 0;
    if (key_length > 64UL) { mt7922_sha1(key, key_length, tk); key = tk; key_length = 20UL; }
    for (i = 0; i < key_length; ++i) k[i] = key[i];
    for (i = 0; i < 64UL; ++i) pad[i] = (MT7922_FW_U8)(k[i] ^ 0x36U);
    Sha1Init(&c);
    Sha1Update(&c, pad, 64);
    for (i = 0; i < count; ++i) Sha1Update(&c, addr[i], lengths[i]);
    Sha1Final(&c, inner);
    for (i = 0; i < 64UL; ++i) pad[i] = (MT7922_FW_U8)(k[i] ^ 0x5CU);
    Sha1Init(&c);
    Sha1Update(&c, pad, 64);
    Sha1Update(&c, inner, 20);
    Sha1Final(&c, out);
}

void mt7922_hmac_sha1(const MT7922_FW_U8 *key, MT7922_FW_U32 key_length,
                      const MT7922_FW_U8 *data, MT7922_FW_U32 length,
                      MT7922_FW_U8 out[20])
{
    const MT7922_FW_U8 *a[1];
    MT7922_FW_U32 l[1];
    a[0] = data; l[0] = length;
    mt7922_hmac_sha1_vec(key, key_length, 1, a, l, out);
}

/* IEEE 802.11 PSK: PBKDF2-HMAC-SHA1(passphrase, ssid, 4096, 32). */
int mt7922_wpa_psk(const char *passphrase, const MT7922_FW_U8 *ssid,
                   MT7922_FW_U32 ssid_length, MT7922_FW_U8 pmk[32])
{
    MT7922_FW_U32 plen, block, i, j;
    MT7922_FW_U8 salt[36], u[20], t[20];
    if (passphrase == 0 || ssid == 0 || pmk == 0 || ssid_length > 32UL) return -1;
    for (plen = 0; passphrase[plen] != 0; ++plen) ;
    if (plen < 8UL || plen > 63UL) return -2;
    for (block = 1; block <= 2UL; ++block) {
        for (i = 0; i < ssid_length; ++i) salt[i] = ssid[i];
        salt[ssid_length] = 0; salt[ssid_length + 1] = 0; salt[ssid_length + 2] = 0;
        salt[ssid_length + 3] = (MT7922_FW_U8)block;
        mt7922_hmac_sha1((const MT7922_FW_U8 *)passphrase, plen, salt, ssid_length + 4UL, u);
        for (j = 0; j < 20UL; ++j) t[j] = u[j];
        for (i = 1; i < 4096UL; ++i) {
            mt7922_hmac_sha1((const MT7922_FW_U8 *)passphrase, plen, u, 20UL, u);
            for (j = 0; j < 20UL; ++j) t[j] ^= u[j];
        }
        for (j = 0; j < 20UL && (block - 1UL) * 20UL + j < 32UL; ++j)
            pmk[(block - 1UL) * 20UL + j] = t[j];
    }
    return 0;
}

/* IEEE 802.11 PRF: HMAC-SHA1(K, label || 0 || data || i), i = 0.. */
void mt7922_wpa_prf_sha1(const MT7922_FW_U8 *key, MT7922_FW_U32 key_length,
                         const char *label, const MT7922_FW_U8 *data,
                         MT7922_FW_U32 data_length, MT7922_FW_U8 *out,
                         MT7922_FW_U32 out_length)
{
    MT7922_FW_U8 zero = 0, counter = 0, hash[20];
    const MT7922_FW_U8 *a[4];
    MT7922_FW_U32 l[4], pos = 0, label_len = 0, n;
    while (label[label_len] != 0) ++label_len;
    a[0] = (const MT7922_FW_U8 *)label; l[0] = label_len;
    a[1] = &zero; l[1] = 1;
    a[2] = data; l[2] = data_length;
    a[3] = &counter; l[3] = 1;
    while (pos < out_length) {
        mt7922_hmac_sha1_vec(key, key_length, 4, a, l, hash);
        n = out_length - pos; if (n > 20UL) n = 20UL;
        { MT7922_FW_U32 i; for (i = 0; i < n; ++i) out[pos + i] = hash[i]; }
        pos += n; ++counter;
    }
}

/* ------------------------------------------------- SHA-256 (R0.9.9.3) */
typedef struct {
    MT7922_FW_U32 h[8];
    MT7922_FW_U32 count_lo;
    MT7922_FW_U32 count_hi;
    MT7922_FW_U8 buf[64];
    MT7922_FW_U32 used;
} SHA256_CTX;

static const MT7922_FW_U32 kSha256K[64] = {
    0x428a2f98UL,0x71374491UL,0xb5c0fbcfUL,0xe9b5dba5UL,0x3956c25bUL,0x59f111f1UL,0x923f82a4UL,0xab1c5ed5UL,
    0xd807aa98UL,0x12835b01UL,0x243185beUL,0x550c7dc3UL,0x72be5d74UL,0x80deb1feUL,0x9bdc06a7UL,0xc19bf174UL,
    0xe49b69c1UL,0xefbe4786UL,0x0fc19dc6UL,0x240ca1ccUL,0x2de92c6fUL,0x4a7484aaUL,0x5cb0a9dcUL,0x76f988daUL,
    0x983e5152UL,0xa831c66dUL,0xb00327c8UL,0xbf597fc7UL,0xc6e00bf3UL,0xd5a79147UL,0x06ca6351UL,0x14292967UL,
    0x27b70a85UL,0x2e1b2138UL,0x4d2c6dfcUL,0x53380d13UL,0x650a7354UL,0x766a0abbUL,0x81c2c92eUL,0x92722c85UL,
    0xa2bfe8a1UL,0xa81a664bUL,0xc24b8b70UL,0xc76c51a3UL,0xd192e819UL,0xd6990624UL,0xf40e3585UL,0x106aa070UL,
    0x19a4c116UL,0x1e376c08UL,0x2748774cUL,0x34b0bcb5UL,0x391c0cb3UL,0x4ed8aa4aUL,0x5b9cca4fUL,0x682e6ff3UL,
    0x748f82eeUL,0x78a5636fUL,0x84c87814UL,0x8cc70208UL,0x90befffaUL,0xa4506cebUL,0xbef9a3f7UL,0xc67178f2UL };

#define ROR32(x, n) ((((x) >> (n)) | ((x) << (32 - (n)))) & 0xFFFFFFFFUL)

static void Sha256Block(SHA256_CTX *c, const MT7922_FW_U8 *p)
{
    MT7922_FW_U32 w[64], a, b, d, e, f, g, h, cc, t1, t2, s0, s1;
    int i;
    for (i = 0; i < 16; ++i)
        w[i] = ((MT7922_FW_U32)p[4 * i] << 24) | ((MT7922_FW_U32)p[4 * i + 1] << 16) |
               ((MT7922_FW_U32)p[4 * i + 2] << 8) | (MT7922_FW_U32)p[4 * i + 3];
    for (i = 16; i < 64; ++i) {
        s0 = ROR32(w[i - 15], 7) ^ ROR32(w[i - 15], 18) ^ ((w[i - 15] & 0xFFFFFFFFUL) >> 3);
        s1 = ROR32(w[i - 2], 17) ^ ROR32(w[i - 2], 19) ^ ((w[i - 2] & 0xFFFFFFFFUL) >> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) & 0xFFFFFFFFUL;
    }
    a = c->h[0]; b = c->h[1]; cc = c->h[2]; d = c->h[3];
    e = c->h[4]; f = c->h[5]; g = c->h[6]; h = c->h[7];
    for (i = 0; i < 64; ++i) {
        s1 = ROR32(e, 6) ^ ROR32(e, 11) ^ ROR32(e, 25);
        t1 = (h + s1 + ((e & f) ^ (~e & g)) + kSha256K[i] + w[i]) & 0xFFFFFFFFUL;
        s0 = ROR32(a, 2) ^ ROR32(a, 13) ^ ROR32(a, 22);
        t2 = (s0 + ((a & b) ^ (a & cc) ^ (b & cc))) & 0xFFFFFFFFUL;
        h = g; g = f; f = e; e = (d + t1) & 0xFFFFFFFFUL;
        d = cc; cc = b; b = a; a = (t1 + t2) & 0xFFFFFFFFUL;
    }
    c->h[0] = (c->h[0] + a) & 0xFFFFFFFFUL; c->h[1] = (c->h[1] + b) & 0xFFFFFFFFUL;
    c->h[2] = (c->h[2] + cc) & 0xFFFFFFFFUL; c->h[3] = (c->h[3] + d) & 0xFFFFFFFFUL;
    c->h[4] = (c->h[4] + e) & 0xFFFFFFFFUL; c->h[5] = (c->h[5] + f) & 0xFFFFFFFFUL;
    c->h[6] = (c->h[6] + g) & 0xFFFFFFFFUL; c->h[7] = (c->h[7] + h) & 0xFFFFFFFFUL;
}

static void Sha256Init(SHA256_CTX *c)
{
    c->h[0] = 0x6a09e667UL; c->h[1] = 0xbb67ae85UL; c->h[2] = 0x3c6ef372UL; c->h[3] = 0xa54ff53aUL;
    c->h[4] = 0x510e527fUL; c->h[5] = 0x9b05688cUL; c->h[6] = 0x1f83d9abUL; c->h[7] = 0x5be0cd19UL;
    c->count_lo = c->count_hi = 0; c->used = 0;
}

static void Sha256Update(SHA256_CTX *c, const MT7922_FW_U8 *p, MT7922_FW_U32 n)
{
    while (n--) {
        c->buf[c->used++] = *p++;
        c->count_lo = (c->count_lo + 8UL) & 0xFFFFFFFFUL;
        if (c->count_lo == 0) ++c->count_hi;
        if (c->used == 64UL) { Sha256Block(c, c->buf); c->used = 0; }
    }
}

static void Sha256Final(SHA256_CTX *c, MT7922_FW_U8 out[32])
{
    MT7922_FW_U32 lo = c->count_lo, hi = c->count_hi;
    MT7922_FW_U8 pad = 0x80U, zero = 0, len[8];
    int i;
    Sha256Update(c, &pad, 1);
    while (c->used != 56UL) Sha256Update(c, &zero, 1);
    for (i = 0; i < 4; ++i) {
        len[i] = (MT7922_FW_U8)(hi >> (24 - 8 * i));
        len[4 + i] = (MT7922_FW_U8)(lo >> (24 - 8 * i));
    }
    Sha256Update(c, len, 8);
    for (i = 0; i < 32; ++i) out[i] = (MT7922_FW_U8)(c->h[i / 4] >> (24 - 8 * (i % 4)));
}

void mt7922_sha256_vec(MT7922_FW_U32 count, const MT7922_FW_U8 *const *addr,
                       const MT7922_FW_U32 *lengths, MT7922_FW_U8 out[32])
{
    SHA256_CTX c;
    MT7922_FW_U32 i;
    Sha256Init(&c);
    for (i = 0; i < count; ++i) Sha256Update(&c, addr[i], lengths[i]);
    Sha256Final(&c, out);
}

void mt7922_sha256(const MT7922_FW_U8 *data, MT7922_FW_U32 length, MT7922_FW_U8 out[32])
{
    mt7922_sha256_vec(1, &data, &length, out);
}

void mt7922_hmac_sha256_vec(const MT7922_FW_U8 *key, MT7922_FW_U32 key_length,
                            MT7922_FW_U32 count, const MT7922_FW_U8 *const *addr,
                            const MT7922_FW_U32 *lengths, MT7922_FW_U8 out[32])
{
    MT7922_FW_U8 k[64], pad[64], inner[32], tk[32];
    SHA256_CTX c;
    MT7922_FW_U32 i;
    for (i = 0; i < 64UL; ++i) k[i] = 0;
    if (key_length > 64UL) { mt7922_sha256(key, key_length, tk); key = tk; key_length = 32UL; }
    for (i = 0; i < key_length; ++i) k[i] = key[i];
    for (i = 0; i < 64UL; ++i) pad[i] = (MT7922_FW_U8)(k[i] ^ 0x36U);
    Sha256Init(&c);
    Sha256Update(&c, pad, 64);
    for (i = 0; i < count; ++i) Sha256Update(&c, addr[i], lengths[i]);
    Sha256Final(&c, inner);
    for (i = 0; i < 64UL; ++i) pad[i] = (MT7922_FW_U8)(k[i] ^ 0x5CU);
    Sha256Init(&c);
    Sha256Update(&c, pad, 64);
    Sha256Update(&c, inner, 32);
    Sha256Final(&c, out);
}

void mt7922_hmac_sha256(const MT7922_FW_U8 *key, MT7922_FW_U32 key_length,
                        const MT7922_FW_U8 *data, MT7922_FW_U32 length, MT7922_FW_U8 out[32])
{
    mt7922_hmac_sha256_vec(key, key_length, 1, &data, &length, out);
}

/* IEEE 802.11-2020 12.7.1.6.2 KDF-SHA256-Length:
 * HMAC-SHA256(K, i(LE16) || label || context || Length(LE16, bits)), i = 1.. */
void mt7922_kdf_sha256(const MT7922_FW_U8 *key, MT7922_FW_U32 key_length,
                       const char *label, const MT7922_FW_U8 *context,
                       MT7922_FW_U32 context_length, MT7922_FW_U8 *out, MT7922_FW_U32 out_bits)
{
    MT7922_FW_U8 ctr[2], lenb[2], hash[32];
    const MT7922_FW_U8 *a[4];
    MT7922_FW_U32 l[4], pos = 0, label_len = 0, n, i, bytes = (out_bits + 7UL) / 8UL;
    MT7922_FW_U16 counter = 1;
    while (label[label_len] != 0) ++label_len;
    lenb[0] = (MT7922_FW_U8)out_bits; lenb[1] = (MT7922_FW_U8)(out_bits >> 8);
    a[0] = ctr; l[0] = 2;
    a[1] = (const MT7922_FW_U8 *)label; l[1] = label_len;
    a[2] = context; l[2] = context_length;
    a[3] = lenb; l[3] = 2;
    while (pos < bytes) {
        ctr[0] = (MT7922_FW_U8)counter; ctr[1] = (MT7922_FW_U8)(counter >> 8);
        mt7922_hmac_sha256_vec(key, key_length, 4, a, l, hash);
        n = bytes - pos; if (n > 32UL) n = 32UL;
        for (i = 0; i < n; ++i) out[pos + i] = hash[i];
        pos += n; ++counter;
    }
}

/* -------------------------------------------------------------- AES-128 */
static const MT7922_FW_U8 kSbox[256] = {
0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16};

static MT7922_FW_U8 kInvSbox[256];
static int gInvReady = 0;

static MT7922_FW_U8 Xt(MT7922_FW_U8 x)
{
    return (MT7922_FW_U8)((x << 1) ^ ((x & 0x80U) ? 0x1BU : 0U));
}

static MT7922_FW_U8 Mul(MT7922_FW_U8 a, MT7922_FW_U8 b)
{
    MT7922_FW_U8 r = 0;
    while (b) { if (b & 1U) r ^= a; a = Xt(a); b >>= 1; }
    return r;
}

static void AesExpand(const MT7922_FW_U8 key[16], MT7922_FW_U8 rk[176])
{
    MT7922_FW_U8 rcon = 1, t[4], tmp;
    int i, j;
    for (i = 0; i < 16; ++i) rk[i] = key[i];
    for (i = 16; i < 176; i += 4) {
        for (j = 0; j < 4; ++j) t[j] = rk[i - 4 + j];
        if (i % 16 == 0) {
            tmp = t[0]; t[0] = kSbox[t[1]]; t[1] = kSbox[t[2]]; t[2] = kSbox[t[3]]; t[3] = kSbox[tmp];
            t[0] ^= rcon; rcon = Xt(rcon);
        }
        for (j = 0; j < 4; ++j) rk[i + j] = (MT7922_FW_U8)(rk[i - 16 + j] ^ t[j]);
    }
}

void mt7922_aes128_encrypt(const MT7922_FW_U8 key[16], const MT7922_FW_U8 in[16],
                           MT7922_FW_U8 out[16])
{
    MT7922_FW_U8 rk[176], s[16], t[16];
    int r, i, c;
    AesExpand(key, rk);
    for (i = 0; i < 16; ++i) s[i] = (MT7922_FW_U8)(in[i] ^ rk[i]);
    for (r = 1; r <= 10; ++r) {
        for (i = 0; i < 16; ++i) t[i] = kSbox[s[i]];
        for (c = 0; c < 4; ++c)        /* ShiftRows: row i shifted left by i */
            for (i = 0; i < 4; ++i) s[4 * c + i] = t[4 * ((c + i) % 4) + i];
        if (r != 10) {
            for (c = 0; c < 4; ++c) {
                MT7922_FW_U8 a0 = s[4*c], a1 = s[4*c+1], a2 = s[4*c+2], a3 = s[4*c+3];
                s[4*c]   = (MT7922_FW_U8)(Xt(a0) ^ Xt(a1) ^ a1 ^ a2 ^ a3);
                s[4*c+1] = (MT7922_FW_U8)(a0 ^ Xt(a1) ^ Xt(a2) ^ a2 ^ a3);
                s[4*c+2] = (MT7922_FW_U8)(a0 ^ a1 ^ Xt(a2) ^ Xt(a3) ^ a3);
                s[4*c+3] = (MT7922_FW_U8)(Xt(a0) ^ a0 ^ a1 ^ a2 ^ Xt(a3));
            }
        }
        for (i = 0; i < 16; ++i) s[i] ^= rk[16 * r + i];
    }
    for (i = 0; i < 16; ++i) out[i] = s[i];
}

void mt7922_aes128_decrypt(const MT7922_FW_U8 key[16], const MT7922_FW_U8 in[16],
                           MT7922_FW_U8 out[16])
{
    MT7922_FW_U8 rk[176], s[16], t[16];
    int r, i, c;
    if (!gInvReady) {
        for (i = 0; i < 256; ++i) kInvSbox[kSbox[i]] = (MT7922_FW_U8)i;
        gInvReady = 1;
    }
    AesExpand(key, rk);
    for (i = 0; i < 16; ++i) s[i] = (MT7922_FW_U8)(in[i] ^ rk[160 + i]);
    for (r = 9; r >= 0; --r) {
        for (c = 0; c < 4; ++c)        /* InvShiftRows */
            for (i = 0; i < 4; ++i) t[4 * ((c + i) % 4) + i] = s[4 * c + i];
        for (i = 0; i < 16; ++i) s[i] = (MT7922_FW_U8)(kInvSbox[t[i]] ^ rk[16 * r + i]);
        if (r != 0) {
            for (c = 0; c < 4; ++c) {
                MT7922_FW_U8 a0 = s[4*c], a1 = s[4*c+1], a2 = s[4*c+2], a3 = s[4*c+3];
                s[4*c]   = (MT7922_FW_U8)(Mul(a0,14) ^ Mul(a1,11) ^ Mul(a2,13) ^ Mul(a3,9));
                s[4*c+1] = (MT7922_FW_U8)(Mul(a0,9) ^ Mul(a1,14) ^ Mul(a2,11) ^ Mul(a3,13));
                s[4*c+2] = (MT7922_FW_U8)(Mul(a0,13) ^ Mul(a1,9) ^ Mul(a2,14) ^ Mul(a3,11));
                s[4*c+3] = (MT7922_FW_U8)(Mul(a0,11) ^ Mul(a1,13) ^ Mul(a2,9) ^ Mul(a3,14));
            }
        }
    }
    for (i = 0; i < 16; ++i) out[i] = s[i];
}

int mt7922_aes_unwrap(const MT7922_FW_U8 kek[16], MT7922_FW_U32 n,
                      const MT7922_FW_U8 *cipher, MT7922_FW_U8 *plain)
{
    MT7922_FW_U8 a[8], b[16];
    MT7922_FW_U32 i, j, k, t;
    if (n < 2UL || n > 64UL) return -1;
    for (i = 0; i < 8UL; ++i) a[i] = cipher[i];
    for (i = 0; i < 8UL * n; ++i) plain[i] = cipher[8 + i];
    for (j = 6; j-- > 0; ) {
        for (i = n; i >= 1UL; --i) {
            t = n * j + i;
            for (k = 0; k < 8UL; ++k) b[k] = a[k];
            b[7] ^= (MT7922_FW_U8)t; b[6] ^= (MT7922_FW_U8)(t >> 8);
            b[5] ^= (MT7922_FW_U8)(t >> 16); b[4] ^= (MT7922_FW_U8)(t >> 24);
            for (k = 0; k < 8UL; ++k) b[8 + k] = plain[8 * (i - 1) + k];
            mt7922_aes128_decrypt(kek, b, b);
            for (k = 0; k < 8UL; ++k) { a[k] = b[k]; plain[8 * (i - 1) + k] = b[8 + k]; }
        }
    }
    for (i = 0; i < 8UL; ++i) if (a[i] != 0xA6U) return -2;
    return 0;
}

/* RFC 4493 AES-CMAC (EAPOL-Key MIC for AKM 6/8, key descriptor 3/0). */
static void CmacShift(MT7922_FW_U8 b[16])
{
    MT7922_FW_U32 i;
    MT7922_FW_U8 carry = (MT7922_FW_U8)(b[0] & 0x80U);
    for (i = 0; i < 15UL; ++i) b[i] = (MT7922_FW_U8)((b[i] << 1) | (b[i + 1] >> 7));
    b[15] = (MT7922_FW_U8)(b[15] << 1);
    if (carry) b[15] ^= 0x87U;
}

void mt7922_aes_cmac(const MT7922_FW_U8 key[16], const MT7922_FW_U8 *data,
                     MT7922_FW_U32 length, MT7922_FW_U8 mac[16])
{
    MT7922_FW_U8 k1[16], x[16];
    MT7922_FW_U32 i, n, last, pos;
    for (i = 0; i < 16UL; ++i) { k1[i] = 0; x[i] = 0; }
    mt7922_aes128_encrypt(key, k1, k1);
    CmacShift(k1);                                   /* K1 */
    n = (length + 15UL) / 16UL;
    if (n == 0UL) n = 1UL;
    last = length - (n - 1UL) * 16UL;                /* 0..16 bytes in the last block */
    for (pos = 0; pos + 1UL < n; ++pos) {
        for (i = 0; i < 16UL; ++i) x[i] ^= data[pos * 16UL + i];
        mt7922_aes128_encrypt(key, x, x);
    }
    if (last == 16UL) {
        for (i = 0; i < 16UL; ++i) x[i] ^= (MT7922_FW_U8)(data[pos * 16UL + i] ^ k1[i]);
    } else {
        CmacShift(k1);                               /* K2 */
        for (i = 0; i < 16UL; ++i) {
            MT7922_FW_U8 m = (i < last) ? data[pos * 16UL + i] : (MT7922_FW_U8)((i == last) ? 0x80U : 0U);
            x[i] ^= (MT7922_FW_U8)(m ^ k1[i]);
        }
    }
    mt7922_aes128_encrypt(key, x, mac);
}

/* ------------------------------------------------------- 4-way handshake */
void mt7922_wpa_default_rsn_ie(MT7922_FW_U8 ie[MT7922_WPA_RSN_IE_BYTES])
{
    static const MT7922_FW_U8 kIe[22] = {
        0x30, 0x14, 0x01, 0x00,             /* RSN, version 1 */
        0x00, 0x0F, 0xAC, 0x04,             /* group CCMP */
        0x01, 0x00, 0x00, 0x0F, 0xAC, 0x04, /* 1 pairwise: CCMP */
        0x01, 0x00, 0x00, 0x0F, 0xAC, 0x02, /* 1 AKM: PSK */
        0x00, 0x00 };                       /* RSN capabilities */
    MT7922_FW_U32 i;
    for (i = 0; i < 22UL; ++i) ie[i] = kIe[i];
}

/* R0.9.9.3: RSN IE for an AKM (2 PSK, 6 PSK-SHA256, 8 SAE) and RSN capabilities
 * (0x0080 MFPC, 0x0040 MFPR); 22 bytes like the WPA2 default. */
void mt7922_wpa_rsn_ie(MT7922_FW_U8 ie[MT7922_WPA_RSN_IE_BYTES], MT7922_FW_U8 akm,
                       MT7922_FW_U16 capabilities)
{
    mt7922_wpa_default_rsn_ie(ie);
    ie[19] = akm;
    ie[20] = (MT7922_FW_U8)capabilities;
    ie[21] = (MT7922_FW_U8)(capabilities >> 8);
}

MT7922_FW_U16 mt7922_wpa_key_version(MT7922_FW_U8 akm)
{
    if (akm == 6U) return 3U;          /* AES-128-CMAC, KDF-SHA256 */
    if (akm == 8U) return 0U;          /* AKM-defined: SAE uses CMAC + KDF-SHA256 */
    return MT7922_WPA_KEYINFO_VER2;    /* HMAC-SHA1, PRF-SHA1 */
}

static int Cmp(const MT7922_FW_U8 *a, const MT7922_FW_U8 *b, MT7922_FW_U32 n)
{
    MT7922_FW_U32 i;
    for (i = 0; i < n; ++i) if (a[i] != b[i]) return (a[i] < b[i]) ? -1 : 1;
    return 0;
}

void mt7922_wpa_derive_ptk(const MT7922_FW_U8 pmk[32], const MT7922_FW_U8 aa[6],
                           const MT7922_FW_U8 spa[6], const MT7922_FW_U8 anonce[32],
                           const MT7922_FW_U8 snonce[32], MT7922_FW_U8 ptk[48])
{
    MT7922_FW_U8 data[76];
    MT7922_FW_U32 i;
    const MT7922_FW_U8 *lo, *hi;
    lo = (Cmp(aa, spa, 6) < 0) ? aa : spa;  hi = (lo == aa) ? spa : aa;
    for (i = 0; i < 6UL; ++i) { data[i] = lo[i]; data[6 + i] = hi[i]; }
    lo = (Cmp(anonce, snonce, 32) < 0) ? anonce : snonce;  hi = (lo == anonce) ? snonce : anonce;
    for (i = 0; i < 32UL; ++i) { data[12 + i] = lo[i]; data[44 + i] = hi[i]; }
    mt7922_wpa_prf_sha1(pmk, 32, "Pairwise key expansion", data, 76, ptk, 48);
}

/* R0.9.9.3: AKM 6 and 8 use KDF-SHA256-384 over the same input. */
void mt7922_wpa_derive_ptk_akm(MT7922_FW_U8 akm, const MT7922_FW_U8 pmk[32],
                               const MT7922_FW_U8 aa[6], const MT7922_FW_U8 spa[6],
                               const MT7922_FW_U8 anonce[32], const MT7922_FW_U8 snonce[32],
                               MT7922_FW_U8 ptk[48])
{
    MT7922_FW_U8 data[76];
    MT7922_FW_U32 i;
    const MT7922_FW_U8 *lo, *hi;
    if (mt7922_wpa_key_version(akm) == MT7922_WPA_KEYINFO_VER2) {
        mt7922_wpa_derive_ptk(pmk, aa, spa, anonce, snonce, ptk);
        return;
    }
    lo = (Cmp(aa, spa, 6) < 0) ? aa : spa;  hi = (lo == aa) ? spa : aa;
    for (i = 0; i < 6UL; ++i) { data[i] = lo[i]; data[6 + i] = hi[i]; }
    lo = (Cmp(anonce, snonce, 32) < 0) ? anonce : snonce;  hi = (lo == anonce) ? snonce : anonce;
    for (i = 0; i < 32UL; ++i) { data[12 + i] = lo[i]; data[44 + i] = hi[i]; }
    mt7922_kdf_sha256(pmk, 32, "Pairwise key expansion", data, 76, ptk, 384);
}

static MT7922_FW_U16 Be16(const MT7922_FW_U8 *p) { return (MT7922_FW_U16)((p[0] << 8) | p[1]); }

int mt7922_wpa_parse_eapol_key(const MT7922_FW_U8 *frame, MT7922_FW_U32 length,
                               MT7922_WPA_EAPOL_KEY *key)
{
    MT7922_FW_U32 body, kd;
    if (frame == 0 || key == 0 || length < MT7922_WPA_EAPOL_HDR_BYTES) return -1;
    if (frame[1] != 3U) return -2;                 /* EAPOL-Key */
    body = Be16(frame + 2);
    if (body + 4UL > length || body < 95UL) return -3;
    if (frame[4] != 2U) return -4;                 /* RSN key descriptor */
    kd = Be16(frame + 97);
    if (99UL + kd > body + 4UL) return -5;
    key->key_info = Be16(frame + 5);
    key->key_length = Be16(frame + 7);
    key->replay = frame + 9;
    key->nonce = frame + 17;
    key->mic = frame + 81;
    key->key_data = frame + 99;
    key->key_data_length = kd;
    key->frame_length = body + 4UL;
    return 0;
}

static void Mic(const MT7922_FW_U8 *frame, MT7922_FW_U32 length,
                const MT7922_FW_U8 kck[16], MT7922_FW_U16 ver, MT7922_FW_U8 mic[16])
{
    static MT7922_FW_U8 copy[1024];
    MT7922_FW_U8 h[20];
    MT7922_FW_U32 i;
    for (i = 0; i < length && i < sizeof(copy); ++i) copy[i] = frame[i];
    for (i = 0; i < 16UL; ++i) copy[81 + i] = 0;
    if (ver == MT7922_WPA_KEYINFO_VER2) {
        mt7922_hmac_sha1(kck, 16, copy, length, h);
        for (i = 0; i < 16UL; ++i) mic[i] = h[i];
    } else {
        mt7922_aes_cmac(kck, copy, length, mic);     /* R0.9.9.3: version 3 / AKM 8 */
    }
}

int mt7922_wpa_verify_mic_ver(const MT7922_FW_U8 *frame, MT7922_FW_U32 length,
                              const MT7922_FW_U8 kck[16], MT7922_FW_U16 ver)
{
    MT7922_FW_U8 mic[16];
    MT7922_WPA_EAPOL_KEY k;
    if (mt7922_wpa_parse_eapol_key(frame, length, &k) != 0 || k.frame_length > 1024UL) return -1;
    Mic(frame, k.frame_length, kck, ver, mic);
    return Cmp(mic, k.mic, 16) == 0 ? 0 : -2;
}

int mt7922_wpa_verify_mic(const MT7922_FW_U8 *frame, MT7922_FW_U32 length,
                          const MT7922_FW_U8 kck[16])
{
    return mt7922_wpa_verify_mic_ver(frame, length, kck, MT7922_WPA_KEYINFO_VER2);
}

static int BuildKey(MT7922_FW_U8 *out, MT7922_FW_U32 capacity, MT7922_FW_U16 info,
                    const MT7922_FW_U8 replay[8], const MT7922_FW_U8 *nonce,
                    const MT7922_FW_U8 *kd, MT7922_FW_U32 kdlen,
                    const MT7922_FW_U8 kck[16], MT7922_FW_U32 *length)
{
    MT7922_FW_U32 i, total = MT7922_WPA_EAPOL_HDR_BYTES + kdlen;
    MT7922_FW_U8 mic[16];
    if (out == 0 || length == 0 || capacity < total || total > 1024UL) return -1;
    for (i = 0; i < total; ++i) out[i] = 0;
    out[0] = 1U;                                   /* 802.1X-2001, as wpa_supplicant */
    out[1] = 3U;
    out[2] = (MT7922_FW_U8)((total - 4UL) >> 8); out[3] = (MT7922_FW_U8)(total - 4UL);
    out[4] = 2U;
    out[5] = (MT7922_FW_U8)(info >> 8); out[6] = (MT7922_FW_U8)info;
    /* key length 0 in msg 2/4 (RSN) */
    for (i = 0; i < 8UL; ++i) out[9 + i] = replay[i];
    if (nonce != 0) for (i = 0; i < 32UL; ++i) out[17 + i] = nonce[i];
    out[97] = (MT7922_FW_U8)(kdlen >> 8); out[98] = (MT7922_FW_U8)kdlen;
    for (i = 0; i < kdlen; ++i) out[99 + i] = kd[i];
    Mic(out, total, kck, (MT7922_FW_U16)(info & 0x0007U), mic);
    for (i = 0; i < 16UL; ++i) out[81 + i] = mic[i];
    *length = total;
    return 0;
}

int mt7922_wpa_build_msg2(MT7922_FW_U8 *out, MT7922_FW_U32 capacity,
                          const MT7922_FW_U8 replay[8], const MT7922_FW_U8 snonce[32],
                          const MT7922_FW_U8 *rsn_ie, MT7922_FW_U32 rsn_ie_length,
                          const MT7922_FW_U8 kck[16], MT7922_FW_U32 *length)
{
    return BuildKey(out, capacity,
        (MT7922_FW_U16)(MT7922_WPA_KEYINFO_MIC | MT7922_WPA_KEYINFO_PAIRWISE | MT7922_WPA_KEYINFO_VER2),
        replay, snonce, rsn_ie, rsn_ie_length, kck, length);
}

int mt7922_wpa_build_msg4(MT7922_FW_U8 *out, MT7922_FW_U32 capacity,
                          const MT7922_FW_U8 replay[8], const MT7922_FW_U8 kck[16],
                          MT7922_FW_U32 *length)
{
    return BuildKey(out, capacity,
        (MT7922_FW_U16)(MT7922_WPA_KEYINFO_MIC | MT7922_WPA_KEYINFO_SECURE |
                        MT7922_WPA_KEYINFO_PAIRWISE | MT7922_WPA_KEYINFO_VER2),
        replay, 0, 0, 0, kck, length);
}

/* R0.9.9.3: GTK KDE (00-0F-AC:1) and, with PMF, IGTK KDE (00-0F-AC:9:
 * KeyID LE16, IPN 6, IGTK 16). igtk may be 0. */
int mt7922_wpa_extract_keys(const MT7922_FW_U8 *key_data, MT7922_FW_U32 key_data_length,
                            const MT7922_FW_U8 kek[16], MT7922_FW_U8 gtk[32],
                            MT7922_FW_U32 *gtk_length, MT7922_FW_U32 *key_index,
                            MT7922_FW_U8 igtk[16], MT7922_FW_U32 *igtk_index, int *have_igtk)
{
    static MT7922_FW_U8 plain[512];
    MT7922_FW_U32 n, pos, len, i;
    int gtkFound = 0;
    if (key_data == 0 || gtk == 0 || gtk_length == 0 || key_index == 0) return -1;
    if (have_igtk != 0) *have_igtk = 0;
    if (key_data_length < 24UL || (key_data_length % 8UL) != 0UL ||
        key_data_length > sizeof(plain) + 8UL) return -2;
    n = key_data_length / 8UL - 1UL;
    if (mt7922_aes_unwrap(kek, n, key_data, plain) != 0) return -3;
    pos = 0;
    while (pos + 2UL <= n * 8UL) {
        len = plain[pos + 1];
        if (plain[pos] == 0xDDU && len == 0U) break;      /* padding */
        if (pos + 2UL + len > n * 8UL) break;
        if (plain[pos] == 0xDDU && len >= 6UL + 16UL &&
            plain[pos + 2] == 0x00U && plain[pos + 3] == 0x0FU &&
            plain[pos + 4] == 0xACU && plain[pos + 5] == 0x01U) {
            *key_index = plain[pos + 6] & 0x03U;
            *gtk_length = len - 6UL;
            if (*gtk_length > 32UL) return -4;
            for (i = 0; i < *gtk_length; ++i) gtk[i] = plain[pos + 8 + i];
            gtkFound = 1;
        } else if (plain[pos] == 0xDDU && len == 28UL && igtk != 0 && igtk_index != 0 &&
                   have_igtk != 0 && plain[pos + 2] == 0x00U && plain[pos + 3] == 0x0FU &&
                   plain[pos + 4] == 0xACU && plain[pos + 5] == 0x09U) {
            *igtk_index = (MT7922_FW_U32)plain[pos + 6] | ((MT7922_FW_U32)plain[pos + 7] << 8);
            for (i = 0; i < 16UL; ++i) igtk[i] = plain[pos + 14 + i];
            *have_igtk = 1;
        }
        pos += 2UL + len;
    }
    for (i = 0; i < sizeof(plain); ++i) plain[i] = 0;
    return gtkFound ? 0 : -5;
}

int mt7922_wpa_extract_gtk(const MT7922_FW_U8 *key_data, MT7922_FW_U32 key_data_length,
                           const MT7922_FW_U8 kek[16], MT7922_FW_U8 gtk[32],
                           MT7922_FW_U32 *gtk_length, MT7922_FW_U32 *key_index)
{
    return mt7922_wpa_extract_keys(key_data, key_data_length, kek, gtk, gtk_length,
                                   key_index, 0, 0, 0);
}

static int ReplayNewer(const MT7922_FW_U8 *r, const MT7922_FW_U8 *last)
{
    return Cmp(r, last, 8) > 0;
}

int mt7922_wpa_supplicant_rx(MT7922_WPA_SUPPLICANT *s, const MT7922_FW_U8 *eapol,
                             MT7922_FW_U32 length, MT7922_FW_U8 *out,
                             MT7922_FW_U32 capacity, MT7922_FW_U32 *out_length)
{
    MT7922_WPA_EAPOL_KEY k;
    MT7922_FW_U32 i;
    MT7922_FW_U16 need, ver;
    if (s == 0 || out == 0 || out_length == 0) return -1;
    *out_length = 0;
    ver = mt7922_wpa_key_version(s->akm);          /* R0.9.9.3: akm 0 = PSK */
    if (mt7922_wpa_parse_eapol_key(eapol, length, &k) != 0) return 0;
    if ((k.key_info & 0x0007U) != ver ||
        (k.key_info & MT7922_WPA_KEYINFO_PAIRWISE) == 0 ||
        (k.key_info & MT7922_WPA_KEYINFO_ACK) == 0) return 0;
    if (s->have_replay && !ReplayNewer(k.replay, s->replay)) return -2;
    if ((k.key_info & MT7922_WPA_KEYINFO_MIC) == 0) {
        /* message 1/4: ANonce -> PTK -> message 2/4 */
        for (i = 0; i < 32UL; ++i) s->anonce[i] = k.nonce[i];
        s->have_anonce = 1;
        mt7922_wpa_derive_ptk_akm(s->akm, s->pmk, s->aa, s->spa, s->anonce, s->snonce, s->ptk);
        for (i = 0; i < 8UL; ++i) s->replay[i] = k.replay[i];
        s->have_replay = 1;
        if (BuildKey(out, capacity,
                     (MT7922_FW_U16)(MT7922_WPA_KEYINFO_MIC | MT7922_WPA_KEYINFO_PAIRWISE | ver),
                     k.replay, s->snonce, s->rsn_ie, s->rsn_ie_length, s->ptk, out_length) != 0)
            return -3;
        return MT7922_WPA_RX_MSG2_READY;
    }
    /* message 3/4 */
    need = (MT7922_FW_U16)(MT7922_WPA_KEYINFO_MIC | MT7922_WPA_KEYINFO_INSTALL |
                           MT7922_WPA_KEYINFO_SECURE | MT7922_WPA_KEYINFO_ENCDATA);
    if (!s->have_anonce || (k.key_info & need) != need) return -4;
    if (Cmp(k.nonce, s->anonce, 32) != 0) return -5;
    if (mt7922_wpa_verify_mic_ver(eapol, length, s->ptk, ver) != 0) return -6;
    if (mt7922_wpa_extract_keys(k.key_data, k.key_data_length, s->ptk + 16,
                                s->gtk, &s->gtk_length, &s->gtk_index,
                                s->igtk, &s->igtk_index, &s->have_igtk) != 0) return -7;
    for (i = 0; i < 8UL; ++i) s->replay[i] = k.replay[i];
    if (BuildKey(out, capacity,
                 (MT7922_FW_U16)(MT7922_WPA_KEYINFO_MIC | MT7922_WPA_KEYINFO_SECURE |
                                 MT7922_WPA_KEYINFO_PAIRWISE | ver),
                 k.replay, 0, 0, 0, s->ptk, out_length) != 0) return -8;
    s->done = 1;
    return MT7922_WPA_RX_MSG4_READY;
}

/* R0.9.5.2: group key handshake (IEEE 802.11-2016 12.7.7), message 1/2 from
 * the AP after the 4-way handshake: verify MIC with KCK, check the replay
 * counter, unwrap the GTK with KEK, answer with message 2/2. */
int mt7922_wpa_group_rx(const MT7922_FW_U8 ptk[48], MT7922_FW_U8 replay[8], int *have_replay,
                        const MT7922_FW_U8 *eapol, MT7922_FW_U32 length,
                        MT7922_FW_U8 *out, MT7922_FW_U32 capacity, MT7922_FW_U32 *out_length,
                        MT7922_FW_U8 gtk[32], MT7922_FW_U32 *gtk_length, MT7922_FW_U32 *gtk_index)
{
    return mt7922_wpa_group_rx_ver(MT7922_WPA_KEYINFO_VER2, ptk, replay, have_replay, eapol,
                                   length, out, capacity, out_length, gtk, gtk_length, gtk_index);
}

/* R0.9.9.3: key descriptor version 2 (HMAC-SHA1), 3 (AKM 6) or 0 (SAE). */
int mt7922_wpa_group_rx_ver(MT7922_FW_U16 ver, const MT7922_FW_U8 ptk[48], MT7922_FW_U8 replay[8],
                            int *have_replay, const MT7922_FW_U8 *eapol, MT7922_FW_U32 length,
                            MT7922_FW_U8 *out, MT7922_FW_U32 capacity, MT7922_FW_U32 *out_length,
                            MT7922_FW_U8 gtk[32], MT7922_FW_U32 *gtk_length, MT7922_FW_U32 *gtk_index)
{
    MT7922_WPA_EAPOL_KEY k;
    MT7922_FW_U16 need;
    MT7922_FW_U32 i;
    if (ptk == 0 || replay == 0 || have_replay == 0 || out == 0 || out_length == 0) return -1;
    *out_length = 0;
    if (mt7922_wpa_parse_eapol_key(eapol, length, &k) != 0) return 0;
    need = (MT7922_FW_U16)(MT7922_WPA_KEYINFO_ACK | MT7922_WPA_KEYINFO_MIC |
                           MT7922_WPA_KEYINFO_SECURE | MT7922_WPA_KEYINFO_ENCDATA);
    if ((k.key_info & 0x0007U) != ver ||
        (k.key_info & MT7922_WPA_KEYINFO_PAIRWISE) != 0 ||
        (k.key_info & need) != need) return 0;               /* not a group message 1 */
    if (*have_replay && !ReplayNewer(k.replay, replay)) return -2;
    if (mt7922_wpa_verify_mic_ver(eapol, length, ptk, ver) != 0) return -6;
    if (mt7922_wpa_extract_gtk(k.key_data, k.key_data_length, ptk + 16,
                               gtk, gtk_length, gtk_index) != 0) return -7;
    for (i = 0; i < 8UL; ++i) replay[i] = k.replay[i];
    *have_replay = 1;
    if (BuildKey(out, capacity,
                 (MT7922_FW_U16)(MT7922_WPA_KEYINFO_MIC | MT7922_WPA_KEYINFO_SECURE |
                                 ver),
                 k.replay, 0, 0, 0, ptk, out_length) != 0) return -8;
    return 1;
}
