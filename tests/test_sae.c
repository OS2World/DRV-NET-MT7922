/* (c) Sigurd Fastenrath - 2026
 * R0.9.9.3 host tests: WPA3-Personal (SAE group 19) against IEEE 802.11-2020
 * Annex J.10, SHA-256/HMAC/KDF/CMAC against RFC values and a Python
 * reference, and a complete AKM 8 4-way + group key handshake with IGTK
 * (PMF) driven by a simulated access point. */
#include <stdio.h>
#include <string.h>
#include "mt7922_sae.h"
#include "mt7922_wpa.h"

static int failures = 0;
static void check(int ok, const char *label)
{
    printf("%s: %s\n", ok ? "PASS" : "FAIL", label);
    if (!ok) ++failures;
}

static int hexeq(const MT7922_FW_U8 *b, const char *hex, unsigned n)
{
    unsigned i, v;
    for (i = 0; i < n; ++i)
        if (sscanf(hex + 2 * i, "%2x", &v) != 1 || b[i] != (MT7922_FW_U8)v) return 0;
    return 1;
}

static void Wrap(const MT7922_FW_U8 kek[16], MT7922_FW_U32 n, const MT7922_FW_U8 *plain, MT7922_FW_U8 *out)
{
    MT7922_FW_U8 a[8], b[16], r[16][8];
    MT7922_FW_U32 i, j, t;
    memset(a, 0xA6, 8);
    for (i = 0; i < n; ++i) memcpy(r[i], plain + 8 * i, 8);
    for (j = 0; j < 6; ++j)
        for (i = 0; i < n; ++i) {
            memcpy(b, a, 8); memcpy(b + 8, r[i], 8);
            mt7922_aes128_encrypt(kek, b, b);
            t = n * j + i + 1;
            memcpy(a, b, 8); a[7] ^= (MT7922_FW_U8)t; a[6] ^= (MT7922_FW_U8)(t >> 8);
            memcpy(r[i], b + 8, 8);
        }
    memcpy(out, a, 8);
    for (i = 0; i < n; ++i) memcpy(out + 8 + 8 * i, r[i], 8);
}

/* EAPOL-Key frame as an AP sends it; MIC with AES-CMAC if mic_key != 0 */
static MT7922_FW_U32 ApKey(MT7922_FW_U8 *f, MT7922_FW_U16 info, MT7922_FW_U8 replay,
                           const MT7922_FW_U8 *nonce, const MT7922_FW_U8 *kd, MT7922_FW_U32 kdlen,
                           const MT7922_FW_U8 *mic_key)
{
    MT7922_FW_U32 total = 99UL + kdlen;
    memset(f, 0, total);
    f[0] = 2; f[1] = 3; f[2] = (MT7922_FW_U8)((total - 4) >> 8); f[3] = (MT7922_FW_U8)(total - 4);
    f[4] = 2; f[5] = (MT7922_FW_U8)(info >> 8); f[6] = (MT7922_FW_U8)info;
    f[8] = 16; f[16] = replay;
    if (nonce != 0) memcpy(f + 17, nonce, 32);
    f[97] = (MT7922_FW_U8)(kdlen >> 8); f[98] = (MT7922_FW_U8)kdlen;
    if (kd != 0) memcpy(f + 99, kd, kdlen);
    if (mic_key != 0) mt7922_aes_cmac(mic_key, f, total, f + 81);
    return total;
}

static void TestPrimitives(void)
{
    static const MT7922_FW_U8 ck[16] = { 0x2b,0x7e,0x15,0x16,0x28,0xae,0xd2,0xa6,0xab,0xf7,0x15,0x88,0x09,0xcf,0x4f,0x3c };
    static const MT7922_FW_U8 cm[64] = {
        0x6b,0xc1,0xbe,0xe2,0x2e,0x40,0x9f,0x96,0xe9,0x3d,0x7e,0x11,0x73,0x93,0x17,0x2a,
        0xae,0x2d,0x8a,0x57,0x1e,0x03,0xac,0x9c,0x9e,0xb7,0x6f,0xac,0x45,0xaf,0x8e,0x51,
        0x30,0xc8,0x1c,0x46,0xa3,0x5c,0xe4,0x11,0xe5,0xfb,0xc1,0x19,0x1a,0x0a,0x52,0xef,
        0xf6,0x9f,0x24,0x45,0xdf,0x4f,0x9b,0x17,0xad,0x2b,0x41,0x7b,0xe6,0x6c,0x37,0x10 };
    MT7922_FW_U8 out[64], key[32], ctx[76];
    unsigned i;
    mt7922_sha256((const MT7922_FW_U8 *)"abc", 3, out);
    check(hexeq(out, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", 32), "SHA-256(\"abc\") FIPS 180-4");
    mt7922_sha256((const MT7922_FW_U8 *)"", 0, out);
    check(hexeq(out, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", 32), "SHA-256 empty message");
    mt7922_sha256((const MT7922_FW_U8 *)"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 56, out);
    check(hexeq(out, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1", 32), "SHA-256 two-block message");
    mt7922_hmac_sha256((const MT7922_FW_U8 *)"Jefe", 4, (const MT7922_FW_U8 *)"what do ya want for nothing?", 28, out);
    check(hexeq(out, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843", 32), "HMAC-SHA256 RFC 4231 case 2");
    mt7922_aes_cmac(ck, cm, 0, out);
    check(hexeq(out, "bb1d6929e95937287fa37d129b756746", 16), "AES-CMAC RFC 4493 example 1 (0 bytes)");
    mt7922_aes_cmac(ck, cm, 16, out);
    check(hexeq(out, "070a16b46b4d4144f79bdd9dd04a287c", 16), "AES-CMAC RFC 4493 example 2 (16 bytes)");
    mt7922_aes_cmac(ck, cm, 40, out);
    check(hexeq(out, "dfa66747de9ae63030ca32611497c827", 16), "AES-CMAC RFC 4493 example 3 (40 bytes)");
    mt7922_aes_cmac(ck, cm, 64, out);
    check(hexeq(out, "51f0bebf7e3b9d92fc49741779363cfe", 16), "AES-CMAC RFC 4493 example 4 (64 bytes)");
    for (i = 0; i < 32; ++i) key[i] = (MT7922_FW_U8)i;
    for (i = 0; i < 76; ++i) ctx[i] = (MT7922_FW_U8)(i * 5 + 3);
    mt7922_kdf_sha256(key, 32, "Pairwise key expansion", ctx, 76, out, 384);
    check(hexeq(out, "b337b3335adbae579f56da6f0495ffca8fe47e612fc6df8af4a8dbff0518984bdb6a716551e9f89717956af101276428", 48),
          "KDF-SHA256-384 matches the Python reference");
    check(mt7922_wpa_key_version(2) == 2 && mt7922_wpa_key_version(6) == 3 && mt7922_wpa_key_version(8) == 0 &&
          mt7922_wpa_key_version(0) == 2, "key descriptor version per AKM (2->2, 6->3, 8->0)");
    mt7922_wpa_rsn_ie(out, 8, 0x00C0);
    check(out[0] == 0x30 && out[1] == 20 && out[19] == 8 && out[20] == 0xC0 && out[21] == 0, "RSN IE AKM 8 with MFPC+MFPR");
}

static void TestSae(void)
{
    static MT7922_SAE a, b, c;
    MT7922_FW_U8 ca[120], cb[120], fa[60], fb[60], r1[32], m1[32], r2[32], m2[32], bad[98];
    MT7922_FW_U8 ma[6] = { 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 }, mb[6] = { 0xe8, 0x65, 0x38, 0x70, 0x7a, 0x6f };
    MT7922_FW_U32 na, nb, nbc, i;
    check(mt7922_sae_selftest() == 0, "SAE group 19 Commit, KCK, PMK and PMKID = IEEE 802.11-2020 Annex J.10");
    for (i = 0; i < 32; ++i) {
        r1[i] = (MT7922_FW_U8)(i * 7 + 1); m1[i] = (MT7922_FW_U8)(i * 13 + 5);
        r2[i] = (MT7922_FW_U8)(i * 3 + 9); m2[i] = (MT7922_FW_U8)(255 - i);
    }
    r1[0] = m1[0] = r2[0] = m2[0] = 0x11;
    check(mt7922_sae_derive_pwe(&a, ma, mb, (const MT7922_FW_U8 *)"Kennwort-2026", 13) == 0 &&
          mt7922_sae_derive_pwe(&b, mb, ma, (const MT7922_FW_U8 *)"Kennwort-2026", 13) == 0 &&
          memcmp(&a.pwe_x, &b.pwe_x, sizeof(a.pwe_x)) == 0 && memcmp(&a.pwe_y, &b.pwe_y, sizeof(a.pwe_y)) == 0,
          "both sides derive the same password element (MAC order independent)");
    check(mt7922_sae_make_commit(&a, r1, m1) == 0 && mt7922_sae_make_commit(&b, r2, m2) == 0 &&
          mt7922_sae_build_commit(&a, 0, 0, ca, sizeof(ca), &na) == 0 && na == 104 &&
          ca[0] == 3 && ca[2] == 1 && ca[4] == 0 && ca[6] == 19 &&
          mt7922_sae_build_commit(&b, 0, 0, cb, sizeof(cb), &nb) == 0 && (nbc = nb) == 104,
          "Commit frame body: alg 3, seq 1, status 0, group 19, 104 bytes");
    check(mt7922_sae_process_commit(&a, cb + 6, nb - 6) == 0 && mt7922_sae_process_commit(&b, ca + 6, na - 6) == 0 &&
          memcmp(a.pmk, b.pmk, 32) == 0 && memcmp(a.kck, b.kck, 32) == 0 && memcmp(a.pmkid, b.pmkid, 16) == 0,
          "station and simulated AP agree on KCK, PMK and PMKID");
    check(mt7922_sae_build_confirm(&a, fa, sizeof(fa), &na) == 0 && na == 40 && fa[2] == 2 && fa[6] == 1 &&
          mt7922_sae_build_confirm(&b, fb, sizeof(fb), &nb) == 0 &&
          mt7922_sae_verify_confirm(&a, fb + 6, nb - 6) == 0 && mt7922_sae_verify_confirm(&b, fa + 6, na - 6) == 0,
          "Confirm (seq 2, send-confirm 1) verified on both sides");
    fb[20] ^= 0x01;
    check(mt7922_sae_verify_confirm(&a, fb + 6, nb - 6) != 0, "manipulated Confirm is rejected");
    mt7922_sae_derive_pwe(&c, ma, mb, (const MT7922_FW_U8 *)"falsch-2026", 11);
    mt7922_sae_make_commit(&c, r1, m1);
    mt7922_sae_build_commit(&c, 0, 0, ca, sizeof(ca), &na);
    mt7922_sae_process_commit(&b, ca + 6, na - 6);
    mt7922_sae_build_confirm(&c, fa, sizeof(fa), &na);
    check(mt7922_sae_process_commit(&c, cb + 6, nbc - 6) == 0 && mt7922_sae_build_confirm(&c, fa, sizeof(fa), &na) == 0 &&
          mt7922_sae_verify_confirm(&b, fa + 6, na - 6) != 0, "wrong password: the AP rejects our Confirm");
    mt7922_sae_build_commit(&a, 0, 0, ca, sizeof(ca), &na);
    check(mt7922_sae_process_commit(&a, ca + 6, na - 6) == -6, "reflected own Commit is rejected");
    nbc = 0;
    memcpy(bad, cb + 6, 98); bad[97] ^= 0x01;
    check(mt7922_sae_process_commit(&a, bad, 98) == -5, "element not on the curve is rejected");
    memcpy(bad, cb + 6, 98); memset(bad + 2, 0, 32); bad[33] = 1;
    check(mt7922_sae_process_commit(&a, bad, 98) == -4, "scalar 1 (outside 1 < s < r) is rejected");
    memcpy(bad, cb + 6, 98); bad[0] = 20;
    check(mt7922_sae_process_commit(&a, bad, 98) == -3, "other group (20) is rejected");
    memset(r1, 0xFF, 32);
    check(mt7922_sae_make_commit(&a, r1, m1) == -2, "random value >= r is refused (caller draws again)");
    {
        static const MT7922_FW_U8 tok[4] = { 0xAA, 0xBB, 0xCC, 0xDD };
        mt7922_sae_make_commit(&a, r2, m1);
        check(mt7922_sae_build_commit(&a, tok, 4, ca, sizeof(ca), &na) == 0 && na == 108 &&
              memcmp(ca + 8, tok, 4) == 0, "anti-clogging token placed after the group");
    }
    {   /* R0.9.9.4: hash-to-element */
        static const MT7922_FW_U8 sta[6] = { 0xe8, 0x65, 0x38, 0x70, 0x7a, 0x6f }, ap[6] = { 0x4a, 0xca, 0x71, 0x2f, 0x4e, 0xdf };
        MT7922_FW_U8 xy[64];
        MT7922_FW_U32 i2;
        check(mt7922_sae_derive_pwe_h2e(&a, sta, ap, (const MT7922_FW_U8 *)"Testnetz", 8,
                                        (const MT7922_FW_U8 *)"Kennwort-2026", 13, 0, 0) == 0 && a.h2e == 1,
              "H2E: PT/PWE derived from SSID and password");
        mt7922_sae_pwe_bytes(&a, xy);
        check(hexeq(xy, "e662fc84c4e38f38949adc31237e9bd00c53f80ef547bd59b6adf1a1f020206f", 32) &&
              hexeq(xy + 32, "07617e005ded9e81bcdcad4cd62489294ce7cdd5297b2f2fa4c8ca924047ae0c", 32),
              "H2E PWE (no identifier) matches the Python reference");
        mt7922_sae_make_commit(&a, r2, m1);
        (void)i2;
        check(mt7922_sae_selftest() == 0, "H2E PWE = IEEE 802.11 vector (SSID byteme, identifier psk4internet) inside the self test");
        mt7922_sae_derive_pwe_h2e(&b, ap, sta, (const MT7922_FW_U8 *)"Testnetz", 8,
                                  (const MT7922_FW_U8 *)"Kennwort-2026", 13, 0, 0);
        mt7922_sae_make_commit(&b, r2, m2);
        check(mt7922_sae_build_commit(&a, 0, 0, ca, sizeof(ca), &na) == 0 && ca[4] == 126 && ca[5] == 0 &&
              mt7922_sae_build_commit(&b, 0, 0, cb, sizeof(cb), &nb) == 0 && cb[4] == 126,
              "H2E Commit carries status 126 (SAE_HASH_TO_ELEMENT)");
        check(mt7922_sae_process_commit(&a, cb + 6, nb - 6) == 0 && mt7922_sae_process_commit(&b, ca + 6, na - 6) == 0 &&
              memcmp(a.pmk, b.pmk, 32) == 0 && mt7922_sae_build_confirm(&a, fa, sizeof(fa), &na) == 0 &&
              mt7922_sae_verify_confirm(&b, fa + 6, na - 6) == 0, "H2E: station and AP agree on PMK, Confirm verified");
    }
    mt7922_sae_clear(&a);
    check(a.have_pwe == 0 && a.pmk[0] == 0 && a.kck[5] == 0, "SAE state wiped after use");
}

static void TestHandshake(void)
{
    static MT7922_WPA_SUPPLICANT s;
    static const MT7922_FW_U8 aa[6] = { 0x9a, 0x7c, 0x1e, 0x40, 0x5b, 0x01 }, spa[6] = { 0xe8, 0x65, 0x38, 0x70, 0x7a, 0x6f };
    MT7922_FW_U8 f[300], out[300], anonce[32], ptk[48], kde[64], wrapped[72], gtk[16], igtk[16], ngtk[32], rep[8];
    MT7922_FW_U32 n, olen, glen, gidx;
    int r, have;
    unsigned i;
    memset(&s, 0, sizeof(s));
    for (i = 0; i < 32; ++i) { s.pmk[i] = (MT7922_FW_U8)(0x40 + i); s.snonce[i] = (MT7922_FW_U8)(i * 9); anonce[i] = (MT7922_FW_U8)(200 - i); }
    for (i = 0; i < 16; ++i) { gtk[i] = (MT7922_FW_U8)(0x10 + i); igtk[i] = (MT7922_FW_U8)(0xA0 + i); }
    memcpy(s.aa, aa, 6); memcpy(s.spa, spa, 6);
    s.akm = 8;
    mt7922_wpa_rsn_ie(s.rsn_ie, 8, 0x00C0); s.rsn_ie_length = 22;
    n = ApKey(f, 0x0088, 1, anonce, 0, 0, 0);
    r = mt7922_wpa_supplicant_rx(&s, f, n, out, sizeof(out), &olen);
    mt7922_wpa_derive_ptk_akm(8, s.pmk, aa, spa, anonce, s.snonce, ptk);
    check(r == MT7922_WPA_RX_MSG2_READY && memcmp(ptk, s.ptk, 48) == 0, "AKM 8 message 1/4 -> PTK by KDF-SHA256");
    check((out[6] & 7) == 0 && (out[6] & 0x08) && mt7922_wpa_verify_mic_ver(out, olen, ptk, 0) == 0 &&
          mt7922_wpa_verify_mic(out, olen, ptk) != 0 && out[98] == 22 && out[99 + 19] == 8,
          "message 2/4: descriptor 0, AES-CMAC MIC, RSN IE with AKM 8");
    /* message 3/4: GTK KDE + IGTK KDE (key 4, IPN 1) + padding, AES key wrap */
    memset(kde, 0, sizeof(kde));
    kde[0] = 0xDD; kde[1] = 22; kde[2] = 0x00; kde[3] = 0x0F; kde[4] = 0xAC; kde[5] = 0x01; kde[6] = 1;
    memcpy(kde + 8, gtk, 16);
    kde[24] = 0xDD; kde[25] = 28; kde[26] = 0x00; kde[27] = 0x0F; kde[28] = 0xAC; kde[29] = 0x09;
    kde[30] = 4; kde[31] = 0; kde[32] = 1;
    memcpy(kde + 38, igtk, 16);
    kde[54] = 0xDD;
    Wrap(ptk + 16, 7, kde, wrapped);
    n = ApKey(f, 0x13C8, 2, anonce, wrapped, 64, ptk);
    r = mt7922_wpa_supplicant_rx(&s, f, n, out, sizeof(out), &olen);
    check(r == MT7922_WPA_RX_MSG4_READY && s.gtk_length == 16 && s.gtk_index == 1 && memcmp(s.gtk, gtk, 16) == 0,
          "message 3/4: CMAC verified, GTK index 1 unwrapped");
    check(s.have_igtk && s.igtk_index == 4 && memcmp(s.igtk, igtk, 16) == 0, "message 3/4: IGTK (key 4) for PMF extracted");
    check((out[6] & 7) == 0 && (out[5] & 0x03) == 0x03 && mt7922_wpa_verify_mic_ver(out, olen, ptk, 0) == 0,
          "message 4/4: secure, descriptor 0, CMAC MIC");
    f[120] ^= 1;
    check(mt7922_wpa_verify_mic_ver(f, n, ptk, 0) != 0, "manipulated message 3/4 fails the CMAC check");
    /* group key handshake 1/2 with descriptor 0 (driver rekey path) */
    for (i = 0; i < 16; ++i) gtk[i] = (MT7922_FW_U8)(0x70 + i);
    memcpy(kde + 8, gtk, 16); kde[6] = 2;
    Wrap(ptk + 16, 7, kde, wrapped);
    n = ApKey(f, 0x1380, 3, 0, wrapped, 64, ptk);
    memcpy(rep, s.replay, 8); have = 1;
    r = mt7922_wpa_group_rx_ver(2, ptk, rep, &have, f, n, out, sizeof(out), &olen, ngtk, &glen, &gidx);
    check(r == 0, "group message with descriptor 0 is ignored by the WPA2 (version 2) path");
    r = mt7922_wpa_group_rx_ver(0, ptk, rep, &have, f, n, out, sizeof(out), &olen, ngtk, &glen, &gidx);
    check(r == 1 && gidx == 2 && glen == 16 && memcmp(ngtk, gtk, 16) == 0 &&
          mt7922_wpa_verify_mic_ver(out, olen, ptk, 0) == 0 && (out[6] & 7) == 0,
          "group key 1/2 -> 2/2 with CMAC (SAE rekey in the driver)");
    r = mt7922_wpa_group_rx_ver(0, ptk, rep, &have, f, n, out, sizeof(out), &olen, ngtk, &glen, &gidx);
    check(r == -2, "replayed group message is rejected");
}

int main(void)
{
    TestPrimitives();
    TestSae();
    TestHandshake();
    printf("test_sae: %s (%d failures)\n", failures ? "FAILED" : "ALL PASS", failures);
    return failures ? 1 : 0;
}
