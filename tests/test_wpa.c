/* (c) Sigurd Fastenrath - 2026
 * R0.9.2.1 host tests: WPA2-PSK primitives and a complete 4-way handshake
 * against an independent Python (hashlib/hmac/cryptography) reference. */
#include <stdio.h>
#include <string.h>
#include "mt7922_wpa.h"
#include "wpa_vectors.h"

static int failures = 0;
static void check(int ok, const char *label)
{
    printf("%s: %s\n", ok ? "PASS" : "FAIL", label);
    if (!ok) ++failures;
}

#define Check(label, cond) check((cond), (label))
static int hexeq(const MT7922_FW_U8 *b, const char *hex, unsigned n)
{
    unsigned i, v;
    for (i = 0; i < n; ++i) {
        if (sscanf(hex + 2 * i, "%2x", &v) != 1 || b[i] != (MT7922_FW_U8)v) return 0;
    }
    return 1;
}


/* R0.9.5.2: RFC 3394 AES key wrap for building a group message in the test */
static void TestWrap(const MT7922_FW_U8 kek[16], MT7922_FW_U32 n, const MT7922_FW_U8 *plain, MT7922_FW_U8 *out)
{
    MT7922_FW_U8 a[8], b[16], r[64][8];
    MT7922_FW_U32 i, j, t;
    memset(a, 0xA6, 8);
    for (i = 0; i < n; ++i) memcpy(r[i], plain + 8 * i, 8);
    for (j = 0; j < 6; ++j)
        for (i = 0; i < n; ++i) {
            memcpy(b, a, 8); memcpy(b + 8, r[i], 8);
            mt7922_aes128_encrypt(kek, b, b);
            t = n * j + i + 1;
            memcpy(a, b, 8); a[7] ^= (MT7922_FW_U8)(t & 0xFF); a[6] ^= (MT7922_FW_U8)((t >> 8) & 0xFF);
            memcpy(r[i], b + 8, 8);
        }
    memcpy(out, a, 8);
    for (i = 0; i < n; ++i) memcpy(out + 8 + 8 * i, r[i], 8);
}

static MT7922_FW_U32 BuildGroupMsg1(MT7922_FW_U8 *f, const MT7922_FW_U8 ptk[48], MT7922_FW_U8 replayLow,
                                    const MT7922_FW_U8 gtk[16], MT7922_FW_U8 idx)
{
    MT7922_FW_U8 kde[32], mic[20];
    MT7922_FW_U32 len;
    memset(kde, 0, sizeof(kde));
    kde[0] = 0xDD; kde[1] = 22; kde[2] = 0x00; kde[3] = 0x0F; kde[4] = 0xAC; kde[5] = 0x01;
    kde[6] = idx; kde[7] = 0; memcpy(kde + 8, gtk, 16); kde[24] = 0xDD;   /* padding to 32 */
    memset(f, 0, 160);
    f[0] = 2; f[1] = 3;
    f[4] = 2;
    f[5] = 0x13; f[6] = 0x82;            /* ENCDATA|SECURE|MIC + ACK|VER2 */
    f[8] = 16;
    f[16] = replayLow;
    f[97] = 0; f[98] = 40;
    TestWrap(ptk + 16, 4, kde, f + 99);
    len = 99 + 40;
    f[2] = (MT7922_FW_U8)((len - 4) >> 8); f[3] = (MT7922_FW_U8)((len - 4) & 0xFF);
    mt7922_hmac_sha1(ptk, 16, f, len, mic);
    memcpy(f + 81, mic, 16);
    return len;
}

int main(void)
{
    MT7922_FW_U8 h[20], pmk[32], out[64], ptk[48], buf[256], gtk[32], plain[24];
    MT7922_FW_U8 key0b[20], aeskey[16], aesin[16], aesout[16], back[16], ie[22];
    MT7922_FW_U32 len, glen, gidx, i;
    MT7922_WPA_EAPOL_KEY k;
    static const MT7922_FW_U8 kek3394[16] = {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15};
    static const MT7922_FW_U8 wrapped3394[24] = {0x1F,0xA6,0x8B,0x0A,0x81,0x12,0xB4,0x47,
        0xAE,0xF3,0x4B,0xD8,0xFB,0x5A,0x7B,0x82,0x9D,0x3E,0x86,0x23,0x71,0xD2,0xCF,0xE5};

    mt7922_sha1((const MT7922_FW_U8 *)"abc", 3, h);
    check(hexeq(h, "a9993e364706816aba3e25717850c26c9cd0d89d", 20), "SHA-1(\"abc\") FIPS 180");
    mt7922_sha1((const MT7922_FW_U8 *)"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 56, h);
    check(hexeq(h, "84983e441c3bd26ebaae4aa1f95129e5e54670f1", 20), "SHA-1 56-byte two-block vector");
    memset(key0b, 0x0b, 20);
    mt7922_hmac_sha1(key0b, 20, (const MT7922_FW_U8 *)"Hi There", 8, h);
    check(hexeq(h, "b617318655057264e28bc0b6fb378c8ef146be00", 20), "HMAC-SHA1 RFC 2202 case 1");
    check(mt7922_wpa_psk("password", (const MT7922_FW_U8 *)"IEEE", 4, pmk) == 0 &&
          hexeq(pmk, "f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e", 32),
          "PSK = PBKDF2(\"password\", \"IEEE\") IEEE 802.11 test vector");
    check(mt7922_wpa_psk("short", (const MT7922_FW_U8 *)"IEEE", 4, pmk) != 0,
          "passphrase shorter than 8 characters is refused");
    mt7922_wpa_prf_sha1(key0b, 20, "prefix", (const MT7922_FW_U8 *)"Hi There", 8, out, 64);
    check(hexeq(out, "bcd4c650b30b9684951829e0d75f9d54b862175ed9f00606e17d8da35402ffee"
                     "75df78c3d31e0f889f012120c0862beb67753e7439ae242edb8373698356cf5a", 64),
          "IEEE 802.11 PRF-512 test vector");
    for (i = 0; i < 16UL; ++i) aeskey[i] = (MT7922_FW_U8)i;
    for (i = 0; i < 16UL; ++i) aesin[i] = (MT7922_FW_U8)(i * 0x11U);
    mt7922_aes128_encrypt(aeskey, aesin, aesout);
    check(memcmp(aesout, kAesOut, 16) == 0 &&
          hexeq(aesout, "69c4e0d86a7b0430d8cdb78070b4c55a", 16), "AES-128 FIPS-197 C.1 encrypt");
    mt7922_aes128_decrypt(aeskey, aesout, back);
    check(memcmp(back, aesin, 16) == 0, "AES-128 decrypt inverts encrypt");
    check(mt7922_aes_unwrap(kek3394, 2, wrapped3394, plain) == 0 &&
          hexeq(plain, "00112233445566778899aabbccddeeff", 16), "AES key unwrap RFC 3394 4.1");
    {
        MT7922_FW_U8 bad[24];
        memcpy(bad, wrapped3394, 24); bad[3] ^= 1;
        check(mt7922_aes_unwrap(kek3394, 2, bad, plain) != 0, "AES key unwrap rejects a corrupted block (IV check)");
    }
    mt7922_wpa_default_rsn_ie(ie);
    check(memcmp(ie, kRsn, 22) == 0, "RSN IE: CCMP group/pairwise, PSK AKM");
    check(mt7922_wpa_psk("geheim123", (const MT7922_FW_U8 *)"AndroidAPD947", 13, pmk) == 0 &&
          memcmp(pmk, kPmk, 32) == 0, "PMK for AndroidAPD947 equals Python reference");
    mt7922_wpa_derive_ptk(pmk, kAa, kSpa, kAnonce, kSnonce, ptk);
    check(memcmp(ptk, kPtk, 48) == 0, "PTK (KCK|KEK|TK) equals Python reference");
    check(mt7922_wpa_build_msg2(buf, sizeof(buf), kR1, kSnonce, ie, 22, ptk, &len) == 0 &&
          len == sizeof(kMsg2) && memcmp(buf, kMsg2, len) == 0,
          "EAPOL msg 2/4 byte-identical to reference (key info 0x010A, SNonce, RSN IE, MIC)");
    check(mt7922_wpa_parse_eapol_key(kMsg3, sizeof(kMsg3), &k) == 0 &&
          k.key_info == 0x13CAU && memcmp(k.nonce, kAnonce, 32) == 0 &&
          k.frame_length == sizeof(kMsg3), "msg 3/4 parses: ACK|MIC|Secure|Install|Pairwise|EncData");
    check(mt7922_wpa_verify_mic(kMsg3, sizeof(kMsg3), ptk) == 0, "msg 3/4 MIC verifies with KCK");
    {
        MT7922_FW_U8 bad[256];
        memcpy(bad, kMsg3, sizeof(kMsg3)); bad[30] ^= 1;
        check(mt7922_wpa_verify_mic(bad, sizeof(kMsg3), ptk) != 0, "tampered msg 3/4 fails the MIC check");
    }
    check(mt7922_wpa_extract_gtk(k.key_data, k.key_data_length, ptk + 16, gtk, &glen, &gidx) == 0 &&
          glen == 16UL && gidx == 1UL && memcmp(gtk, kGtk, 16) == 0,
          "GTK KDE unwrapped with KEK: key index 1, 16-byte GTK");
    check(mt7922_wpa_build_msg4(buf, sizeof(buf), kR2, ptk, &len) == 0 &&
          len == sizeof(kMsg4) && memcmp(buf, kMsg4, len) == 0,
          "EAPOL msg 4/4 byte-identical to reference (key info 0x030A, MIC)");
    {
        static MT7922_WPA_SUPPLICANT sup;
        MT7922_FW_U8 reply[512];
        MT7922_FW_U32 rlen;
        int r;
        memset(&sup, 0, sizeof(sup));
        memcpy(sup.pmk, kPmk, 32); memcpy(sup.aa, kAa, 6); memcpy(sup.spa, kSpa, 6);
        memcpy(sup.snonce, kSnonce, 32); memcpy(sup.rsn_ie, kRsn, 22); sup.rsn_ie_length = 22;
        r = mt7922_wpa_supplicant_rx(&sup, kMsg1, sizeof(kMsg1), reply, sizeof(reply), &rlen);
        check(r == MT7922_WPA_RX_MSG2_READY && rlen == sizeof(kMsg2) && memcmp(reply, kMsg2, rlen) == 0,
              "supplicant: msg 1/4 -> msg 2/4 identical to the reference");
        r = mt7922_wpa_supplicant_rx(&sup, kMsg1, sizeof(kMsg1), reply, sizeof(reply), &rlen);
        check(r < 0, "supplicant: replayed msg 1/4 (same replay counter) is rejected");
        r = mt7922_wpa_supplicant_rx(&sup, kMsg3, sizeof(kMsg3), reply, sizeof(reply), &rlen);
        check(r == MT7922_WPA_RX_MSG4_READY && rlen == sizeof(kMsg4) && memcmp(reply, kMsg4, rlen) == 0 &&
              sup.done && memcmp(sup.ptk + 32, kPtk + 32, 16) == 0 &&
              sup.gtk_length == 16UL && sup.gtk_index == 1UL && memcmp(sup.gtk, kGtk, 16) == 0,
              "supplicant: msg 3/4 -> msg 4/4, TK and GTK (index 1) ready for installation");
    }
    {
        /* R0.9.5.2: group key handshake */
        static MT7922_FW_U8 ptk[48], f[200], out[200], gtk[32], g1[16], replay[8];
        MT7922_FW_U32 n, olen = 0, glen = 0, gidx = 0, i;
        int have = 1, r;
        for (i = 0; i < 48; ++i) ptk[i] = (MT7922_FW_U8)(i * 7 + 3);
        for (i = 0; i < 16; ++i) g1[i] = (MT7922_FW_U8)(0xC0 + i);
        memset(replay, 0, 8); replay[7] = 2;     /* last counter from the 4-way handshake */
        n = BuildGroupMsg1(f, ptk, 3, g1, 2);
        r = mt7922_wpa_group_rx(ptk, replay, &have, f, n, out, sizeof(out), &olen, gtk, &glen, &gidx);
        Check("group 1/2: MIC ok, GTK unwrapped (index 2), reply 2/2 built", r == 1 && glen == 16 && gidx == 2 &&
              memcmp(gtk, g1, 16) == 0 && olen == 99 && out[5] == 0x03 && out[6] == 0x02 && out[16] == 3);
        r = mt7922_wpa_verify_mic(out, olen, ptk);
        Check("group 2/2 carries a valid MIC and no key data", r == 0 && out[97] == 0 && out[98] == 0);
        r = mt7922_wpa_group_rx(ptk, replay, &have, f, n, out, sizeof(out), &olen, gtk, &glen, &gidx);
        Check("group 1/2 replayed -> refused", r == -2);
        n = BuildGroupMsg1(f, ptk, 4, g1, 1);
        f[90] ^= 1;
        r = mt7922_wpa_group_rx(ptk, replay, &have, f, n, out, sizeof(out), &olen, gtk, &glen, &gidx);
        Check("group 1/2 with a wrong MIC -> refused", r == -6);
        f[90] ^= 1; f[6] = 0x8A;                  /* pairwise bit: not a group message */
        r = mt7922_wpa_group_rx(ptk, replay, &have, f, n, out, sizeof(out), &olen, gtk, &glen, &gidx);
        Check("pairwise frame is not taken as group message", r == 0);
    }
    if (failures) { printf("WPA tests: %d failure(s)\n", failures); return 1; }
    printf("All WPA tests passed.\n");
    return 0;
}
