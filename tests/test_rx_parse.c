/* (c) Sigurd Fastenrath - 2026 */
#include <stdio.h>
#include <string.h>
#include "mt7922_rx_parse.h"

#define TEST_RXD_GROUP1 0x00000800UL
#define TEST_RXD_GROUP2 0x00001000UL
#define TEST_RXD_GROUP3 0x00002000UL
#define TEST_RXD_GROUP4 0x00004000UL
#define TEST_RXD_GROUP5 0x00008000UL

static void Put16(unsigned char *p, unsigned short value)
{
    p[0] = (unsigned char)(value & 0xFFU);
    p[1] = (unsigned char)((value >> 8) & 0xFFU);
}

static void Put32(unsigned char *p, unsigned long value)
{
    p[0] = (unsigned char)(value & 0xFFUL);
    p[1] = (unsigned char)((value >> 8) & 0xFFUL);
    p[2] = (unsigned char)((value >> 16) & 0xFFUL);
    p[3] = (unsigned char)((value >> 24) & 0xFFUL);
}

static unsigned long MakeBeaconWithAkms(unsigned char *raw,
                                         unsigned short frameControl,
                                         int withGroup5,
                                         unsigned char pairwiseCipherType,
                                         const unsigned char *akmTypes,
                                         unsigned char akmCount,
                                         unsigned short rsnCapabilities)
{
    unsigned long frameOffset;
    unsigned long ie;
    unsigned long rsnStart;
    unsigned char rsnLength;
    static const unsigned char bssid[6] = { 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 };
    static const unsigned char ssid[] = "PhoneAP";
    unsigned int i;

    memset(raw, 0, 512U);
    Put32(raw + 4, TEST_RXD_GROUP1 | TEST_RXD_GROUP2 | TEST_RXD_GROUP3 |
                         TEST_RXD_GROUP4 | (withGroup5 ? TEST_RXD_GROUP5 : 0UL));
    Put32(raw + 8, 1UL << 14); /* RXD2 header offset: two-byte pad */
    frameOffset = 24UL + 16UL + 16UL + 8UL + 8UL +
                  (withGroup5 ? 72UL : 0UL) + 2UL;
    Put16(raw + frameOffset, frameControl);
    for (i = 0U; i < 6U; ++i)
        raw[frameOffset + 16UL + i] = bssid[i];
    if (withGroup5) {
        raw[24UL + 16UL + 16UL + 8UL + 8UL + 24UL] = 130U;
    } else {
        raw[24UL + 16UL + 16UL + 8UL + 4UL] = 130U;
    }

    ie = frameOffset + 36UL;
    raw[ie++] = 0U;
    raw[ie++] = (unsigned char)(sizeof(ssid) - 1U);
    memcpy(raw + ie, ssid, sizeof(ssid) - 1U);
    ie += sizeof(ssid) - 1U;
    raw[ie++] = 3U;
    raw[ie++] = 1U;
    raw[ie++] = 6U;
    raw[ie++] = 48U;
    rsnStart = ie + 1UL;
    rsnLength = (unsigned char)(16U + (unsigned int)akmCount * 4U);
    raw[ie++] = rsnLength;
    Put16(raw + ie, 1U); ie += 2UL;
    raw[ie++] = 0x00U; raw[ie++] = 0x0FU; raw[ie++] = 0xACU; raw[ie++] = 4U;
    Put16(raw + ie, 1U); ie += 2UL;
    raw[ie++] = 0x00U; raw[ie++] = 0x0FU; raw[ie++] = 0xACU;
    raw[ie++] = pairwiseCipherType;
    Put16(raw + ie, akmCount); ie += 2UL;
    for (i = 0U; i < (unsigned int)akmCount; ++i) {
        raw[ie++] = 0x00U; raw[ie++] = 0x0FU; raw[ie++] = 0xACU;
        raw[ie++] = akmTypes[i];
    }
    Put16(raw + ie, rsnCapabilities); ie += 2UL;
    (void)rsnStart;
    return ie;
}

static unsigned long MakeBeacon(unsigned char *raw, unsigned short frameControl,
                                int withGroup5)
{
    static const unsigned char psk[] = { 2U };
    return MakeBeaconWithAkms(raw, frameControl, withGroup5, 4U, psk, 1U, 0U);
}

/* Convert the 2.4-GHz DS Parameter Set in a synthetic Beacon to the
 * 5-GHz HT Operation primary-channel field. 5-GHz beacons commonly carry
 * HT Operation but omit DS Parameter Set. */
static unsigned long Make5GHzBeacon(unsigned char *raw)
{
    unsigned long length;
    unsigned long frameOffset;
    unsigned long ie;
    unsigned long insertAt;

    length = MakeBeacon(raw, 0x0080U, 1);
    frameOffset = 146UL;
    ie = frameOffset + 36UL;
    while (ie + 2UL < length) {
        unsigned char tag;
        unsigned char tagLength;
        tag = raw[ie];
        tagLength = raw[ie + 1UL];
        if (tag == 3U && tagLength == 1U) {
            insertAt = ie + 3UL;
            memmove(raw + ie + 24UL, raw + insertAt, length - insertAt);
            raw[ie] = 61U;       /* HT Operation */
            raw[ie + 1UL] = 22U;
            memset(raw + ie + 2UL, 0, 22UL);
            raw[ie + 2UL] = 36U;  /* primary 5-GHz channel */
            return length + 21UL;
        }
        ie += 2UL + (unsigned long)tagLength;
    }
    return 0UL;
}

int main(void)
{
    unsigned char raw[512];
    unsigned long length;
    MT7922_RX_BEACON_INFO info;
    int rc;
    static const unsigned char sae[] = { 8U };
    static const unsigned char psk[] = { 2U };
    static const unsigned char ftSae[] = { 9U };
    static const unsigned char wpa2Enterprise[] = { 1U };
    static const unsigned char suiteB[] = { 11U };
    static const unsigned char transition[] = { 2U, 8U };
    static const unsigned char suiteB192[] = { 12U };
    static const unsigned char owe[] = { 18U };

    length = MakeBeacon(raw, 0x0080U, 1);
    rc = mt7922_rx_parse_beacon(raw, (MT7922_FW_U32)length, &info);
    if (rc != 1) { puts("FAIL: valid beacon not recognized"); return 1; }
    if (info.frame_offset != 146UL || info.channel != 6U ||
        info.ssid_length != 7U || strcmp((const char *)info.ssid, "PhoneAP") != 0) {
        puts("FAIL: frame offset / SSID / channel decode"); return 2;
    }
    if (info.bssid[0] != 0x02U || info.bssid[5] != 0x55U) {
        puts("FAIL: BSSID decode"); return 3;
    }
    if (info.rsn_present == 0U || info.wpa2_psk == 0U ||
        info.ccmp_pairwise == 0U ||
        strcmp(mt7922_rx_security_name(&info), "WPA2-Personal/PSK-CCMP") != 0 ||
        strcmp(mt7922_rx_cipher_name(&info), "CCMP") != 0) {
        puts("FAIL: WPA2-Personal/PSK-CCMP decode"); return 4;
    }
    if (info.signal_valid == 0U || info.rcpi != 130U || info.rssi_dbm != -45) {
        puts("FAIL: RCPI/RSSI decode"); return 5;
    }

    length = Make5GHzBeacon(raw);
    if (length == 0UL ||
        mt7922_rx_parse_beacon(raw, (MT7922_FW_U32)length, &info) != 1 ||
        info.channel != 36U) {
        puts("FAIL: 5-GHz HT Operation primary channel 36 decode"); return 21;
    }

    length = MakeBeacon(raw, 0x0050U, 1);
    if (mt7922_rx_parse_beacon(raw, (MT7922_FW_U32)length, &info) != 1) {
        puts("FAIL: probe response not recognized"); return 6;
    }

    length = MakeBeacon(raw, 0x0008U, 1);
    if (mt7922_rx_parse_beacon(raw, (MT7922_FW_U32)length, &info) != 0) {
        puts("FAIL: data frame incorrectly recognized as BSS beacon"); return 7;
    }

    length = MakeBeacon(raw, 0x0080U, 1);
    if (mt7922_rx_parse_beacon(raw, (MT7922_FW_U32)(length - 2UL), &info) != -1) {
        puts("FAIL: truncated IE tail not rejected"); return 8;
    }

    length = MakeBeacon(raw, 0x0080U, 0);
    if (mt7922_rx_parse_beacon(raw, (MT7922_FW_U32)length, &info) != 1 ||
        info.signal_valid == 0U || info.rcpi != 130U || info.rssi_dbm != -45) {
        puts("FAIL: Group 3 RCPI fallback without Group 5"); return 9;
    }

    length = MakeBeaconWithAkms(raw, 0x0080U, 1, 10U, psk, 1U, 0U);
    if (mt7922_rx_parse_beacon(raw, (MT7922_FW_U32)length, &info) != 1 ||
        info.ccmp256_pairwise == 0U ||
        strcmp(mt7922_rx_cipher_name(&info), "CCMP-256") != 0) {
        puts("FAIL: CCMP-256 pairwise cipher detection"); return 18;
    }
    length = MakeBeaconWithAkms(raw, 0x0080U, 1, 8U, psk, 1U, 0U);
    if (mt7922_rx_parse_beacon(raw, (MT7922_FW_U32)length, &info) != 1 ||
        info.gcmp_pairwise == 0U ||
        strcmp(mt7922_rx_cipher_name(&info), "GCMP") != 0) {
        puts("FAIL: GCMP pairwise cipher detection"); return 19;
    }
    length = MakeBeaconWithAkms(raw, 0x0080U, 1, 9U, psk, 1U, 0U);
    if (mt7922_rx_parse_beacon(raw, (MT7922_FW_U32)length, &info) != 1 ||
        info.gcmp256_pairwise == 0U ||
        strcmp(mt7922_rx_cipher_name(&info), "GCMP-256") != 0) {
        puts("FAIL: GCMP-256 pairwise cipher detection"); return 20;
    }

    length = MakeBeaconWithAkms(raw, 0x0080U, 1, 4U, sae, 1U, 0x00C0U);
    if (mt7922_rx_parse_beacon(raw, (MT7922_FW_U32)length, &info) != 1 ||
        info.wpa3_sae == 0U || info.wpa2_psk != 0U ||
        info.rsn_mfpc == 0U || info.rsn_mfpr == 0U ||
        strcmp(mt7922_rx_security_name(&info), "WPA3-Personal/SAE") != 0 ||
        strcmp(mt7922_rx_pmf_name(&info), "required") != 0) {
        puts("FAIL: WPA3-Personal SAE / PMF detection"); return 10;
    }

    length = MakeBeaconWithAkms(raw, 0x0080U, 1, 4U, ftSae, 1U, 0x0080U);
    if (mt7922_rx_parse_beacon(raw, (MT7922_FW_U32)length, &info) != 1 ||
        info.wpa3_sae == 0U || info.rsn_mfpc == 0U ||
        strcmp(mt7922_rx_security_name(&info), "WPA3-Personal/SAE") != 0) {
        puts("FAIL: WPA3 FT-SAE detection"); return 14;
    }

    length = MakeBeaconWithAkms(raw, 0x0080U, 1, 4U, sae, 1U, 0U);
    if (mt7922_rx_parse_beacon(raw, (MT7922_FW_U32)length, &info) != 1 ||
        info.wpa3_sae == 0U || info.rsn_mfpc != 0U ||
        strcmp(mt7922_rx_security_name(&info),
               "RSN/SAE-AKM (PMF fehlt; WPA3 nicht bestaetigt)") != 0) {
        puts("FAIL: SAE without PMF must not be called WPA3"); return 15;
    }

    length = MakeBeaconWithAkms(raw, 0x0080U, 1, 4U, wpa2Enterprise, 1U, 0U);
    if (mt7922_rx_parse_beacon(raw, (MT7922_FW_U32)length, &info) != 1 ||
        info.wpa2_enterprise == 0U ||
        strcmp(mt7922_rx_security_name(&info), "WPA2-Enterprise/802.1X") != 0) {
        puts("FAIL: WPA2 Enterprise detection"); return 16;
    }

    length = MakeBeaconWithAkms(raw, 0x0080U, 1, 4U, suiteB, 1U, 0x0080U);
    if (mt7922_rx_parse_beacon(raw, (MT7922_FW_U32)length, &info) != 1 ||
        info.wpa3_enterprise_suite_b == 0U ||
        strcmp(mt7922_rx_security_name(&info), "WPA3-Enterprise/Suite-B") != 0) {
        puts("FAIL: WPA3 Enterprise Suite-B detection"); return 17;
    }

    length = MakeBeaconWithAkms(raw, 0x0080U, 1, 4U, transition, 2U, 0x0080U);
    if (mt7922_rx_parse_beacon(raw, (MT7922_FW_U32)length, &info) != 1 ||
        info.wpa3_sae == 0U || info.wpa2_psk == 0U ||
        strcmp(mt7922_rx_security_name(&info), "WPA2/WPA3-Personal (PSK+SAE)") != 0) {
        puts("FAIL: WPA2/WPA3 transition-mode detection"); return 11;
    }

    length = MakeBeaconWithAkms(raw, 0x0080U, 1, 4U, suiteB192, 1U, 0x00C0U);
    if (mt7922_rx_parse_beacon(raw, (MT7922_FW_U32)length, &info) != 1 ||
        info.wpa3_enterprise_192 == 0U ||
        strcmp(mt7922_rx_security_name(&info), "WPA3-Enterprise/192-bit") != 0) {
        puts("FAIL: WPA3-Enterprise Suite-B-192 detection"); return 12;
    }

    length = MakeBeaconWithAkms(raw, 0x0080U, 1, 4U, owe, 1U, 0x0080U);
    if (mt7922_rx_parse_beacon(raw, (MT7922_FW_U32)length, &info) != 1 ||
        info.owe == 0U ||
        strcmp(mt7922_rx_security_name(&info), "OWE/Enhanced Open") != 0) {
        puts("FAIL: OWE detection"); return 13;
    }

    puts("PASS: RXD groups, Beacon/Probe Response, SSID/BSSID/channel (2.4-GHz DS and 5-GHz HT Operation), WPA2-PSK/Enterprise, WPA3-SAE/FT-SAE, WPA2/WPA3 transition, WPA3-Enterprise Suite-B/192, OWE, PMF, ciphers and Group 3/5 RCPI");
    return 0;
}
