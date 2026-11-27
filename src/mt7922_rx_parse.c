/* SPDX-License-Identifier: BSD-2-Clause */
/* (c) Sigurd Fastenrath - 2026 */
/* RXD and 802.11 Beacon/Probe-Response parser.
 * RXD group ordering/lengths follow Linux mt76 mt7921/mac.c; frame metadata
 * parsing is bounded and intentionally diagnostic-only (no scan/association). */
#include "mt7922_rx_parse.h"

#define MT7922_RXD_BASE_BYTES       24UL
#define MT7922_RXD_GROUP1           0x00000800UL
#define MT7922_RXD_GROUP2           0x00001000UL
#define MT7922_RXD_GROUP3           0x00002000UL
#define MT7922_RXD_GROUP4           0x00004000UL
#define MT7922_RXD_GROUP5           0x00008000UL
#define MT7922_RXD_HDR_OFFSET_MASK  0x0000C000UL
#define MT7922_RXD_HDR_OFFSET_SHIFT 14UL

static MT7922_FW_U16 ReadLe16(const MT7922_FW_U8 *p)
{
    return (MT7922_FW_U16)((MT7922_FW_U16)p[0] |
                           ((MT7922_FW_U16)p[1] << 8));
}

static MT7922_FW_U32 ReadLe32(const MT7922_FW_U8 *p)
{
    return (MT7922_FW_U32)p[0] |
           ((MT7922_FW_U32)p[1] << 8) |
           ((MT7922_FW_U32)p[2] << 16) |
           ((MT7922_FW_U32)p[3] << 24);
}

static int IsValidBssid(const MT7922_FW_U8 *address)
{
    unsigned int i;
    int allZero;
    int allOnes;

    allZero = 1;
    allOnes = 1;
    for (i = 0U; i < 6U; ++i) {
        if (address[i] != 0U) allZero = 0;
        if (address[i] != 0xFFU) allOnes = 0;
    }
    if (allZero || allOnes || (address[0] & 1U) != 0U) return 0;
    return 1;
}

static int IsRsnSuite(const MT7922_FW_U8 *suite, MT7922_FW_U8 type)
{
    return suite[0] == 0x00U && suite[1] == 0x0FU &&
           suite[2] == 0xACU && suite[3] == type;
}

static void ParseRsn(const MT7922_FW_U8 *data, MT7922_FW_U8 length,
                     MT7922_RX_BEACON_INFO *info)
{
    MT7922_FW_U32 offset;
    MT7922_FW_U16 count;
    MT7922_FW_U16 i;
    MT7922_FW_U16 capabilities;
    int psk;
    int enterprise;
    int sae;
    int suiteB;
    int suiteB192;
    int owe;
    int ccmp;
    int ccmp256;
    int gcmp;
    int gcmp256;

    if (length < 8U || ReadLe16(data) != 1U) return;

    offset = 2UL;
    /* Group cipher selector. */
    if (offset + 4UL > (MT7922_FW_U32)length) return;
    offset += 4UL;

    if (offset + 2UL > (MT7922_FW_U32)length) return;
    count = ReadLe16(data + offset);
    offset += 2UL;
    if (count == 0U ||
        (MT7922_FW_U32)count > ((MT7922_FW_U32)length - offset) / 4UL)
        return;

    ccmp = 0;
    ccmp256 = 0;
    gcmp = 0;
    gcmp256 = 0;
    for (i = 0U; i < count; ++i) {
        const MT7922_FW_U8 *suite = data + offset + (MT7922_FW_U32)i * 4UL;
        if (IsRsnSuite(suite, 4U)) ccmp = 1;
        else if (IsRsnSuite(suite, 10U)) ccmp256 = 1;
        else if (IsRsnSuite(suite, 8U)) gcmp = 1;
        else if (IsRsnSuite(suite, 9U)) gcmp256 = 1;
    }
    offset += (MT7922_FW_U32)count * 4UL;

    if (offset + 2UL > (MT7922_FW_U32)length) return;
    count = ReadLe16(data + offset);
    offset += 2UL;
    if (count == 0U ||
        (MT7922_FW_U32)count > ((MT7922_FW_U32)length - offset) / 4UL)
        return;

    psk = 0;
    enterprise = 0;
    sae = 0;
    suiteB = 0;
    suiteB192 = 0;
    owe = 0;
    for (i = 0U; i < count; ++i) {
        const MT7922_FW_U8 *suite = data + offset + (MT7922_FW_U32)i * 4UL;
        if (IsRsnSuite(suite, 2U)) info->akm_psk = 1U;            /* R0.9.9.3 */
        if (IsRsnSuite(suite, 6U)) info->akm_psk_sha256 = 1U;
        if (IsRsnSuite(suite, 8U)) info->akm_sae = 1U;
        if (IsRsnSuite(suite, 2U) || IsRsnSuite(suite, 4U) ||
            IsRsnSuite(suite, 6U) || IsRsnSuite(suite, 19U) ||
            IsRsnSuite(suite, 20U))
            psk = 1;
        else if (IsRsnSuite(suite, 8U) || IsRsnSuite(suite, 9U))
            sae = 1;
        else if (IsRsnSuite(suite, 1U) || IsRsnSuite(suite, 3U) ||
                 IsRsnSuite(suite, 5U) || IsRsnSuite(suite, 13U))
            enterprise = 1;
        else if (IsRsnSuite(suite, 11U))
            suiteB = 1;
        else if (IsRsnSuite(suite, 12U))
            suiteB192 = 1;
        else if (IsRsnSuite(suite, 18U))
            owe = 1;
    }
    offset += (MT7922_FW_U32)count * 4UL;

    capabilities = 0U;
    if (offset + 2UL <= (MT7922_FW_U32)length)
        capabilities = ReadLe16(data + offset);

    info->rsn_present = 1U;
    info->wpa2_psk = (MT7922_FW_U8)(psk != 0);
    info->wpa2_enterprise = (MT7922_FW_U8)(enterprise != 0);
    info->wpa3_sae = (MT7922_FW_U8)(sae != 0);
    info->wpa3_enterprise_suite_b = (MT7922_FW_U8)(suiteB != 0);
    info->wpa3_enterprise_192 = (MT7922_FW_U8)(suiteB192 != 0);
    info->owe = (MT7922_FW_U8)(owe != 0);
    info->rsn_mfpc = (MT7922_FW_U8)((capabilities & 0x0080U) != 0U);
    info->rsn_mfpr = (MT7922_FW_U8)((capabilities & 0x0040U) != 0U);
    info->ccmp_pairwise = (MT7922_FW_U8)(ccmp != 0);
    info->ccmp256_pairwise = (MT7922_FW_U8)(ccmp256 != 0);
    info->gcmp_pairwise = (MT7922_FW_U8)(gcmp != 0);
    info->gcmp256_pairwise = (MT7922_FW_U8)(gcmp256 != 0);
}

int mt7922_rx_frame_offset(const MT7922_FW_U8 *raw, MT7922_FW_U32 raw_length,
                           MT7922_FW_U32 *frame_offset)
{
    MT7922_FW_U32 rxd1, rxd2, off;
    if (raw == 0 || frame_offset == 0 || raw_length < MT7922_RXD_BASE_BYTES)
        return -1;
    rxd1 = ReadLe32(raw + 4UL);
    rxd2 = ReadLe32(raw + 8UL);
    off = MT7922_RXD_BASE_BYTES;
    if ((rxd1 & MT7922_RXD_GROUP4) != 0UL) off += 16UL;
    if ((rxd1 & MT7922_RXD_GROUP1) != 0UL) off += 16UL;
    if ((rxd1 & MT7922_RXD_GROUP2) != 0UL) off += 8UL;
    if ((rxd1 & MT7922_RXD_GROUP3) != 0UL) {
        off += 8UL;
        if ((rxd1 & MT7922_RXD_GROUP5) != 0UL) off += 72UL;
    }
    off += 2UL * ((rxd2 & MT7922_RXD_HDR_OFFSET_MASK) >> MT7922_RXD_HDR_OFFSET_SHIFT);
    if (off > raw_length || raw_length - off < 24UL) return -1;
    *frame_offset = off;
    return 0;
}

int mt7922_rx_parse_beacon(const MT7922_FW_U8 *raw,
                           MT7922_FW_U32 raw_length,
                           MT7922_RX_BEACON_INFO *info)
{
    MT7922_FW_U32 rxd1;
    MT7922_FW_U32 rxd2;
    MT7922_FW_U32 frameOffset;
    MT7922_FW_U32 frameLength;
    MT7922_FW_U32 iesOffset;
    MT7922_FW_U32 iesEnd;
    MT7922_FW_U32 rcpiOffset;
    MT7922_FW_U16 frameControl;
    MT7922_FW_U8 tag;
    MT7922_FW_U8 tagLength;
    MT7922_FW_U8 channelFromDs;
    MT7922_FW_U8 channelFromHt;
    int hasGroup3;
    int hasGroup5;

    if (raw == 0 || info == 0 || raw_length < MT7922_RXD_BASE_BYTES)
        return -1;

    rxd1 = ReadLe32(raw + 4UL);
    rxd2 = ReadLe32(raw + 8UL);
    frameOffset = MT7922_RXD_BASE_BYTES;
    rcpiOffset = 0UL;
    hasGroup3 = ((rxd1 & MT7922_RXD_GROUP3) != 0UL);
    hasGroup5 = ((rxd1 & MT7922_RXD_GROUP5) != 0UL);

    /* Exact order used by Linux mt7921/mac.c: group 4, 1, 2, 3, then 5. */
    if ((rxd1 & MT7922_RXD_GROUP4) != 0UL) frameOffset += 16UL;
    if ((rxd1 & MT7922_RXD_GROUP1) != 0UL) frameOffset += 16UL;
    if ((rxd1 & MT7922_RXD_GROUP2) != 0UL) frameOffset += 8UL;
    if (hasGroup3) {
        /* Linux mt7921/mac.c reads P-RXV RCPI from Group 3 normally, but
         * explicitly switches to Group 5 in monitor mode. This diagnostic
         * enables the sniffer, so prefer Group 5 when the firmware supplies it.
         * Group 5 starts with six DWORDs before its monitor RCPI DWORD. */
        rcpiOffset = frameOffset + 4UL;
        frameOffset += 8UL;
        if (hasGroup5) {
            rcpiOffset = frameOffset + 24UL;
            frameOffset += 72UL;
        }
    }

    frameOffset += 2UL * ((rxd2 & MT7922_RXD_HDR_OFFSET_MASK) >>
                          MT7922_RXD_HDR_OFFSET_SHIFT);
    if (frameOffset > raw_length || raw_length - frameOffset < 24UL)
        return -1;

    frameLength = raw_length - frameOffset;
    frameControl = ReadLe16(raw + frameOffset);
    if ((frameControl & 0x0003U) != 0U ||
        (frameControl & 0x000CU) != 0U)
        return 0;
    if ((frameControl & 0x00FCU) != 0x0080U &&
        (frameControl & 0x00FCU) != 0x0050U)
        return 0;
    if (frameLength < 36UL) return -1;

    /* Clear the result without requiring a C library in ring 0. */
    {
        unsigned int i;
        MT7922_FW_U8 *bytes = (MT7922_FW_U8 *)info;
        for (i = 0U; i < (unsigned int)sizeof(*info); ++i) bytes[i] = 0U;
    }
    info->frame_offset = frameOffset;
    info->frame_control = frameControl;
    for (tag = 0U; tag < 6U; ++tag)
        info->bssid[tag] = raw[frameOffset + 16UL + (MT7922_FW_U32)tag];
    if (!IsValidBssid(info->bssid)) return -1;

    iesOffset = frameOffset + 36UL; /* 24-byte header + 12-byte beacon fixed fields */
    iesEnd = raw_length;
    channelFromDs = 0U;
    channelFromHt = 0U;
    while (iesOffset < iesEnd) {
        if (iesEnd - iesOffset < 2UL) return -1;
        tag = raw[iesOffset];
        tagLength = raw[iesOffset + 1UL];
        iesOffset += 2UL;
        if ((MT7922_FW_U32)tagLength > iesEnd - iesOffset) return -1;

        if (tag == 0U) {
            if (tagLength > MT7922_RX_BEACON_SSID_MAX) return -1;
            info->ssid_length = tagLength;
            {
                unsigned int i;
                int allZero;
                allZero = (tagLength == 0U);
                for (i = 0U; i < (unsigned int)tagLength; ++i) {
                    info->ssid[i] = raw[iesOffset + (MT7922_FW_U32)i];
                    if (info->ssid[i] != 0U) allZero = 0;
                }
                info->ssid[tagLength] = 0U;
                info->hidden_ssid = (MT7922_FW_U8)(allZero != 0);
            }
        } else if (tag == 3U && tagLength == 1U) {
            channelFromDs = raw[iesOffset];
        } else if (tag == 61U && tagLength >= 1U) {
            channelFromHt = raw[iesOffset];
        } else if (tag == 48U) {
            ParseRsn(raw + iesOffset, tagLength, info);
        } else if (tag == 244U && tagLength >= 1U) {          /* R0.9.9.3: RSNXE */
            info->sae_h2e = (MT7922_FW_U8)((raw[iesOffset] & 0x20U) != 0U);
        }
        iesOffset += (MT7922_FW_U32)tagLength;
    }

    info->channel = channelFromDs != 0U ? channelFromDs : channelFromHt;
    if (hasGroup3 && rcpiOffset != 0UL && rcpiOffset < raw_length) {
        MT7922_FW_U8 rcpi = raw[rcpiOffset];
        if (rcpi > 0U && rcpi <= 220U) {
            info->rcpi = rcpi;
            info->rssi_dbm = (signed char)((int)(rcpi / 2U) - 110);
            info->signal_valid = 1U;
        }
    }
    return 1;
}

const char *mt7922_rx_security_name(const MT7922_RX_BEACON_INFO *info)
{
    if (info == 0 || info->rsn_present == 0U) return "RSN/WPA nicht erkannt";
    if (info->wpa3_sae != 0U) {
        if (info->rsn_mfpc == 0U) {
            if (info->wpa2_psk != 0U)
                return "RSN/PSK+SAE-AKM (PMF fehlt; WPA3 nicht bestaetigt)";
            return "RSN/SAE-AKM (PMF fehlt; WPA3 nicht bestaetigt)";
        }
        if (info->wpa2_psk != 0U)
            return "WPA2/WPA3-Personal (PSK+SAE)";
        return "WPA3-Personal/SAE";
    }
    if (info->wpa3_enterprise_192 != 0U) {
        if (info->rsn_mfpc != 0U && info->rsn_mfpr != 0U)
            return "WPA3-Enterprise/192-bit";
        return "RSN/Suite-B-192-AKM (PMF unvollstaendig)";
    }
    if (info->wpa3_enterprise_suite_b != 0U) {
        if (info->rsn_mfpc != 0U) return "WPA3-Enterprise/Suite-B";
        return "RSN/Suite-B-AKM (PMF fehlt; WPA3 nicht bestaetigt)";
    }
    if (info->owe != 0U) {
        if (info->rsn_mfpc != 0U) return "OWE/Enhanced Open";
        return "RSN/OWE-AKM (PMF fehlt; OWE nicht bestaetigt)";
    }
    if (info->wpa2_psk != 0U && info->ccmp_pairwise != 0U)
        return "WPA2-Personal/PSK-CCMP";
    if (info->wpa2_psk != 0U) return "WPA2-Personal/PSK";
    if (info->wpa2_enterprise != 0U) return "WPA2-Enterprise/802.1X";
    return "RSN (AKM nicht klassifiziert)";
}

const char *mt7922_rx_cipher_name(const MT7922_RX_BEACON_INFO *info)
{
    if (info == 0 || info->rsn_present == 0U) return "nicht verfuegbar";
    if (info->gcmp256_pairwise != 0U && info->ccmp256_pairwise != 0U)
        return "GCMP-256+CCMP-256";
    if (info->gcmp256_pairwise != 0U) return "GCMP-256";
    if (info->ccmp256_pairwise != 0U) return "CCMP-256";
    if (info->gcmp_pairwise != 0U && info->ccmp_pairwise != 0U)
        return "GCMP+CCMP";
    if (info->gcmp_pairwise != 0U) return "GCMP";
    if (info->ccmp_pairwise != 0U) return "CCMP";
    return "Cipher nicht klassifiziert";
}

const char *mt7922_rx_pmf_name(const MT7922_RX_BEACON_INFO *info)
{
    if (info == 0 || info->rsn_present == 0U) return "nicht verfuegbar";
    if (info->rsn_mfpr != 0U) return "required";
    if (info->rsn_mfpc != 0U) return "capable";
    return "nicht signalisiert";
}
