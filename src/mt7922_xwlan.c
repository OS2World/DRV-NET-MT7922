/* SPDX-License-Identifier: BSD-2-Clause */
/* (c) Sigurd Fastenrath - 2026 */
/* R0.9.5.0: GenMAC-compatible OID layer (XWLAN stage 1: discovery, status,
 * scan list). R0.9.5.1: connect (SET SSID), EAPOL for wpa_supplicant,
 * ADD_KEY, association information, capability, real RSN IEs.
 * Own implementation; see include/mt7922_xwlan.h. Key material is never
 * stored or traced here. */
#include <string.h>
#include "mt7922_xwlan.h"

static void put32(MTXW_U8 *p, MTXW_U32 v)
{
    p[0] = (MTXW_U8)(v & 0xFFUL);
    p[1] = (MTXW_U8)((v >> 8) & 0xFFUL);
    p[2] = (MTXW_U8)((v >> 16) & 0xFFUL);
    p[3] = (MTXW_U8)((v >> 24) & 0xFFUL);
}

static MTXW_U32 get32(const MTXW_U8 *p)
{
    return (MTXW_U32)p[0] | ((MTXW_U32)p[1] << 8) |
           ((MTXW_U32)p[2] << 16) | ((MTXW_U32)p[3] << 24);
}

void mtxw_init(MTXW_STATE *st)
{
    if (st == 0) return;
    memset(st, 0, sizeof(*st));
    st->lan_number = 0xFFFFFFFFUL;
    st->infrastructure = 1UL;
    st->auth_mode = MTXW_AUTH_OPEN;
    st->encryption = MTXW_ENC_DISABLED;
    st->packet_filter = 0UL;
}

MTXW_U32 mtxw_channel_khz(MTXW_U32 ch)
{
    if (ch >= 1UL && ch <= 13UL) return 2407000UL + ch * 5000UL;
    if (ch == 14UL) return 2484000UL;
    if (ch >= 36UL && ch <= 177UL) return 5000000UL + ch * 5000UL;
    return 0UL;
}

/* 32-byte NDIS_802_11_CONFIGURATION */
static void put_config(MTXW_U8 *p, MTXW_U32 channel)
{
    memset(p, 0, 32);
    put32(p, 32UL);                         /* Length */
    put32(p + 4, 100UL);                    /* BeaconPeriod (TU) */
    put32(p + 8, 0UL);                      /* ATIMWindow */
    put32(p + 12, mtxw_channel_khz(channel)); /* DSConfig (kHz) */
    put32(p + 16, 16UL);                    /* FHConfig.Length */
}

/* Information elements for one BSS (synthesised from the parsed beacon:
 * fixed fields, SSID, rates, DS parameter set, RSN for WPA2/WPA3). */
static MTXW_U32 build_ies(const MT7922_RX_BEACON_INFO *b, const MTXW_U8 *rsn, MTXW_U8 *ie)
{
    static const MTXW_U8 rates24[8] = { 0x82, 0x84, 0x8B, 0x96, 0x0C, 0x12, 0x18, 0x24 };
    static const MTXW_U8 rates5[8]  = { 0x8C, 0x12, 0x98, 0x24, 0xB0, 0x48, 0x60, 0x6C };
    MTXW_U32 n = 0UL, cap = 0x0001UL;         /* ESS */
    MTXW_U32 ssidLen = b->hidden_ssid ? 0UL : (MTXW_U32)b->ssid_length;
    if (ssidLen > 32UL) ssidLen = 32UL;
    if (b->rsn_present) cap |= 0x0010UL;     /* Privacy */
    memset(ie, 0, 12);                        /* timestamp (8) */
    ie[8] = 100; ie[9] = 0;                   /* beacon interval */
    ie[10] = (MTXW_U8)(cap & 0xFFUL); ie[11] = (MTXW_U8)(cap >> 8);
    n = 12UL;
    ie[n++] = 0; ie[n++] = (MTXW_U8)ssidLen;
    memcpy(ie + n, b->ssid, ssidLen); n += ssidLen;
    ie[n++] = 1; ie[n++] = 8;
    memcpy(ie + n, (b->channel > 14U) ? rates5 : rates24, 8); n += 8UL;
    if (b->channel <= 14U) { ie[n++] = 3; ie[n++] = 1; ie[n++] = (MTXW_U8)b->channel; }
    if (rsn != 0 && rsn[0] >= 4U && rsn[0] < MTXW_RSN_STRIDE && rsn[1] == 48U &&
        (MTXW_U32)rsn[2] + 2UL == (MTXW_U32)rsn[0]) {
        /* R0.9.5.1: the AP's own RSN IE (wpa_supplicant compares it with 3/4) */
        memcpy(ie + n, rsn + 1, rsn[0]);
        n += rsn[0];
    } else if (b->rsn_present) {
        MTXW_U32 akmCount = 0UL, k;
        MTXW_U8 akm[2];
        if (b->wpa2_psk) akm[akmCount++] = 2;          /* 00-0F-AC:2 PSK */
        if (b->wpa3_sae && akmCount < 2UL) akm[akmCount++] = 8; /* 00-0F-AC:8 SAE */
        if (akmCount == 0UL) akm[akmCount++] = 1;      /* 802.1X */
        ie[n++] = 48;
        ie[n++] = (MTXW_U8)(2 + 4 + 2 + 4 + 2 + 4 * akmCount + 2);
        ie[n++] = 1; ie[n++] = 0;                      /* version 1 */
        ie[n++] = 0x00; ie[n++] = 0x0F; ie[n++] = 0xAC; ie[n++] = 4;   /* group CCMP */
        ie[n++] = 1; ie[n++] = 0;
        ie[n++] = 0x00; ie[n++] = 0x0F; ie[n++] = 0xAC; ie[n++] = 4;   /* pairwise CCMP */
        ie[n++] = (MTXW_U8)akmCount; ie[n++] = 0;
        for (k = 0UL; k < akmCount; ++k) {
            ie[n++] = 0x00; ie[n++] = 0x0F; ie[n++] = 0xAC; ie[n++] = akm[k];
        }
        ie[n++] = (MTXW_U8)((b->rsn_mfpr ? 0x40U : 0U) | (b->rsn_mfpc ? 0x80U : 0U));
        ie[n++] = 0;
    }
    return n;
}

MTXW_U32 mtxw_extract_rsn(const MTXW_U8 *ies, MTXW_U32 length, MTXW_U8 *out, MTXW_U32 stride)
{
    MTXW_U32 pos = 0UL, n;
    if (out == 0 || stride < 2UL) return 0UL;
    out[0] = 0;
    while (ies != 0 && pos + 2UL <= length) {
        n = (MTXW_U32)ies[pos + 1UL];
        if (pos + 2UL + n > length) break;
        if (ies[pos] == 48U) {
            if (n + 2UL > stride - 1UL) return 0UL;   /* too long to keep: synthesise */
            out[0] = (MTXW_U8)(n + 2UL);
            memcpy(out + 1, ies + pos, n + 2UL);
            return n + 2UL;
        }
        pos += 2UL + n;
    }
    return 0UL;
}

MTXW_U32 mtxw_bss_list(const MT7922_RX_BEACON_INFO *bss, MTXW_U32 count,
                       MTXW_U8 *out, MTXW_U32 cap, MTXW_U32 *bytes)
{
    return mtxw_bss_list_rsn(bss, 0, count, out, cap, bytes);
}

MTXW_U32 mtxw_bss_list_rsn(const MT7922_RX_BEACON_INFO *bss, const MTXW_U8 *rsn, MTXW_U32 count,
                           MTXW_U8 *out, MTXW_U32 cap, MTXW_U32 *bytes)
{
    static MTXW_U8 ie[160];
    MTXW_U32 i, need = 4UL, pos, items = 0UL;
    /* pass 1: size */
    for (i = 0UL; i < count; ++i) {
        MTXW_U32 len = MTXW_BSS_ITEM_FIXED +
            build_ies(&bss[i], rsn ? rsn + i * MTXW_RSN_STRIDE : 0, ie);
        need += (len + 3UL) & ~3UL;
    }
    if (bytes) *bytes = need;
    if (out == 0 || cap < need) return MTXW_ST_BUFFER_TOO_SHORT;
    memset(out, 0, need);
    pos = 4UL;
    for (i = 0UL; i < count; ++i) {
        const MT7922_RX_BEACON_INFO *b = &bss[i];
        MTXW_U32 ieLen = build_ies(b, rsn ? rsn + i * MTXW_RSN_STRIDE : 0, ie);
        MTXW_U32 len = (MTXW_BSS_ITEM_FIXED + ieLen + 3UL) & ~3UL;
        MTXW_U8 *p = out + pos;
        MTXW_U32 ssidLen = b->hidden_ssid ? 0UL : (MTXW_U32)b->ssid_length;
        long rssi = b->signal_valid ? (long)b->rssi_dbm : -90L;
        if (ssidLen > 32UL) ssidLen = 32UL;
        put32(p, len);                              /* Length */
        memcpy(p + 4, b->bssid, 6);                 /* MacAddress */
        put32(p + 12, ssidLen);                     /* Ssid.SsidLength */
        memcpy(p + 16, b->ssid, ssidLen);           /* Ssid.Ssid[32] */
        put32(p + 48, b->rsn_present ? 1UL : 0UL);  /* Privacy */
        put32(p + 52, (MTXW_U32)rssi);              /* Rssi (dBm, signed) */
        put32(p + 56, (b->channel > 14U) ? 2UL : 3UL); /* NetworkTypeInUse OFDM5/OFDM24 */
        put_config(p + 60, b->channel);             /* Configuration */
        put32(p + 92, 1UL);                         /* InfrastructureMode */
        memcpy(p + 96, ie + 12 + 2 + ssidLen + 2, 8); /* SupportedRates[16] */
        put32(p + 112, ieLen);                      /* IELength */
        memcpy(p + 116, ie, ieLen);                 /* IEs */
        pos += len;
        ++items;
    }
    put32(out, items);                              /* NumberOfItems */
    if (bytes) *bytes = pos;
    return MTXW_ST_SUCCESS;
}

static MTXW_U32 reply32(MTXW_U8 *data, MTXW_U32 len, MTXW_U32 v, MTXW_U32 *bytes)
{
    *bytes = 4UL;
    if (data == 0 || len < 4UL) return MTXW_ST_BUFFER_TOO_SHORT;
    put32(data, v);
    return MTXW_ST_SUCCESS;
}

static MTXW_U32 reply_bytes(MTXW_U8 *data, MTXW_U32 len, const void *src,
                            MTXW_U32 n, MTXW_U32 *bytes)
{
    *bytes = n;
    if (data == 0 || len < n) return MTXW_ST_BUFFER_TOO_SHORT;
    memcpy(data, src, n);
    return MTXW_ST_SUCCESS;
}

static MTXW_U32 do_get(MTXW_STATE *st, const MTXW_HOOKS *h, MTXW_U32 oid,
                       MTXW_U8 *data, MTXW_U32 len, MTXW_U32 *bytes)
{
    static const char nif[] = "MT7922.NIF";
    static const char desc[] = "MediaTek MT7922 PCIe WLAN";
    MTXW_U8 buf[40];
    *bytes = 0UL;
    switch (oid) {
    case MTXW_OID_LANNUMBER:
        return reply32(data, len, (st->lan_number == 0xFFFFFFFFUL) ? 0UL : st->lan_number, bytes);
    case MTXW_OID_ISWIRELESS:     return reply32(data, len, 1UL, bytes);
    case MTXW_OID_LINKSTATUS:     return reply32(data, len, st->associated ? 2UL : 0UL, bytes);
    case MTXW_OID_STATUSCHANGE:   return reply32(data, len, 0UL, bytes);
    case MTXW_OID_GENMAC_VERSION:
        /* R0.9.5.6: a 2-byte buffer gets the version as 16-bit major.minor (2.00) */
        if (data != 0 && len >= 2UL && len < 4UL) {
            data[0] = (MTXW_U8)(MTXW_GENMAC_VERSION_SHORT & 0xFFU);
            data[1] = (MTXW_U8)(MTXW_GENMAC_VERSION_SHORT >> 8);
            *bytes = 2UL;
            ++st->version_short;
            return MTXW_ST_SUCCESS;
        }
        return reply32(data, len, MTXW_GENMAC_VERSION_VALUE, bytes);
    case MTXW_OID_NIFNAME:
        memset(buf, 0, 32);
        memcpy(buf, nif, sizeof(nif));
        return reply_bytes(data, len, buf, 32UL, bytes);
    case MTXW_OID_8021X_READY:    return reply32(data, len, st->eapol_waiting, bytes);
    case MTXW_OID_8021X_RX:
        if (h == 0 || h->eapol_get == 0) return MTXW_ST_FAILURE;
        if (data == 0 || len < 18UL) { *bytes = 18UL; return MTXW_ST_BUFFER_TOO_SHORT; }
        *bytes = h->eapol_get(data, len);
        if (*bytes != 0UL) ++st->eapol_rx;
        return MTXW_ST_SUCCESS;
    case MTXW_OID_GEN_HARDWARE_STATUS:
        return reply32(data, len, st->hw_ready ? 0UL : 4UL, bytes);   /* Ready / NotReady */
    case MTXW_OID_GEN_MEDIA_SUPPORTED:
    case MTXW_OID_GEN_MEDIA_IN_USE:      return reply32(data, len, 0UL, bytes);   /* 802.3 */
    case MTXW_OID_GEN_MAXIMUM_FRAME_SIZE: return reply32(data, len, 1500UL, bytes);
    case MTXW_OID_GEN_LINK_SPEED:
        return reply32(data, len, st->link_up ? st->tx_rate_100bps : 0UL, bytes);
    case MTXW_OID_GEN_VENDOR_ID:
        return reply32(data, len, st->mac_valid ?
            ((MTXW_U32)st->mac[0] | ((MTXW_U32)st->mac[1] << 8) | ((MTXW_U32)st->mac[2] << 16)) : 0UL, bytes);
    case MTXW_OID_GEN_VENDOR_DESCRIPTION:
        return reply_bytes(data, len, desc, (MTXW_U32)sizeof(desc), bytes);
    case MTXW_OID_GEN_DRIVER_VERSION:    return reply32(data, len, 0x0009UL, bytes);
    case MTXW_OID_GEN_CURRENT_PACKET_FILTER: return reply32(data, len, st->packet_filter, bytes);
    case MTXW_OID_GEN_MEDIA_CONNECT_STATUS:
        return reply32(data, len, st->associated ? 0UL : 1UL, bytes); /* 0 = connected */
    case MTXW_OID_802_3_PERMANENT_ADDRESS:
    case MTXW_OID_802_3_CURRENT_ADDRESS:
        if (!st->mac_valid) { *bytes = 6UL; return MTXW_ST_ADAPTER_NOT_READY; }
        return reply_bytes(data, len, st->mac, 6UL, bytes);
    case MTXW_OID_BSSID:
        if (!st->associated) { *bytes = 6UL; return MTXW_ST_ADAPTER_NOT_READY; }
        return reply_bytes(data, len, st->bssid, 6UL, bytes);
    case MTXW_OID_SSID:
        memset(buf, 0, 36);
        if (st->associated) {
            MTXW_U32 n = (st->ssid_length > 32UL) ? 32UL : st->ssid_length;
            put32(buf, n);
            memcpy(buf + 4, st->ssid, n);
        }
        return reply_bytes(data, len, buf, 36UL, bytes);
    case MTXW_OID_RSSI:
        if (!st->associated) { *bytes = 4UL; return MTXW_ST_ADAPTER_NOT_READY; }
        return reply32(data, len, (MTXW_U32)st->rssi_dbm, bytes);
    case MTXW_OID_INFRASTRUCTURE_MODE: return reply32(data, len, st->infrastructure, bytes);
    case MTXW_OID_AUTHENTICATION_MODE: return reply32(data, len, st->auth_mode, bytes);
    case MTXW_OID_ENCRYPTION_STATUS:
        if (st->link_up) return reply32(data, len, MTXW_ENC_AES_ENABLED, bytes);
        if (st->associated || st->encryption == MTXW_ENC_AES_ENABLED)
            return reply32(data, len, MTXW_ENC_AES_KEY_ABSENT, bytes);
        return reply32(data, len, st->encryption, bytes);
    case MTXW_OID_NETWORK_TYPE_IN_USE:
        return reply32(data, len, (st->associated && st->channel > 14UL) ? 2UL : 3UL, bytes);
    case MTXW_OID_POWER_MODE:     return reply32(data, len, st->power_mode, bytes);
    case MTXW_OID_PRIVACY_FILTER: return reply32(data, len, st->privacy_filter, bytes);
    case MTXW_OID_CONFIGURATION:
        put_config(buf, st->associated ? st->channel : 0UL);
        return reply_bytes(data, len, buf, 32UL, bytes);
    case MTXW_OID_BSSID_LIST:
        if (!st->hw_ready) { *bytes = 4UL; return MTXW_ST_ADAPTER_NOT_READY; }
        return mtxw_bss_list_rsn(st->bss, st->rsn_ies, st->bss_count, data, len, bytes);
    case MTXW_OID_ASSOCIATION_INFORMATION: {
        MTXW_U32 need = MTXW_ASSOC_INFO_FIXED + st->assoc_ie_length;
        if (!st->associated) { *bytes = MTXW_ASSOC_INFO_FIXED; return MTXW_ST_ADAPTER_NOT_READY; }
        *bytes = need;
        if (data == 0 || len < need) return MTXW_ST_BUFFER_TOO_SHORT;
        memset(data, 0, need);
        put32(data, need);                                    /* Length */
        data[4] = 3; data[5] = 0;                             /* capabilities + listen interval */
        data[6] = 0x11; data[7] = 0x04;                       /* ESS, Privacy, short slot */
        data[8] = 10; data[9] = 0;                            /* listen interval */
        memcpy(data + 10, st->bssid, 6);                      /* CurrentAPAddress */
        put32(data + 16, st->assoc_ie_length);                /* RequestIELength */
        put32(data + 20, MTXW_ASSOC_INFO_FIXED);              /* OffsetRequestIEs */
        data[24] = 7; data[25] = 0;                           /* caps, status, AID */
        data[26] = 0x11; data[27] = 0x04;
        data[30] = (MTXW_U8)(st->aid & 0xFFUL); data[31] = (MTXW_U8)((st->aid >> 8) | 0xC0UL);
        put32(data + 32, 0UL);                                /* ResponseIELength */
        put32(data + 36, need);                               /* OffsetResponseIEs */
        memcpy(data + MTXW_ASSOC_INFO_FIXED, st->assoc_ie, st->assoc_ie_length);
        return MTXW_ST_SUCCESS;
    }
    case MTXW_OID_CAPABILITY:
        /* Length, Version 2, PMKIDs 0, one pair: WPA2-PSK / AES */
        memset(buf, 0, 24);
        put32(buf, 24UL); put32(buf + 4, 2UL); put32(buf + 8, 0UL); put32(buf + 12, 1UL);
        put32(buf + 16, MTXW_AUTH_WPA2PSK); put32(buf + 20, MTXW_ENC_AES_ENABLED);
        return reply_bytes(data, len, buf, 24UL, bytes);
    case MTXW_OID_SUPPORTED_RATES: {
        static const MTXW_U8 rates[8] = { 0x82, 0x84, 0x8B, 0x96, 0x0C, 0x12, 0x18, 0x24 };
        return reply_bytes(data, len, rates, 8UL, bytes);
    }
    default:
        break;
    }
    ++st->unsupported;
    st->last_unsupported_oid = oid;
    return MTXW_ST_NOT_SUPPORTED;
}

static MTXW_U32 do_set(MTXW_STATE *st, const MTXW_HOOKS *h, MTXW_U32 oid,
                       const MTXW_U8 *data, MTXW_U32 len)
{
    MTXW_U32 i;
    switch (oid) {
    case MTXW_OID_BSSID_LIST_SCAN:
        if (!st->hw_ready) return MTXW_ST_ADAPTER_NOT_READY;
        if (st->associated) return MTXW_ST_SUCCESS;  /* never leave the AP's channel */
        ++st->scans;
        if (h != 0 && h->scan != 0) {
            int rc = h->scan();
            st->last_scan_rc = (MTXW_U32)rc;
            if (rc != 0) { ++st->scan_errors; return MTXW_ST_FAILURE; }
        }
        return MTXW_ST_SUCCESS;
    case MTXW_OID_INFRASTRUCTURE_MODE:
        if (len < 4UL || data == 0) return MTXW_ST_INVALID_LENGTH;
        st->infrastructure = get32(data);
        return MTXW_ST_SUCCESS;
    case MTXW_OID_AUTHENTICATION_MODE:
        if (len < 4UL || data == 0) return MTXW_ST_INVALID_LENGTH;
        st->auth_mode = get32(data);
        return MTXW_ST_SUCCESS;
    case MTXW_OID_ENCRYPTION_STATUS:
        if (len < 4UL || data == 0) return MTXW_ST_INVALID_LENGTH;
        st->encryption = get32(data);
        return MTXW_ST_SUCCESS;
    case MTXW_OID_POWER_MODE:
        if (len >= 4UL && data != 0) st->power_mode = get32(data);
        return MTXW_ST_SUCCESS;
    case MTXW_OID_PRIVACY_FILTER:
        if (len >= 4UL && data != 0) st->privacy_filter = get32(data);
        return MTXW_ST_SUCCESS;
    case MTXW_OID_GEN_CURRENT_PACKET_FILTER:
        if (len >= 4UL && data != 0) st->packet_filter = get32(data);
        return MTXW_ST_SUCCESS;
    case MTXW_OID_802_3_MULTICAST_LIST:
    case MTXW_OID_PMKID:
        return MTXW_ST_SUCCESS;
    case MTXW_OID_BSSID:
        if (len < 6UL || data == 0) return MTXW_ST_INVALID_LENGTH;
        memcpy(st->want_bssid, data, 6);
        return MTXW_ST_SUCCESS;
    case MTXW_OID_SSID: {
        /* R0.9.5.1: SET SSID connects; empty SSID or control characters = disconnect */
        int bad = 0, rc;
        if (len < 4UL || data == 0) return MTXW_ST_INVALID_LENGTH;
        i = get32(data);
        st->ssid_raw = (i & 0xFFFFUL) | ((len & 0xFFFFUL) << 16);
        st->ssid_flags = 0UL;
        if (i > 32UL || (i != 0UL && len < 4UL + i)) return MTXW_ST_INVALID_DATA;
        /* R0.9.5.6: a name padded with NULs up to SsidLength is still that name;
         * only a name containing control characters is the disconnect trick */
        if (i != 0UL && data[4 + i - 1UL] == 0U) {
            while (i != 0UL && data[4 + i - 1UL] == 0U) --i;
            if (i != 0UL) st->ssid_flags |= 1UL;
            else i = get32(data);              /* all NULs: keep the disconnect meaning */
        }
        st->want_ssid_length = i;
        memset(st->want_ssid, 0, 32);
        if (i) memcpy(st->want_ssid, data + 4, i);
        ++st->want_ssid_requests;
        for (rc = 0; (MTXW_U32)rc < i; ++rc) if (data[4 + rc] < 0x20U) bad = 1;
        if (i == 0UL || bad) {
            st->ssid_flags |= 2UL;
            /* also after a deauth by the AP: the driver session is closed */
            if (h != 0 && h->leave != 0) { if (st->associated) ++st->leaves; (void)h->leave(); }
            return MTXW_ST_SUCCESS;
        }
        if (!st->hw_ready) return MTXW_ST_ADAPTER_NOT_READY;
        if (st->associated && st->ssid_length == i && memcmp(st->ssid, data + 4, i) == 0)
            return MTXW_ST_SUCCESS;                   /* already there */
        if (h == 0 || h->join == 0) return MTXW_ST_FAILURE;
        ++st->joins;
        rc = h->join(data + 4, i, st->want_bssid);
        st->last_join_rc = (MTXW_U32)rc;
        if (rc != 0) { ++st->join_errors; return MTXW_ST_FAILURE; }
        return MTXW_ST_SUCCESS;
    }
    case MTXW_OID_DISASSOCIATE:
        st->want_ssid_length = 0UL;
        if (h != 0 && h->leave != 0) { if (st->associated) ++st->leaves; (void)h->leave(); }
        return MTXW_ST_SUCCESS;
    case MTXW_OID_8021X_TX:
        if (data == 0 || len < 18UL || data[12] != 0x88U || data[13] != 0x8EU)
            return MTXW_ST_INVALID_DATA;
        if (!st->associated || h == 0 || h->eapol_send == 0) return MTXW_ST_ADAPTER_NOT_READY;
        if (h->eapol_send(data, len) != 0) { ++st->eapol_errors; return MTXW_ST_FAILURE; }
        ++st->eapol_tx;
        return MTXW_ST_SUCCESS;
    case MTXW_OID_ADD_KEY: {
        MTXW_U32 kidx, klen;
        if (data == 0 || len < 32UL) return MTXW_ST_INVALID_LENGTH;
        kidx = get32(data + 4);
        klen = get32(data + 8);
        if (klen == 0UL || klen > 32UL || len < 32UL + klen) return MTXW_ST_INVALID_DATA;
        if (klen != 16UL) { ++st->key_errors; return MTXW_ST_NOT_SUPPORTED; } /* CCMP only */
        if (!st->associated || h == 0 || h->add_key == 0) return MTXW_ST_ADAPTER_NOT_READY;
        if (h->add_key((kidx & MTXW_KEY_PAIRWISE) != 0UL, kidx & 0xFFUL, data + 32, klen) != 0) {
            ++st->key_errors;
            return MTXW_ST_FAILURE;
        }
        ++st->keys_set;
        return MTXW_ST_SUCCESS;
    }
    case MTXW_OID_REMOVE_KEY:
    case MTXW_OID_RELOAD_DEFAULTS:
    case MTXW_OID_ADD_WEP:          /* R0.9.5.2: the monitor clears WEP keys; no WEP in use */
    case MTXW_OID_REMOVE_WEP:
        return MTXW_ST_SUCCESS;
    case MTXW_OID_8021X_STATE:
        st->eapol_enabled = (len >= 4UL && data != 0) ? get32(data) : 1UL;
        return MTXW_ST_SUCCESS;
    default:
        break;
    }
    ++st->unsupported;
    st->last_unsupported_oid = oid;
    return MTXW_ST_NOT_SUPPORTED;
}

MTXW_U32 mtxw_request(MTXW_STATE *st, const MTXW_HOOKS *hooks, int isSet,
                      MTXW_U32 oid, MTXW_U8 *data, MTXW_U32 len, MTXW_U32 *bytes)
{
    MTXW_U32 status, b = 0UL;
    MTXW_TRACE *t;
    if (st == 0) return MTXW_ST_FAILURE;
    if (data == 0) len = 0UL;
    st->last_oid = oid;
    if (isSet) { ++st->sets; status = do_set(st, hooks, oid, data, len); }
    else       { ++st->gets; status = do_get(st, hooks, oid, data, len, &b); }
    {
        MTXW_U32 k;
        for (k = 0UL; k < st->oid_count && st->oids[k].oid != oid; ++k) ;
        if (k == st->oid_count && k < MTXW_OID_TABLE) { st->oids[k].oid = oid; ++st->oid_count; }
        if (k < st->oid_count) {
            if (isSet) ++st->oids[k].sets; else ++st->oids[k].gets;
            st->oids[k].last_status = status;
        }
    }
    if (status != MTXW_ST_SUCCESS && status != MTXW_ST_ADAPTER_NOT_READY) {
        ++st->fail_count;
        st->fail_oid = oid;
        st->fail_info = (isSet ? 0x80000000UL : 0UL) | ((status & 0xFFUL) << 16) | (len & 0xFFFFUL);
    }
    t = &st->trace[st->trace_next % MTXW_TRACE_ENTRIES];
    t->oid = oid;
    t->info = (isSet ? 0x80000000UL : 0UL) | ((status & 0xFFUL) << 16) | (len & 0xFFFFUL);
    ++st->trace_next;
    if (bytes) *bytes = b;
    return status;
}
