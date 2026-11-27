/* SPDX-License-Identifier: BSD-2-Clause */
/* (c) Sigurd Fastenrath - 2026 */
#include "mt7922_connac.h"

static void put_le16(MT7922_FW_U8 *p, MT7922_FW_U16 value)
{
    p[0] = (MT7922_FW_U8)value;
    p[1] = (MT7922_FW_U8)(value >> 8);
}

static void put_le32(MT7922_FW_U8 *p, MT7922_FW_U32 value)
{
    p[0] = (MT7922_FW_U8)value;
    p[1] = (MT7922_FW_U8)(value >> 8);
    p[2] = (MT7922_FW_U8)(value >> 16);
    p[3] = (MT7922_FW_U8)(value >> 24);
}

static MT7922_FW_U32 get_le32(const MT7922_FW_U8 *p)
{
    return (MT7922_FW_U32)p[0] | ((MT7922_FW_U32)p[1] << 8) |
           ((MT7922_FW_U32)p[2] << 16) | ((MT7922_FW_U32)p[3] << 24);
}

int mt7922_connac_command_cid(enum MT7922_FW_COMMAND command)
{
    switch (command) {
    case MT7922_FW_CMD_PATCH_SEMAPHORE: return 0x10;
    case MT7922_FW_CMD_PATCH_START: return 0x05;
    case MT7922_FW_CMD_TARGET_ADDRESS_LENGTH: return 0x01;
    case MT7922_FW_CMD_PATCH_FINISH: return 0x07;
    case MT7922_FW_CMD_FIRMWARE_START: return 0x02;
    case MT7922_FW_CMD_GET_NIC_CAPABILITY: return MT7922_CONNAC_CE_GET_NIC_CAPAB;
    case MT7922_FW_CMD_EFUSE_BUFFER_MODE: return 0xED;
    case MT7922_FW_CMD_EFUSE_ACCESS: return 0xED;
    case MT7922_FW_CMD_RTS_THRESHOLD: return 0xED;
    case MT7922_FW_CMD_MAC_ENABLE: return 0xED;
    case MT7922_FW_CMD_SET_RX_PATH: return 0xED;
    case MT7922_FW_CMD_CHANNEL_SWITCH: return 0xED;
    case MT7922_FW_CMD_RX_FILTER: return MT7922_CONNAC_CE_SET_RX_FILTER;
    case MT7922_FW_CMD_SNIFFER_ENABLE: return MT7922_CONNAC_UNI_SNIFFER;
    case MT7922_FW_CMD_SNIFFER_CONFIG: return MT7922_CONNAC_UNI_SNIFFER;
    case MT7922_FW_CMD_CHIP_CONFIG: return MT7922_CONNAC_CE_CHIP_CONFIG;
    case MT7922_FW_CMD_START_HW_SCAN: return 0x03;
    case MT7922_FW_CMD_CANCEL_HW_SCAN: return 0x1B;
    case MT7922_FW_CMD_SET_CHAN_DOMAIN: return MT7922_CONNAC_CE_SET_CHAN_DOMAIN;
    case MT7922_FW_CMD_UNI_DEV_INFO: return MT7922_CONNAC_UNI_DEV_INFO;
    case MT7922_FW_CMD_UNI_BSS_INFO: return MT7922_CONNAC_UNI_BSS_INFO;
    case MT7922_FW_CMD_UNI_ROC: return MT7922_CONNAC_UNI_ROC;
    case MT7922_FW_CMD_UNI_STA_REC: return MT7922_CONNAC_UNI_STA_REC;
    case MT7922_FW_CMD_SET_PS_PROFILE: return 0x05;   /* R0.9.8.0: MCU_CE_CMD_SET_PS_PROFILE */
    case MT7922_FW_CMD_SET_EDCA_PARMS: return 0x1D;   /* R0.9.13.0: MCU_CE_CMD_SET_EDCA_PARMS */
    default: return -1;
    }
}

/* R0.9.2.0: every command carried in the 48-byte mt76_connac2_mcu_uni_txd. */
int mt7922_connac_is_uni_command(enum MT7922_FW_COMMAND command)
{
    return (command == MT7922_FW_CMD_SNIFFER_ENABLE ||
            command == MT7922_FW_CMD_SNIFFER_CONFIG ||
            command == MT7922_FW_CMD_UNI_DEV_INFO ||
            command == MT7922_FW_CMD_UNI_BSS_INFO ||
            command == MT7922_FW_CMD_UNI_ROC ||
            command == MT7922_FW_CMD_UNI_STA_REC);
}

int mt7922_connac_uni_cid(enum MT7922_FW_COMMAND command)
{
    if (!mt7922_connac_is_uni_command(command)) return -1;
    return mt7922_connac_command_cid(command);
}

int mt7922_connac_build_mcu_frame(MT7922_FW_U8 *frame,
                                  MT7922_FW_U32 capacity,
                                  enum MT7922_FW_COMMAND command,
                                  MT7922_FW_U8 sequence,
                                  const MT7922_FW_U8 *payload,
                                  MT7922_FW_U32 payload_length,
                                  MT7922_FW_U32 *frame_length)
{
    MT7922_FW_U32 total;
    MT7922_FW_U32 txdBytes;
    MT7922_FW_U32 payloadOffset;
    MT7922_FW_U32 dword0;
    int cid;
    int isUni;

    cid = mt7922_connac_command_cid(command);
    if (frame == 0 || frame_length == 0 || cid < 0 ||
        (payload_length != 0 && payload == 0)) return -1;
    isUni = mt7922_connac_is_uni_command(command);
    txdBytes = isUni ? MT7922_CONNAC_MCU_UNI_TXD_BYTES :
                       MT7922_CONNAC_MCU_TXD_BYTES;
    payloadOffset = txdBytes;
    if (payload_length > 4096UL ||
        payload_length > 0xFFFFUL - MT7922_CONNAC_MCU_TXD_BYTES) return -2;
    total = txdBytes + payload_length;
    if (capacity < total) return -3;

    /* MT76 Connac2 long-format MCU TXD, 64-byte header. */
    {
        MT7922_FW_U32 i;
        for (i = 0; i < total; ++i) frame[i] = 0;
    }
    dword0 = total | (2UL << 23) | (0x20UL << 25); /* CMD, MCU RX q0 */
    put_le32(frame + 0, dword0);
    put_le32(frame + 4, 0x80010000UL);            /* long format, CMD header */
    put_le16(frame + 32, (MT7922_FW_U16)(total - 32UL));
    put_le16(frame + 34, 0x8000U);                 /* MCU port / RX q0 */
    frame[36] = (MT7922_FW_U8)cid;
    frame[37] = 0xA0U;                             /* MCU_PKT_ID */
    /* CE SET commands use MCU_Q_SET; read/query operations retain their
     * command-specific selector. Firmware-prefixed commands use MCU_Q_NA. */
    frame[38] = (command == MT7922_FW_CMD_GET_NIC_CAPABILITY ||
                 command == MT7922_FW_CMD_EFUSE_BUFFER_MODE ||
                 command == MT7922_FW_CMD_RTS_THRESHOLD ||
                 command == MT7922_FW_CMD_MAC_ENABLE ||
                 command == MT7922_FW_CMD_SET_RX_PATH ||
                 command == MT7922_FW_CMD_CHANNEL_SWITCH ||
                 command == MT7922_FW_CMD_RX_FILTER ||
                 command == MT7922_FW_CMD_CHIP_CONFIG ||
                 command == MT7922_FW_CMD_SET_PS_PROFILE ||
                 command == MT7922_FW_CMD_SET_EDCA_PARMS ||
                 command == MT7922_FW_CMD_START_HW_SCAN ||
                 command == MT7922_FW_CMD_CANCEL_HW_SCAN ||
                 command == MT7922_FW_CMD_SET_CHAN_DOMAIN) ?
                MT7922_CONNAC_MCU_Q_SET :
                (command == MT7922_FW_CMD_EFUSE_ACCESS) ?
                MT7922_CONNAC_MCU_Q_QUERY : MT7922_CONNAC_MCU_Q_NA;
    frame[39] = (MT7922_FW_U8)(sequence & 0x0FU);
    frame[42] = 0U;                               /* host to WM */
    if (command == MT7922_FW_CMD_EFUSE_BUFFER_MODE) {
        frame[36] = 0xEDU;                        /* MCU_EXT_CMD */
        frame[41] = 0x21U;                        /* EFUSE_BUFFER_MODE */
        frame[43] = 1U;                           /* ext_cid_ack */
    } else if (command == MT7922_FW_CMD_EFUSE_ACCESS) {
        frame[36] = 0xEDU;                        /* MCU_EXT_CMD */
        frame[41] = 0x01U;                        /* EFUSE_ACCESS */
        frame[43] = 1U;                           /* ext_cid_ack */
    } else if (command == MT7922_FW_CMD_RTS_THRESHOLD) {
        frame[36] = 0xEDU;                        /* MCU_EXT_CMD */
        frame[41] = 0x3EU;                        /* PROTECT_CTRL */
        frame[43] = 1U;                           /* ext_cid_ack */
    } else if (command == MT7922_FW_CMD_MAC_ENABLE) {
        frame[36] = 0xEDU;
        frame[41] = MT7922_CONNAC_EXT_MAC_INIT_CTRL;
        frame[43] = 1U;
    } else if (command == MT7922_FW_CMD_SET_RX_PATH) {
        frame[36] = 0xEDU;
        frame[41] = MT7922_CONNAC_EXT_SET_RX_PATH;
        frame[43] = 1U;
    } else if (command == MT7922_FW_CMD_CHANNEL_SWITCH) {
        frame[36] = 0xEDU;
        frame[41] = MT7922_CONNAC_EXT_CHANNEL_SWITCH;
        frame[43] = 1U;
    } else if (isUni) {
        /* Exact Linux mt76_connac2_mcu_uni_txd layout (48 bytes):
         * DW1=len/cid, DW2=rsv/pkt_type/frag_n/seq,
         * DW3=checksum/s2d_index/option, DW4=reserved. */
        put_le16(frame + 34, (MT7922_FW_U16)cid); /* UNI cid: 0x24/0x01/0x02/0x27 */
        frame[36] = 0U; /* rsv */
        frame[37] = 0xA0U; /* MCU_PKT_ID */
        frame[38] = 0U; /* frag_n */
        frame[39] = (MT7922_FW_U8)(sequence & 0x0FU);
        frame[40] = 0U; frame[41] = 0U; /* checksum */
        frame[42] = 0U; /* MCU_S2D_H2N */
        frame[43] = 7U; /* ACK | UNI | SET */
    }
    if (payload_length != 0) {
        MT7922_FW_U32 i;
        for (i = 0; i < payload_length; ++i)
            frame[payloadOffset + i] = payload[i];
    }
    *frame_length = total;
    return 0;
}

int mt7922_connac_parse_response(const MT7922_FW_U8 *data,
                                 MT7922_FW_U32 length,
                                 MT7922_FW_U8 expected_sequence,
                                 enum MT7922_FW_COMMAND command,
                                 MT7922_FW_U8 *response_code)
{
    if (data == 0 || response_code == 0 ||
        length < MT7922_CONNAC_MCU_RXD_BYTES) return -1;
    if ((data[29] & 0x0FU) != (expected_sequence & 0x0FU)) return -2;
    if (mt7922_connac_is_uni_command(command)) {
        /* Linux mt7921_mcu_parse_response() treats SNIFFER as a generic
         * UNI command: validate the RXD sequence, then strip the RXD. It
         * does not require an event-CID/status TLV in the response body. */
        *response_code = 0U;
    } else if (command == MT7922_FW_CMD_PATCH_SEMAPHORE ||
               command == MT7922_FW_CMD_PATCH_FINISH)
        *response_code = data[32]; /* ext_eid, as in mt7921_mcu_parse_response */
    else
        *response_code = 0U;
    return 0;
}

int mt7922_connac_map_response(enum MT7922_FW_COMMAND command,
                               const MT7922_FW_U8 *request_payload,
                               MT7922_FW_U32 request_length,
                               MT7922_FW_U8 response_code)
{
    MT7922_FW_U32 operation;
    if (command == MT7922_FW_CMD_PATCH_SEMAPHORE) {
        if (request_payload == 0 || request_length != 4UL) return -1;
        operation = get_le32(request_payload);
        if (operation == MT7922_CONNAC_PATCH_SEM_GET) {
            if (response_code == MT7922_CONNAC_PATCH_IS_DL)
                return MT7922_FW_PATCH_ALREADY_LOADED;
            return (response_code == MT7922_CONNAC_PATCH_NOT_DL_OK) ? 0 : -2;
        }
        if (operation == MT7922_CONNAC_PATCH_SEM_RELEASE)
            return (response_code == MT7922_CONNAC_PATCH_REL_OK) ? 0 : -3;
        return -4;
    }
    if (command == MT7922_FW_CMD_PATCH_FINISH)
        return (response_code == 0U) ? 0 : -5;
    if (mt7922_connac_is_uni_command(command))
        return (response_code == 0U) ? 0 : -6;
    return 0;
}



/* Linux mt76_connac_mcu_set_channel_domain(): bw_2g=BW_20_40M (0),
 * bw_5g/bw_6g=BW_20_40_80_160M (3), alpha2 from the regulatory domain.
 * cfg80211 marks the German DFS channels 52-64 and 100-140 NO_IR|RADAR. */
int mt7922_connac_build_channel_domain(MT7922_FW_U8 *payload,
                                       MT7922_FW_U32 capacity,
                                       MT7922_FW_U32 *payload_length)
{
    static const MT7922_FW_U8 ch24[13] = {1,2,3,4,5,6,7,8,9,10,11,12,13};
    static const MT7922_FW_U8 ch5[24] = {
        36,40,44,48, 52,56,60,64,
        100,104,108,112,116,120,124,128,132,136,140,
        149,153,157,161,165                 /* R0.9.9.4: 5725-5875 MHz, DE 25 mW */
    };
    MT7922_FW_U32 i, offset, flags;
    if (payload == 0 || payload_length == 0 ||
        capacity < MT7922_CONNAC_CHAN_DOMAIN_BYTES) return -1;
    for (i = 0; i < MT7922_CONNAC_CHAN_DOMAIN_BYTES; ++i) payload[i] = 0U;
    payload[0] = (MT7922_FW_U8)'D';
    payload[1] = (MT7922_FW_U8)'E';
    payload[4] = 0U;   /* bw_2g: BW_20_40M */
    payload[5] = 3U;   /* bw_5g: BW_20_40_80_160M */
    payload[6] = 3U;   /* bw_6g */
    payload[8] = 13U;  /* n_2ch */
    payload[9] = 24U;  /* n_5ch */
    payload[10] = 0U;  /* n_6ch */
    offset = MT7922_CONNAC_CHAN_DOMAIN_HDR_BYTES;
    for (i = 0; i < 13UL; ++i) {
        put_le16(payload + offset, ch24[i]);
        put_le32(payload + offset + 4UL, 0UL);
        offset += MT7922_CONNAC_CHAN_DOMAIN_ENTRY_BYTES;
    }
    for (i = 0; i < 24UL; ++i) {
        flags = (ch5[i] >= 52U && ch5[i] <= 144U) ?
            (MT7922_IEEE80211_CHAN_NO_IR | MT7922_IEEE80211_CHAN_RADAR) : 0UL;
        put_le16(payload + offset, ch5[i]);
        put_le32(payload + offset + 4UL, flags);
        offset += MT7922_CONNAC_CHAN_DOMAIN_ENTRY_BYTES;
    }
    *payload_length = offset;
    return 0;
}

/* Build the packed Connac2 hardware scan request used by Linux
 * mt76_connac_mcu_hw_scan(). All offsets are wire offsets; no compiler
 * packing or host-ABI assumptions are involved. */
int mt7922_connac_build_passive_scan_request(MT7922_FW_U8 *request,
                                                MT7922_FW_U32 capacity,
                                                MT7922_FW_U8 sequence,
                                                MT7922_FW_U32 *request_length)
{
    static const MT7922_FW_U8 channels[32] = {
        36,40,44,48, 1,2,3,4,5,6,7,8,9,10,11,12,13,
        52,56,60,64, 100,104,108,112,116,120,128,132,136,140,124
    };
    MT7922_FW_U32 i;
    if (request == 0 || request_length == 0 ||
        capacity < MT7922_CONNAC_HW_SCAN_REQ_BYTES)
        return -1;
    for (i = 0; i < MT7922_CONNAC_HW_SCAN_REQ_BYTES; ++i)
        request[i] = 0U;

    /* struct mt76_connac_hw_scan_req, Linux Connac2 layout:
     * 0..7 fixed header; 8..151 SSIDs; 152..157 three LE16 timing fields;
     * 158..159 channel metadata; 160..223 channel list; 224..825 IEs;
     * 826..1185 extension area. */
    request[0] = (MT7922_FW_U8)(sequence & 0x7FU);
    request[1] = 0U;       /* bss_idx */
    request[2] = 0U;       /* passive scan */
    request[3] = 0x01U;    /* wildcard SSID */
    request[4] = 0U;       /* no directed SSIDs */
    request[5] = 0U;       /* no probe requests */
    request[6] = 0x20U;    /* SCAN_FUNC_SPLIT_SCAN */
    request[7] = 1U;       /* request version */
    request[158] = 4U;     /* channel_type */
    request[159] = 32U;
    for (i = 0; i < 32UL; ++i) {
        request[160UL + (i * 2UL)] =
            (channels[i] >= 1U && channels[i] <= 13U) ? 1U : 2U;
        request[161UL + (i * 2UL)] = channels[i];
    }
    *request_length = MT7922_CONNAC_HW_SCAN_REQ_BYTES;
    return 0;
}

static MT7922_FW_U16 get_le16(const MT7922_FW_U8 *p)
{
    return (MT7922_FW_U16)((MT7922_FW_U16)p[0] |
                           ((MT7922_FW_U16)p[1] << 8));
}

static MT7922_FW_U32 get_le32_cap(const MT7922_FW_U8 *p)
{
    return (MT7922_FW_U32)p[0] | ((MT7922_FW_U32)p[1] << 8) |
           ((MT7922_FW_U32)p[2] << 16) | ((MT7922_FW_U32)p[3] << 24);
}

int mt7922_connac_parse_nic_capability(const MT7922_FW_U8 *data,
                                       MT7922_FW_U32 length,
                                       MT7922_NIC_CAPABILITIES *caps)
{
    MT7922_FW_U32 offset, i, tlv_type, tlv_length;
    if (data == 0 || caps == 0 || length < 4UL) return -1;
    /* Avoid the hosted C runtime: the DRV32 link does not provide memset. */
    {
        MT7922_FW_U32 clear_index;
        MT7922_FW_U8 *clear_bytes = (MT7922_FW_U8 *)caps;
        for (clear_index = 0; clear_index < (MT7922_FW_U32)sizeof(*caps);
             ++clear_index)
            clear_bytes[clear_index] = 0U;
    }
    caps->element_count = get_le16(data);
    if (caps->element_count > 128UL) return -2;
    offset = 4UL;
    for (i = 0; i < caps->element_count; ++i) {
        if (offset > length || length - offset < 8UL) return -3;
        tlv_type = get_le32_cap(data + offset);
        tlv_length = get_le32_cap(data + offset + 4UL);
        offset += 8UL;
        if (tlv_length > length - offset) return -4;
        switch (tlv_type) {
        case MT7922_NIC_CAP_MAC_ADDR:
            if (tlv_length < 6UL) return -5;
            {
                MT7922_FW_U32 mac_index;
                for (mac_index = 0; mac_index < 6UL; ++mac_index)
                    caps->mac[mac_index] = data[offset + mac_index];
            }
            caps->valid_mask |= MT7922_NIC_CAP_VALID_MAC;
            break;
        case MT7922_NIC_CAP_PHY:
            if (tlv_length < 12UL) return -6;
            caps->phy_ht = data[offset];
            caps->phy_vht = data[offset + 1UL];
            caps->phy_5g = data[offset + 2UL];
            caps->phy_max_bw = data[offset + 3UL];
            caps->phy_nss = data[offset + 4UL];
            caps->phy_dbdc = data[offset + 5UL];
            caps->phy_tx_ldpc = data[offset + 6UL];
            caps->phy_rx_ldpc = data[offset + 7UL];
            caps->phy_tx_stbc = data[offset + 8UL];
            caps->phy_rx_stbc = data[offset + 9UL];
            caps->phy_hw_path = data[offset + 10UL];
            caps->phy_he = data[offset + 11UL];
            caps->valid_mask |= MT7922_NIC_CAP_VALID_PHY;
            break;
        case MT7922_NIC_CAP_6G:
            if (tlv_length < 1UL) return -7;
            caps->has_6g = data[offset];
            caps->valid_mask |= MT7922_NIC_CAP_VALID_6G;
            break;
        case MT7922_NIC_CAP_CHIP_CAP:
            if (tlv_length < 8UL) return -8;
            caps->chip_cap_low = get_le32_cap(data + offset);
            caps->chip_cap_high = get_le32_cap(data + offset + 4UL);
            caps->valid_mask |= MT7922_NIC_CAP_VALID_CHIP;
            break;
        default:
            /* Linux mt76 skips unknown capability TLVs by their declared length. */
            break;
        }
        offset += tlv_length;
        ++caps->parsed_count;
    }
    return 0;
}


/* ======================================================================
 * R0.9.2.0 station path builders (Linux mt76_connac / mt7921 layouts).
 * ====================================================================== */
static void zero_bytes(MT7922_FW_U8 *p, MT7922_FW_U32 n)
{
    MT7922_FW_U32 i;
    for (i = 0; i < n; ++i) p[i] = 0U;
}

/* mt76_connac_mcu_uni_add_dev(): dev_req = {omac_idx, band_idx, pad[2]},
 * tlv {le16 tag=DEV_INFO_ACTIVE(0), le16 len=12, active, pad, omac_addr[6]}. */
int mt7922_connac_build_uni_dev_info(MT7922_FW_U8 *payload, MT7922_FW_U32 capacity,
                                     MT7922_FW_U8 omac_idx, MT7922_FW_U8 band_idx,
                                     const MT7922_FW_U8 mac[6], int active,
                                     MT7922_FW_U32 *payload_length)
{
    MT7922_FW_U32 i;
    if (payload == 0 || mac == 0 || payload_length == 0 ||
        capacity < MT7922_CONNAC_UNI_DEV_INFO_BYTES) return -1;
    zero_bytes(payload, MT7922_CONNAC_UNI_DEV_INFO_BYTES);
    payload[0] = omac_idx;
    payload[1] = band_idx;
    put_le16(payload + 4, 0U);   /* DEV_INFO_ACTIVE */
    put_le16(payload + 6, 12U);  /* sizeof(struct req_tlv) */
    payload[8] = active ? 1U : 0U;
    for (i = 0; i < 6UL; ++i) payload[10 + i] = mac[i];
    *payload_length = MT7922_CONNAC_UNI_DEV_INFO_BYTES;
    return 0;
}

/* basic_req = {bss_idx, pad[3]} + struct mt76_connac_bss_basic_tlv (32 B):
 * tag, len, active, omac_idx, hw_bss_idx, band_idx, le32 conn_type,
 * conn_state, wmm_idx, bssid[6], le16 bmc_tx_wlan_idx, le16 bcn_interval,
 * dtim_period, phymode, le16 sta_idx, le16 nonht_basic_phy, phymode_ext,
 * link_idx. uni_add_dev() leaves bssid/bcn/dtim/phymode zero, conn_state=1. */
int mt7922_connac_build_uni_bss_basic(MT7922_FW_U8 *payload, MT7922_FW_U32 capacity,
                                      MT7922_FW_U8 bss_idx, MT7922_FW_U8 omac_idx,
                                      MT7922_FW_U8 band_idx, MT7922_FW_U8 wmm_idx,
                                      MT7922_FW_U32 conn_type, MT7922_FW_U16 wcid,
                                      int active, MT7922_FW_U32 *payload_length)
{
    MT7922_FW_U8 *t;
    if (payload == 0 || payload_length == 0 ||
        capacity < MT7922_CONNAC_UNI_BSS_BASIC_BYTES) return -1;
    zero_bytes(payload, MT7922_CONNAC_UNI_BSS_BASIC_BYTES);
    payload[0] = bss_idx;
    t = payload + 4;
    put_le16(t + 0, 0U);         /* UNI_BSS_INFO_BASIC */
    put_le16(t + 2, 32U);
    t[4] = active ? 1U : 0U;
    t[5] = omac_idx;
    t[6] = omac_idx;             /* hw_bss_idx: omac_idx below EXT_BSSID_START */
    t[7] = band_idx;
    put_le32(t + 8, conn_type);
    t[12] = 1U;                  /* conn_state */
    t[13] = wmm_idx;
    put_le16(t + 20, wcid);      /* bmc_tx_wlan_idx */
    put_le16(t + 26, wcid);      /* sta_idx */
    *payload_length = MT7922_CONNAC_UNI_BSS_BASIC_BYTES;
    return 0;
}

/* mt7921_mcu_set_roc(): hdr rsv[4] + roc_acquire_tlv {tag=UNI_ROC_ACQUIRE(0),
 * len=24, bss_idx, tokenid, control_channel, sco, band, bw, center_chan,
 * center_chan2, bw_from_ap, center_chan_from_ap, center_chan2_from_ap,
 * reqtype, le32 maxinterval, dbdcband=0xff, rsv[3]}. 20 MHz: sco 0,
 * bw CMD_CBW_20MHZ(0); band 1 = 2.4 GHz, 2 = 5 GHz. */
int mt7922_connac_build_uni_roc_acquire(MT7922_FW_U8 *payload, MT7922_FW_U32 capacity,
                                        MT7922_FW_U8 bss_idx, MT7922_FW_U8 token,
                                        MT7922_FW_U8 channel, int is_5ghz,
                                        MT7922_FW_U32 max_interval_ms,
                                        MT7922_FW_U8 req_type,
                                        MT7922_FW_U32 *payload_length)
{
    MT7922_FW_U8 *t;
    if (payload == 0 || payload_length == 0 || channel == 0U ||
        capacity < MT7922_CONNAC_UNI_ROC_ACQUIRE_BYTES) return -1;
    zero_bytes(payload, MT7922_CONNAC_UNI_ROC_ACQUIRE_BYTES);
    t = payload + 4;
    put_le16(t + 0, 0U);
    put_le16(t + 2, 24U);
    t[4] = bss_idx;
    t[5] = token;
    t[6] = channel;
    t[7] = 0U;                   /* sco */
    t[8] = is_5ghz ? 2U : 1U;
    t[9] = 0U;                   /* CMD_CBW_20MHZ */
    t[10] = channel;             /* center_chan */
    t[11] = 0U;
    t[12] = 0U;                  /* bw_from_ap */
    t[13] = channel;             /* center_chan_from_ap */
    t[14] = 0U;
    t[15] = req_type;
    put_le32(t + 16, max_interval_ms);
    t[20] = 0xFFU;               /* dbdcband auto */
    *payload_length = MT7922_CONNAC_UNI_ROC_ACQUIRE_BYTES;
    return 0;
}

/* mt7921_mcu_abort_roc(): hdr rsv[4] + {tag=UNI_ROC_ABORT(1), len=12,
 * bss_idx, tokenid, dbdcband=0xff, rsv[5]}. */
int mt7922_connac_build_uni_roc_abort(MT7922_FW_U8 *payload, MT7922_FW_U32 capacity,
                                      MT7922_FW_U8 bss_idx, MT7922_FW_U8 token,
                                      MT7922_FW_U32 *payload_length)
{
    MT7922_FW_U8 *t;
    if (payload == 0 || payload_length == 0 ||
        capacity < MT7922_CONNAC_UNI_ROC_ABORT_BYTES) return -1;
    zero_bytes(payload, MT7922_CONNAC_UNI_ROC_ABORT_BYTES);
    t = payload + 4;
    put_le16(t + 0, 1U);
    put_le16(t + 2, 12U);
    t[4] = bss_idx;
    t[5] = token;
    t[6] = 0xFFU;
    *payload_length = MT7922_CONNAC_UNI_ROC_ABORT_BYTES;
    return 0;
}

/* IEEE 802.11 Probe Request (FC 0x0040): DA/BSSID = target BSSID or
 * broadcast, SA = own MAC; SSID IE, Supported Rates, Extended Rates (2.4 GHz). */
int mt7922_connac_build_probe_request(MT7922_FW_U8 *frame, MT7922_FW_U32 capacity,
                                      const MT7922_FW_U8 sa[6],
                                      const MT7922_FW_U8 bssid[6],
                                      const MT7922_FW_U8 *ssid, MT7922_FW_U32 ssid_length,
                                      int is_5ghz, MT7922_FW_U32 *frame_length)
{
    static const MT7922_FW_U8 rates24[8] = {0x82,0x84,0x8B,0x96,0x0C,0x12,0x18,0x24};
    static const MT7922_FW_U8 ext24[4] = {0x30,0x48,0x60,0x6C};
    static const MT7922_FW_U8 rates5[8] = {0x8C,0x12,0x98,0x24,0xB0,0x48,0x60,0x6C};
    MT7922_FW_U32 n, i;
    if (frame == 0 || sa == 0 || bssid == 0 || frame_length == 0 ||
        ssid_length > 32UL || (ssid_length != 0 && ssid == 0)) return -1;
    if (capacity < 24UL + 2UL + ssid_length + 10UL + 6UL) return -2;
    zero_bytes(frame, 24);
    frame[0] = 0x40U;            /* mgmt / probe request */
    for (i = 0; i < 6UL; ++i) {
        frame[4 + i] = bssid[i]; /* addr1 = DA */
        frame[10 + i] = sa[i];   /* addr2 = SA */
        frame[16 + i] = bssid[i];/* addr3 = BSSID */
    }
    n = 24UL;
    frame[n++] = 0U;
    frame[n++] = (MT7922_FW_U8)ssid_length;
    for (i = 0; i < ssid_length; ++i) frame[n++] = ssid[i];
    frame[n++] = 1U;
    frame[n++] = 8U;
    for (i = 0; i < 8UL; ++i) frame[n++] = is_5ghz ? rates5[i] : rates24[i];
    if (!is_5ghz) {
        frame[n++] = 50U;
        frame[n++] = 4U;
        for (i = 0; i < 4UL; ++i) frame[n++] = ext24[i];
    }
    *frame_length = n;
    return 0;
}

/* mt76_connac2_mac_write_txwi() + _80211() for a non-data frame on the
 * MT_TXQ_PSD path (MT_DRV_HW_MGMT_TXQ): CT format, LMAC ALTX0, long format,
 * 802.11 header format, fixed lowest basic rate (2.4 GHz CCK 1M = 0x000,
 * 5 GHz OFDM 6M = mode 1 idx 11), HTC_VLD, BA_DISABLE, REM_TX_COUNT 15;
 * mt7921 sets neither VTA nor SW_POWER_MGMT. Then mt76_connac_write_hw_txp():
 * msdu_id[0] = token | VALID, ptr[0].buf0 = frame bus address,
 * len0 = length | MT_TXD_LEN_LAST. The DMA descriptor carries only the
 * 64-byte TXWI (SD_LEN0 = 64, LAST_SEC0). */
int mt7922_connac_build_mgmt_txwi(MT7922_FW_U8 *txwi, const MT7922_FW_U8 *frame,
                                  MT7922_FW_U32 frame_length, MT7922_FW_U16 wcid,
                                  MT7922_FW_U8 omac_idx, int is_5ghz,
                                  MT7922_FW_U8 pid, MT7922_FW_U16 token,
                                  MT7922_FW_U32 frame_bus)
{
    if (frame != 0 && frame_length >= 2UL && (frame[0] & 0x0CU) == 0x08U)
        return -2;  /* data frames: mt7922_connac_build_txwi_80211(AC queue) */
    return mt7922_connac_build_txwi_80211(txwi, frame, frame_length, wcid, omac_idx,
                                          is_5ghz, pid, token, frame_bus,
                                          MT7922_CONNAC_LMAC_ALTX0);
}

int mt7922_connac_build_txwi_80211(MT7922_FW_U8 *txwi, const MT7922_FW_U8 *frame,
                                   MT7922_FW_U32 frame_length, MT7922_FW_U16 wcid,
                                   MT7922_FW_U8 omac_idx, int is_5ghz,
                                   MT7922_FW_U8 pid, MT7922_FW_U16 token,
                                   MT7922_FW_U32 frame_bus, MT7922_FW_U32 lmac_queue)
{
    return mt7922_connac_build_txwi_80211_ex(txwi, frame, frame_length, wcid, omac_idx,
                                             is_5ghz, pid, token, frame_bus, lmac_queue, 0UL);
}

/* R0.9.6.0: MT7922_CONNAC_TXWI_AUTORATE - a unicast data frame gets neither
 * FIX_RATE (TXD2 bit 31) nor a fixed TX_RATE/FIXED_BW (TXD6): the firmware
 * rate adaptation picks the rate from STA_REC_RA, as mt76_connac2_mac_write_txwi()
 * does for unicast data. Management, multicast and EAPOL frames stay fixed. */
int mt7922_connac_build_txwi_80211_ex(MT7922_FW_U8 *txwi, const MT7922_FW_U8 *frame,
                                      MT7922_FW_U32 frame_length, MT7922_FW_U16 wcid,
                                      MT7922_FW_U8 omac_idx, int is_5ghz,
                                      MT7922_FW_U8 pid, MT7922_FW_U16 token,
                                      MT7922_FW_U32 frame_bus, MT7922_FW_U32 lmac_queue,
                                      MT7922_FW_U32 flags)
{
    MT7922_FW_U32 fc, type, subtype, hdrlen, multicast, rate, w, autorate = 0UL;
    if (txwi == 0 || frame == 0 || frame_length < 24UL ||
        frame_length > 0x0FFFUL || wcid > 0x3FFU || omac_idx > 0x3FU ||
        token > 0x7FFFU || frame_bus == 0 || lmac_queue > 0x7FUL) return -1;
    fc = (MT7922_FW_U32)frame[0] | ((MT7922_FW_U32)frame[1] << 8);
    type = (fc & 0x000CUL) >> 2;
    subtype = (fc & 0x00F0UL) >> 4;
    hdrlen = 24UL;
    if (type == 2UL && (subtype & 0x8UL) != 0UL) hdrlen = 26UL; /* QoS data */
    multicast = (frame[4] & 0x01U) ? 1UL : 0UL;
    rate = is_5ghz ? ((1UL << 6) | 11UL) : 0UL;
    if ((flags & MT7922_CONNAC_TXWI_AUTORATE) != 0UL && type == 2UL && !multicast &&
        frame_length >= hdrlen + 8UL &&
        !(frame[hdrlen + 6UL] == 0x88U && frame[hdrlen + 7UL] == 0x8EU))   /* not EAPOL */
        autorate = 1UL;
    zero_bytes(txwi, MT7922_CONNAC_TXWI_BYTES);
    w = (frame_length + MT7922_CONNAC_TXD_BYTES) | (0UL << 23) | (lmac_queue << 25);
    put_le32(txwi + 0, w);
    w = 0x80000000UL | ((MT7922_FW_U32)omac_idx << 24) | (2UL << 16) |
        ((hdrlen / 2UL) << 11) | (MT7922_FW_U32)wcid;
    if (hdrlen == 26UL) w |= ((MT7922_FW_U32)(frame[24] & 0x07U)) << 20;   /* R0.9.9.7: MT_TXD1_TID */
    put_le32(txwi + 4, w);
    w = (autorate ? 0UL : 0x80000000UL) | 0x00002000UL | (multicast << 10) | (type << 4) | subtype;
    put_le32(txwi + 8, w);
    w = 0x10000000UL | (15UL << 11);
    /* R0.9.9.7: QoS data of a Block-Ack session may be aggregated (A-MPDU):
       no MT_TXD3_BA_DISABLE; own sequence number with MT_TXD3_SN_VALID */
    if ((flags & MT7922_CONNAC_TXWI_BA) != 0UL && hdrlen == 26UL && !multicast) w &= ~0x10000000UL;
    if ((flags & MT7922_CONNAC_TXWI_SN) != 0UL)
        w |= 0x80000000UL | (((flags >> MT7922_CONNAC_TXWI_SN_SHIFT) & 0x0FFFUL) << 16);
    if ((fc & 0x4000UL) != 0UL) w |= MT7922_CONNAC_TXD3_PROTECT_FRAME; /* hw CCMP (installed key) */
    put_le32(txwi + 12, w);
    w = (MT7922_FW_U32)pid;
    if (pid >= MT7922_CONNAC_TXD_PID_FIRST) w |= 0x00000400UL; /* TX_STATUS_HOST */
    put_le32(txwi + 20, w);
    if (!autorate) put_le32(txwi + 24, 0x00000004UL | (rate << 16)); /* FIXED_BW | TX_RATE */
    put_le32(txwi + 28, (type << 20) | (subtype << 16));
    put_le16(txwi + 32, (MT7922_FW_U16)(token | MT7922_CONNAC_MSDU_ID_VALID));
    put_le32(txwi + 40, frame_bus);
    put_le16(txwi + 44, (MT7922_FW_U16)(frame_length | MT7922_CONNAC_TXP_LEN_LAST));
    return 0;
}

int mt7922_connac_set_uni_bss_basic_bssid(MT7922_FW_U8 *payload, MT7922_FW_U32 length,
                                          const MT7922_FW_U8 bssid[6],
                                          MT7922_FW_U16 beacon_interval,
                                          MT7922_FW_U8 dtim_period, int enable)
{
    MT7922_FW_U8 *t;
    MT7922_FW_U32 i;
    if (payload == 0 || bssid == 0 || length != MT7922_CONNAC_UNI_BSS_BASIC_BYTES)
        return -1;
    t = payload + 4;
    t[12] = enable ? 0U : 1U;    /* conn_state = !enable */
    for (i = 0; i < 6UL; ++i) t[14 + i] = bssid[i];
    put_le16(t + 22, beacon_interval);
    t[24] = dtim_period;
    return 0;
}

/* R0.9.13.0: phymode of the BSS (mt76_connac_get_phy_mode, without HE):
 * 2.4 GHz B|G|GN = 0x0E, 5 GHz A|AN|AC = 0x31. Left at 0 before. */
int mt7922_connac_set_uni_bss_basic_phymode(MT7922_FW_U8 *payload, MT7922_FW_U32 length, int is5g, int he)
{
    if (payload == 0 || length < MT7922_CONNAC_UNI_BSS_BASIC_BYTES) return -1;
    payload[4 + 25] = (MT7922_FW_U8)((is5g ? 0x31U : 0x0EU) |   /* R0.9.13.0: + AX_5G / AX_24G */
                                     (he ? (is5g ? 0x80U : 0x40U) : 0U));
    return 0;
}

MT7922_FW_U16 mt7922_connac_he_mcs_min(MT7922_FW_U16 a, MT7922_FW_U16 b)
{
    MT7922_FW_U16 r = 0U, x, y, i;
    for (i = 0U; i < 8U; ++i) {
        x = (MT7922_FW_U16)((a >> (2U * i)) & 3U);
        y = (MT7922_FW_U16)((b >> (2U * i)) & 3U);
        if (x == 3U || y == 3U) x = 3U;
        else if (y < x) x = y;
        r |= (MT7922_FW_U16)(x << (2U * i));
    }
    return r;
}

/* R0.9.13.0: {bss_idx, pad[3]} + bss_info_uni_he {tag 5, len 16, le16
 * he_rts_thres, he_pe_duration, su_disable, le16 max_nss_mcs[3], rsv[2]}
 * + bss_color {tag 4, len 8, enable, bss_color, rsv[2]}. */
int mt7922_connac_build_uni_bss_he(MT7922_FW_U8 *payload, MT7922_FW_U32 capacity, MT7922_FW_U8 bss_idx,
                                   MT7922_FW_U16 rts_thres, MT7922_FW_U8 pe_duration, MT7922_FW_U16 mcs80,
                                   int color_enable, MT7922_FW_U8 color, MT7922_FW_U32 *payload_length)
{
    MT7922_FW_U8 *t;
    if (payload == 0 || payload_length == 0 || capacity < MT7922_CONNAC_UNI_BSS_HE_BYTES) return -1;
    zero_bytes(payload, MT7922_CONNAC_UNI_BSS_HE_BYTES);
    payload[0] = bss_idx;
    t = payload + 4;
    put_le16(t, 5U);
    put_le16(t + 2, 16U);
    put_le16(t + 4, rts_thres);
    t[6] = pe_duration;
    put_le16(t + 8, mcs80);                    /* max_nss_mcs[CMD_HE_MCS_BW80] */
    put_le16(t + 10, 0xFFFFU);                 /* 160 MHz: not supported */
    put_le16(t + 12, 0xFFFFU);                 /* 80+80 MHz: not supported */
    t = payload + 20;
    put_le16(t, 4U);
    put_le16(t + 2, 8U);
    t[4] = color_enable ? 1U : 0U;
    t[5] = (MT7922_FW_U8)(color & 0x3FU);
    *payload_length = MT7922_CONNAC_UNI_BSS_HE_BYTES;
    return 0;
}

/* R0.9.13.0: UNI_BSS_INFO_QBSS (15) {tag, len 8, qos, pad[3]} after the
 * basic TLV, as mt76_connac_mcu_uni_add_bss() sends it with every BSS_INFO. */
int mt7922_connac_append_uni_bss_qbss(MT7922_FW_U8 *payload, MT7922_FW_U32 capacity,
                                      MT7922_FW_U32 *length, int qos)
{
    MT7922_FW_U8 *t;
    if (payload == 0 || length == 0 || *length != MT7922_CONNAC_UNI_BSS_BASIC_BYTES ||
        capacity < MT7922_CONNAC_UNI_BSS_BASIC_BYTES + MT7922_CONNAC_UNI_BSS_QBSS_BYTES) return -1;
    t = payload + *length;
    zero_bytes(t, MT7922_CONNAC_UNI_BSS_QBSS_BYTES);
    put_le16(t, 15U);
    put_le16(t + 2, (MT7922_FW_U16)MT7922_CONNAC_UNI_BSS_QBSS_BYTES);
    t[4] = qos ? 1U : 0U;
    *length += MT7922_CONNAC_UNI_BSS_QBSS_BYTES;
    return 0;
}

/* R0.9.13.0: mt7921_mcu_set_tx(): 4 x edca {le16 cw_min, le16 cw_max,
 * le16 txop, le16 aifs, u8 guardtime, u8 acm} + bss_idx, qos, wmm_idx, pad.
 * Entry order to_aci[] = {1, 0, 2, 3} over mac80211 VO, VI, BE, BK, i.e.
 * slot 0 VI, 1 VO, 2 BE, 3 BK. Values: the 802.11 default EDCA set for a
 * station (what mac80211 uses when the AP gives the standard WMM set):
 * VO aifs 2 cw 3/7 txop 47, VI 2 7/15 94, BE 3 15/1023 0, BK 7 15/1023 0
 * (txop in 32 us units). */
int mt7922_connac_build_edca(MT7922_FW_U8 *p, MT7922_FW_U32 capacity, MT7922_FW_U8 bss_idx,
                             int qos, MT7922_FW_U8 wmm_idx, MT7922_FW_U32 *payload_length)
{
    static const MT7922_FW_U16 v[4][4] = {      /* slot: cw_min, cw_max, txop, aifs */
        {  7U,   15U, 94U, 2U },                /* 0: VI */
        {  3U,    7U, 47U, 2U },                /* 1: VO */
        { 15U, 1023U,  0U, 3U },                /* 2: BE */
        { 15U, 1023U,  0U, 7U }                 /* 3: BK */
    };
    MT7922_FW_U32 i;
    if (p == 0 || payload_length == 0 || capacity < MT7922_CONNAC_EDCA_BYTES) return -1;
    zero_bytes(p, MT7922_CONNAC_EDCA_BYTES);
    for (i = 0; i < 4UL; ++i) {
        MT7922_FW_U8 *e = p + i * 10UL;
        put_le16(e + 0, v[i][0]);
        put_le16(e + 2, v[i][1]);
        put_le16(e + 4, v[i][2]);
        put_le16(e + 6, v[i][3]);
    }
    p[40] = bss_idx;
    p[41] = qos ? 1U : 0U;
    p[42] = wmm_idx;
    *payload_length = MT7922_CONNAC_EDCA_BYTES;
    return 0;
}

/* rlm_req = {bss_idx, pad[3]} + rlm_tlv {tag=UNI_BSS_INFO_RLM(2), len=16,
 * control_channel, center_chan, center_chan2, bw, tx_streams, rx_streams,
 * short_st=1, ht_op_info=4, sco, band, pad[2]} (20 MHz: bw 0, sco 0). */
int mt7922_connac_build_uni_bss_rlm(MT7922_FW_U8 *payload, MT7922_FW_U32 capacity,
                                    MT7922_FW_U8 bss_idx, MT7922_FW_U8 channel,
                                    int is_5ghz, MT7922_FW_U8 tx_streams,
                                    MT7922_FW_U8 rx_streams,
                                    MT7922_FW_U32 *payload_length)
{
    MT7922_FW_U8 *t;
    if (payload == 0 || payload_length == 0 || channel == 0U ||
        capacity < MT7922_CONNAC_UNI_BSS_RLM_BYTES) return -1;
    zero_bytes(payload, MT7922_CONNAC_UNI_BSS_RLM_BYTES);
    payload[0] = bss_idx;
    t = payload + 4;
    put_le16(t + 0, 2U);
    put_le16(t + 2, 16U);
    t[4] = channel;
    t[5] = channel;
    t[6] = 0U;
    t[7] = 0U;                   /* CMD_CBW_20MHZ */
    t[8] = tx_streams;
    t[9] = rx_streams;
    t[10] = 1U;                  /* short_st */
    t[11] = 4U;                  /* ht_op_info: HT 40M allowed */
    t[12] = 0U;                  /* sco */
    t[13] = is_5ghz ? 2U : 1U;
    *payload_length = MT7922_CONNAC_UNI_BSS_RLM_BYTES;
    return 0;
}

int mt7922_connac_set_uni_bss_rlm_width(MT7922_FW_U8 *payload, MT7922_FW_U32 length,
                                        MT7922_FW_U8 bw, MT7922_FW_U8 center)
{
    MT7922_FW_U8 *t;
    if (payload == 0 || length != MT7922_CONNAC_UNI_BSS_RLM_BYTES || bw > 2U) return -1;
    t = payload + 4;
    if (bw == 0U) { t[5] = t[4]; t[7] = 0U; t[12] = 0U; return 0; }
    if (center == 0U || (bw == 1U && center != (MT7922_FW_U8)(t[4] + 2U) &&
                         center != (MT7922_FW_U8)(t[4] - 2U)) ||
        (bw == 2U && (center + 6U < t[4] || t[4] + 6U < center))) return -1;
    t[5] = center;
    t[7] = bw;                   /* CMD_CBW_40MHZ / CMD_CBW_80MHZ */
    t[12] = (t[4] < center) ? 1U : ((t[4] > center) ? 3U : 0U);   /* SCA / SCB */
    return 0;
}

/* ---------------------------------------------------------------------- */
static MT7922_FW_U8 *AddTlv(MT7922_FW_U8 *base, MT7922_FW_U32 *pos, MT7922_FW_U16 tag,
                            MT7922_FW_U16 len, MT7922_FW_U8 *counter_hdr,
                            MT7922_FW_U8 *outer_len)
{
    MT7922_FW_U8 *t = base + *pos;
    zero_bytes(t, len);
    put_le16(t, tag);
    put_le16(t + 2, len);
    *pos += len;
    put_le16(counter_hdr + 2, (MT7922_FW_U16)(counter_hdr[2] + 1U)); /* tlv_num */
    if (outer_len != 0)
        put_le16(outer_len, (MT7922_FW_U16)(outer_len[0] + (outer_len[1] << 8) + len));
    return t;
}

int mt7922_connac_build_sta_rec(MT7922_FW_U8 *p, MT7922_FW_U32 capacity,
                                const MT7922_CONNAC_STA_REC *r,
                                MT7922_FW_U32 *payload_length)
{
    MT7922_FW_U32 pos = 0, i;
    MT7922_FW_U8 *t, *wtbl, *whdr;
    if (p == 0 || r == 0 || payload_length == 0 ||
        capacity < MT7922_CONNAC_STA_REC_MAX_BYTES || r->wcid > 0x3FFU) return -1;
    zero_bytes(p, MT7922_CONNAC_STA_REC_MAX_BYTES);
    /* struct sta_req_hdr */
    p[0] = r->bss_idx;
    p[1] = (MT7922_FW_U8)(r->wcid & 0xFFU);
    p[4] = 1U;                                 /* is_tlv_append */
    p[5] = r->omac_idx;                        /* muar_idx (wcid given) */
    p[6] = (MT7922_FW_U8)(r->wcid >> 8);
    pos = 8;
    if (r->with_basic) {                       /* STA_REC_BASIC (20) */
        t = AddTlv(p, &pos, 0x00U, 20U, p, 0);
        put_le32(t + 4, r->conn_type);
        t[8] = r->enable ? 1U : 0U;            /* conn_state */
        t[9] = r->qos;
        put_le16(t + 10, r->aid);
        for (i = 0; i < 6UL; ++i) t[12 + i] = r->peer[i];
        put_le16(t + 18, (MT7922_FW_U16)(0x0001U | ((r->newly && r->enable) ? 0x0002U : 0U)));
    }
    if (r->with_sta_tlv) {
        if (r->ht) {                           /* R0.9.9.2: STA_REC_HT (mt76_connac_mcu_sta_tlv) */
            t = AddTlv(p, &pos, 0x09U, 8U, p, 0);
            put_le16(t + 4, r->ht_cap);
        }
        if (r->vht) {                          /* R0.9.9.7: STA_REC_VHT (16 bytes on mt7921) */
            t = AddTlv(p, &pos, 0x0AU, 16U, p, 0);
            put_le32(t + 4, r->vht_cap);
            put_le16(t + 8, r->vht_rx_map);
            put_le16(t + 10, r->vht_tx_map);
        }
        if (r->he) {                           /* R0.9.13.0: mt76_connac_mcu_sta_he_tlv(+_v2) */
            MT7922_FW_U32 hc = 0UL;
            const MT7922_FW_U8 *m = r->he_mac, *y = r->he_phy;
            if (m[0] & 0x01U) hc |= 1UL << 0;   /* HTC */
            if (m[2] & 0x08U) hc |= 1UL << 2;   /* BSR */
            if (m[3] & 0x02U) hc |= 1UL << 3;   /* OM control */
            if (y[1] & 0x20U) hc |= 1UL << 6;   /* LDPC in payload */
            if (y[2] & 0x04U) hc |= 1UL << 9;   /* STBC TX <= 80 MHz */
            if (y[2] & 0x08U) hc |= 1UL << 10;  /* STBC RX <= 80 MHz */
            if (y[1] & 0x40U) hc |= 1UL << 13;  /* SU PPDU 1x LTF 0.8 us GI */
            if (y[2] & 0x02U) hc |= 1UL << 17;  /* NDP 4x LTF 3.2 us GI */
            t = AddTlv(p, &pos, 0x0EU, 28U, p, 0);   /* STA_REC_HE (14) */
            put_le32(t + 4, hc);
            t[8] = (MT7922_FW_U8)((m[1] >> 2) & 3U);       /* t_frame_dur */
            t[9] = (MT7922_FW_U8)((m[3] >> 3) & 3U);       /* max_ampdu_exp */
            t[10] = (MT7922_FW_U8)(y[0] >> 1);             /* bw_set */
            t[11] = (MT7922_FW_U8)((y[1] >> 4) & 1U);      /* device_class A */
            t[17] = (MT7922_FW_U8)(y[1] & 0x0FU);          /* punc_pream_rx */
            t[18] = 2U;                                    /* pkt_ext (16 us) */
            put_le16(t + 20, r->he_mcs80);                 /* max_nss_mcs[BW80] */
            put_le16(t + 22, 0xFFFFU);
            put_le16(t + 24, 0xFFFFU);
            t = AddTlv(p, &pos, 0x19U, 28U, p, 0);   /* STA_REC_HE_V2 (25) */
            for (i = 0; i < 6UL; ++i) t[4 + i] = m[i];
            for (i = 0; i < 11UL; ++i) t[10 + i] = y[i];
            t[21] = 2U;                                    /* pkt_ext 16 us */
            put_le16(t + 22, r->he_mcs80);
            put_le16(t + 24, 0xFFFFU);
            put_le16(t + 26, 0xFFFFU);
        }
        t = AddTlv(p, &pos, 0x15U, 12U, p, 0); /* STA_REC_PHY */
        put_le16(t + 4, r->basic_rate);
        t[6] = (MT7922_FW_U8)(r->phy_type | (r->ht ? 0x10U : 0U) |   /* PHY_TYPE_BIT_HT */
                              (r->vht ? 0x20U : 0U) |                /* R0.9.9.7: PHY_TYPE_BIT_VHT */
                              (r->he ? 0x40U : 0U));                 /* R0.9.13.0: PHY_TYPE_BIT_HE */
        t[7] = r->ht ? (r->ampdu_valid ? r->ampdu : 0x17U) : 0U;   /* ampdu: factor | density << 2 */
        t[9] = r->rcpi;
        t = AddTlv(p, &pos, 0x01U, 16U, p, 0); /* STA_REC_RA */
        put_le16(t + 4, r->legacy);
        if (r->ht) { t[6] = r->rx_mcs[0]; t[7] = r->rx_mcs[1]; }   /* rx_mcs_bitmask */
        t = AddTlv(p, &pos, 0x07U, 12U, p, 0); /* STA_REC_STATE */
        t[8] = r->state;
        if (r->vht)                            /* R0.9.9.7: vht_opmode = bw | (rx_nss - 1) << 4 */
            t[9] = (MT7922_FW_U8)(r->bw | (((r->nss > 1U ? r->nss : 1U) - 1U) << 4));
    }
    wtbl = AddTlv(p, &pos, 0x0DU, 4U, p, 0);   /* STA_REC_WTBL */
    whdr = p + pos;                            /* struct wtbl_req_hdr */
    zero_bytes(whdr, 8);
    whdr[0] = (MT7922_FW_U8)(r->wcid & 0xFFU);
    whdr[1] = 1U;                              /* WTBL_RESET_AND_SET */
    whdr[4] = (MT7922_FW_U8)(r->wcid >> 8);
    pos += 8;
    put_le16(wtbl + 2, 12U);
    if (r->enable) {
        t = AddTlv(p, &pos, 0x00U, 20U, whdr, wtbl + 2); /* WTBL_GENERIC */
        for (i = 0; i < 6UL; ++i) t[4 + i] = r->peer[i];
        t[10] = r->bmc ? 0x0EU : r->omac_idx;
        t[13] = r->bmc ? 0U : r->qos;
        put_le16(t + 16, r->bmc ? 0U : r->aid);
        t = AddTlv(p, &pos, 0x01U, 12U, whdr, wtbl + 2); /* WTBL_RX */
        t[5] = 1U; t[6] = 1U; t[7] = 1U;
        t = AddTlv(p, &pos, 0x06U, 8U, whdr, wtbl + 2);  /* WTBL_HDR_TRANS */
        t[4] = 1U;                             /* to_ds (station) */
        t[6] = 1U;                             /* no_rx_trans */
        if (!r->bmc && r->ht && r->wtbl_ht) {  /* R0.9.9.7: mt76_connac_mcu_wtbl_ht_tlv */
            MT7922_FW_U8 a = r->ampdu_valid ? r->ampdu : 0x17U;
            t = AddTlv(p, &pos, 0x02U, 12U, whdr, wtbl + 2);   /* WTBL_HT */
            t[4] = 1U;
            t[5] = r->ldpc ? 1U : 0U;
            t[6] = (MT7922_FW_U8)(a & 0x03U);  /* af: max A-MPDU length exponent */
            t[7] = (MT7922_FW_U8)((a >> 2) & 0x07U);   /* mm: MPDU density */
            if (r->vht) {
                t = AddTlv(p, &pos, 0x03U, 12U, whdr, wtbl + 2);   /* WTBL_VHT */
                t[4] = r->vht_ldpc ? 1U : 0U;
                t[6] = 1U;
            }
        }
    }
    *payload_length = pos;
    return 0;
}

int mt7922_connac_build_sta_key(MT7922_FW_U8 *p, MT7922_FW_U32 capacity,
                                MT7922_FW_U8 bss_idx, MT7922_FW_U8 omac_idx,
                                MT7922_FW_U16 wcid, MT7922_FW_U8 key_index,
                                const MT7922_FW_U8 *key, MT7922_FW_U32 key_length,
                                MT7922_FW_U32 *payload_length)
{
    MT7922_FW_U32 pos = 8, i;
    MT7922_FW_U8 *t;
    if (p == 0 || key == 0 || payload_length == 0 || key_length != 16UL ||
        capacity < MT7922_CONNAC_STA_KEY_BYTES || key_index > 3U || wcid > 0x3FFU) return -1;
    zero_bytes(p, MT7922_CONNAC_STA_KEY_BYTES);
    p[0] = bss_idx;
    p[1] = (MT7922_FW_U8)(wcid & 0xFFU);
    p[4] = 1U;
    p[5] = omac_idx;
    p[6] = (MT7922_FW_U8)(wcid >> 8);
    t = AddTlv(p, &pos, 0x11U, 44U, p, 0);     /* STA_REC_KEY_V2 */
    t[4] = 0U;                                 /* add = SET_KEY (0) */
    t[5] = 1U;                                 /* n_cipher */
    t[8] = MT7922_CONNAC_CIPHER_CCMP;          /* sec_key.cipher_id */
    t[9] = 36U;                                /* cipher_len = sizeof(sec_key) */
    t[10] = key_index;
    t[11] = (MT7922_FW_U8)key_length;
    for (i = 0; i < key_length; ++i) t[12 + i] = key[i];
    *payload_length = pos;
    return 0;
}

int mt7922_connac_build_sta_key_igtk(MT7922_FW_U8 *p, MT7922_FW_U32 capacity,
                                     MT7922_FW_U8 bss_idx, MT7922_FW_U8 omac_idx,
                                     MT7922_FW_U16 wcid, MT7922_FW_U8 gtk_index,
                                     const MT7922_FW_U8 gtk[16], const MT7922_FW_U8 igtk[16],
                                     MT7922_FW_U32 *payload_length)
{
    MT7922_FW_U32 pos = 8, i;
    MT7922_FW_U8 *t;
    if (p == 0 || gtk == 0 || igtk == 0 || payload_length == 0 ||
        capacity < MT7922_CONNAC_STA_KEY_BYTES || gtk_index > 3U || wcid > 0x3FFU) return -1;
    zero_bytes(p, MT7922_CONNAC_STA_KEY_BYTES);
    p[0] = bss_idx;
    p[1] = (MT7922_FW_U8)(wcid & 0xFFU);
    p[4] = 1U;
    p[5] = omac_idx;
    p[6] = (MT7922_FW_U8)(wcid >> 8);
    t = AddTlv(p, &pos, 0x11U, 80U, p, 0);     /* STA_REC_KEY_V2, two sec_key entries */
    t[4] = 0U;                                 /* SET_KEY */
    t[5] = 2U;                                 /* n_cipher */
    t[8] = MT7922_CONNAC_CIPHER_CCMP;          /* entry 1: group key (CCMP) */
    t[9] = 36U;
    t[10] = gtk_index;
    t[11] = 16U;
    for (i = 0; i < 16UL; ++i) t[12 + i] = gtk[i];
    t[44] = MT7922_CONNAC_CIPHER_BIP_CMAC_128; /* entry 2: IGTK */
    t[45] = 36U;
    t[47] = 16U;
    for (i = 0; i < 16UL; ++i) t[48 + i] = igtk[i];
    *payload_length = pos;
    return 0;
}

static void MgmtHeader(MT7922_FW_U8 *f, MT7922_FW_U8 fc0, MT7922_FW_U8 fc1,
                       const MT7922_FW_U8 sa[6], const MT7922_FW_U8 bssid[6])
{
    MT7922_FW_U32 i;
    zero_bytes(f, 24);
    f[0] = fc0; f[1] = fc1;
    for (i = 0; i < 6UL; ++i) { f[4 + i] = bssid[i]; f[10 + i] = sa[i]; f[16 + i] = bssid[i]; }
}

int mt7922_connac_build_auth(MT7922_FW_U8 *f, MT7922_FW_U32 capacity,
                             const MT7922_FW_U8 sa[6], const MT7922_FW_U8 bssid[6],
                             MT7922_FW_U32 *frame_length)
{
    if (f == 0 || sa == 0 || bssid == 0 || frame_length == 0 || capacity < 30UL) return -1;
    MgmtHeader(f, 0xB0U, 0x00U, sa, bssid);
    f[24] = 0; f[25] = 0;          /* Open System */
    f[26] = 1; f[27] = 0;          /* transaction 1 */
    f[28] = 0; f[29] = 0;          /* status */
    *frame_length = 30UL;
    return 0;
}

int mt7922_connac_build_assoc_req(MT7922_FW_U8 *f, MT7922_FW_U32 capacity,
                                  const MT7922_FW_U8 sa[6], const MT7922_FW_U8 bssid[6],
                                  const MT7922_FW_U8 *ssid, MT7922_FW_U32 ssid_length,
                                  int is_5ghz, const MT7922_FW_U8 *rsn_ie,
                                  MT7922_FW_U32 rsn_ie_length, MT7922_FW_U32 *frame_length)
{
    static const MT7922_FW_U8 rates24[8] = {0x82,0x84,0x8B,0x96,0x0C,0x12,0x18,0x24};
    static const MT7922_FW_U8 ext24[4] = {0x30,0x48,0x60,0x6C};
    static const MT7922_FW_U8 rates5[8] = {0x8C,0x12,0x98,0x24,0xB0,0x48,0x60,0x6C};
    MT7922_FW_U32 n, i;
    if (f == 0 || sa == 0 || bssid == 0 || frame_length == 0 || ssid_length > 32UL ||
        (ssid_length != 0 && ssid == 0) || rsn_ie_length > 64UL ||
        capacity < 28UL + 2UL + ssid_length + 10UL + 6UL + rsn_ie_length) return -1;
    MgmtHeader(f, 0x00U, 0x00U, sa, bssid);
    /* capability: ESS | Privacy | (2.4 GHz: short preamble, short slot) */
    put_le16(f + 24, (MT7922_FW_U16)(is_5ghz ? 0x0011U : 0x0431U));
    put_le16(f + 26, 10U);         /* listen interval */
    n = 28UL;
    f[n++] = 0U; f[n++] = (MT7922_FW_U8)ssid_length;
    for (i = 0; i < ssid_length; ++i) f[n++] = ssid[i];
    f[n++] = 1U; f[n++] = 8U;
    for (i = 0; i < 8UL; ++i) f[n++] = is_5ghz ? rates5[i] : rates24[i];
    if (!is_5ghz) { f[n++] = 50U; f[n++] = 4U; for (i = 0; i < 4UL; ++i) f[n++] = ext24[i]; }
    for (i = 0; i < rsn_ie_length; ++i) f[n++] = rsn_ie[i];
    *frame_length = n;
    return 0;
}

int mt7922_connac_build_deauth(MT7922_FW_U8 *f, MT7922_FW_U32 capacity,
                               const MT7922_FW_U8 sa[6], const MT7922_FW_U8 bssid[6],
                               MT7922_FW_U16 reason, MT7922_FW_U32 *frame_length)
{
    if (f == 0 || sa == 0 || bssid == 0 || frame_length == 0 || capacity < 26UL) return -1;
    MgmtHeader(f, 0xC0U, 0x00U, sa, bssid);
    put_le16(f + 24, reason);
    *frame_length = 26UL;
    return 0;
}

int mt7922_connac_build_eapol_data(MT7922_FW_U8 *f, MT7922_FW_U32 capacity,
                                   const MT7922_FW_U8 sa[6], const MT7922_FW_U8 bssid[6],
                                   const MT7922_FW_U8 *eapol, MT7922_FW_U32 eapol_length,
                                   MT7922_FW_U32 *frame_length)
{
    static const MT7922_FW_U8 llc[8] = {0xAA,0xAA,0x03,0x00,0x00,0x00,0x88,0x8E};
    MT7922_FW_U32 i;
    if (f == 0 || sa == 0 || bssid == 0 || eapol == 0 || frame_length == 0 ||
        eapol_length == 0 || capacity < 32UL + eapol_length) return -1;
    MgmtHeader(f, 0x08U, 0x01U, sa, bssid);      /* data, ToDS: A1 BSSID, A3 DA=AP */
    for (i = 0; i < 8UL; ++i) f[24 + i] = llc[i];
    for (i = 0; i < eapol_length; ++i) f[32 + i] = eapol[i];
    *frame_length = 32UL + eapol_length;
    return 0;
}

/* ======================================================================
 * R0.9.9.7: Block Ack, rate elements, peer capabilities
 * ====================================================================== */
int mt7922_connac_build_sta_ba(MT7922_FW_U8 *p, MT7922_FW_U32 capacity,
                               MT7922_FW_U8 bss_idx, MT7922_FW_U8 omac_idx,
                               MT7922_FW_U16 wcid, MT7922_FW_U8 tid, MT7922_FW_U8 ba_type,
                               int enable, MT7922_FW_U16 ssn, MT7922_FW_U16 winsize,
                               MT7922_FW_U32 *payload_length)
{
    MT7922_FW_U32 pos;
    MT7922_FW_U8 *t;
    if (p == 0 || payload_length == 0 || capacity < MT7922_CONNAC_STA_BA_BYTES ||
        wcid > 0x3FFU || tid > 7U || (ba_type != MT7922_CONNAC_BA_ORIGINATOR &&
        ba_type != MT7922_CONNAC_BA_RECIPIENT) || ssn > 0x0FFFU || winsize > 256U) return -1;
    zero_bytes(p, MT7922_CONNAC_STA_BA_BYTES);
    p[0] = bss_idx;                            /* struct sta_req_hdr */
    p[1] = (MT7922_FW_U8)(wcid & 0xFFU);
    p[4] = 1U;
    p[5] = omac_idx;
    p[6] = (MT7922_FW_U8)(wcid >> 8);
    pos = 8;
    t = AddTlv(p, &pos, 0x06U, 12U, p, 0);     /* STA_REC_BA */
    t[4] = tid;
    t[5] = ba_type;
    t[6] = 0U;                                 /* amsdu: not offered */
    t[7] = enable ? (MT7922_FW_U8)(1U << tid) : 0U;
    put_le16(t + 8, ssn);
    put_le16(t + 10, winsize);
    *payload_length = pos;
    return 0;
}

int mt7922_connac_build_assoc_req_ex(MT7922_FW_U8 *f, MT7922_FW_U32 capacity,
                                     const MT7922_FW_U8 sa[6], const MT7922_FW_U8 bssid[6],
                                     const MT7922_FW_U8 *ssid, MT7922_FW_U32 ssid_length,
                                     int is_5ghz, const MT7922_FW_U8 *ies,
                                     MT7922_FW_U32 ies_length, MT7922_FW_U32 *frame_length)
{
    MT7922_FW_U32 n, i;
    if (ies_length > MT7922_CONNAC_RATE_IES_MAX || (ies_length != 0UL && ies == 0) ||
        capacity < 28UL + 2UL + ssid_length + 10UL + 6UL + ies_length) return -1;
    if (mt7922_connac_build_assoc_req(f, capacity, sa, bssid, ssid, ssid_length,
                                      is_5ghz, 0, 0UL, &n) != 0) return -1;
    for (i = 0; i < ies_length; ++i) f[n++] = ies[i];
    *frame_length = n;
    return 0;
}

int mt7922_connac_build_rate_ies(MT7922_FW_U8 *out, MT7922_FW_U32 capacity,
                                 const MT7922_FW_U8 *rsn, MT7922_FW_U32 rsn_length,
                                 MT7922_FW_U32 which, MT7922_FW_U32 *out_length)
{
    static const MT7922_FW_U8 wmm[9] = { 0xDD, 7, 0x00, 0x50, 0xF2, 0x02, 0x00, 0x01, 0x00 };
    MT7922_FW_U32 n = 0UL, i = 0UL, j, insert, haveHt = 0UL;
    MT7922_FW_U16 cap;
    if (out == 0 || out_length == 0 || (rsn_length != 0UL && rsn == 0) ||
        rsn_length > 64UL ||
        capacity < rsn_length + 2UL + 26UL + 2UL + 12UL + 9UL + MT7922_CONNAC_HE_CAP_IE_BYTES) return -1;
    /* walk the given elements; HT/VHT go in front of an RSNXE (244) */
    insert = rsn_length;
    while (i + 2UL <= rsn_length) {
        if (i + 2UL + rsn[i + 1] > rsn_length) return -1;
        if (rsn[i] == 45U) haveHt = 1UL;
        if (rsn[i] == 244U && insert == rsn_length) insert = i;
        i += 2UL + rsn[i + 1];
    }
    if (i != rsn_length) return -1;
    for (j = 0UL; j < insert; ++j) out[n++] = rsn[j];
    if ((which & MT7922_CONNAC_IE_HT) != 0UL && !haveHt) {
        cap = MT7922_CONNAC_HT_CAP_OWN;
        if ((which & MT7922_CONNAC_IE_HT40) != 0UL) cap |= 0x0042U;   /* 40 MHz, SGI40 */
        out[n++] = 45U; out[n++] = 26U;
        put_le16(out + n, cap); n += 2UL;
        out[n++] = 0x17U;                      /* A-MPDU: 64 KB, 4 us */
        for (j = 0UL; j < 16UL; ++j) out[n + j] = 0U;
        out[n] = 0xFFU; out[n + 1UL] = 0xFFU;  /* RX MCS 0-15 */
        n += 16UL;
        for (j = 0UL; j < 7UL; ++j) out[n++] = 0U;   /* ext cap, TxBF, ASEL */
    }
    if ((which & MT7922_CONNAC_IE_VHT) != 0UL) {
        out[n++] = 191U; out[n++] = 12U;
        put_le32(out + n, MT7922_CONNAC_VHT_CAP_OWN); n += 4UL;
        put_le16(out + n, MT7922_CONNAC_VHT_MAP_2SS); n += 2UL;   /* RX MCS 0-9, 2 SS */
        put_le16(out + n, 0U); n += 2UL;
        put_le16(out + n, MT7922_CONNAC_VHT_MAP_2SS); n += 2UL;   /* TX */
        put_le16(out + n, 0U); n += 2UL;
    }
    for (j = insert; j < rsn_length; ++j) out[n++] = rsn[j];
    if ((which & MT7922_CONNAC_IE_HE) != 0UL) {   /* R0.9.13.0: HE Capabilities after RSNXE */
        out[n++] = 255U; out[n++] = 22U; out[n++] = 35U;
        for (j = 0UL; j < 6UL; ++j) out[n++] = 0U;    /* MAC: no +HTC, no TWT */
        for (j = 0UL; j < 11UL; ++j) out[n + j] = 0U;
        out[n] = (which & MT7922_CONNAC_IE_HE5G) != 0UL ? 0x04U : 0x00U;   /* 40/80 MHz in 5 GHz, else 20 MHz */
        out[n + 1UL] = 0x60U;                 /* LDPC in payload, SU PPDU 1x LTF 0.8 us GI */
        out[n + 9UL] = 0x80U;                 /* nominal packet padding 16 us (no PPE thresholds) */
        n += 11UL;
        put_le16(out + n, MT7922_CONNAC_HE_MAP_2SS); n += 2UL;   /* Rx HE-MCS <= 80 MHz */
        put_le16(out + n, MT7922_CONNAC_HE_MAP_2SS); n += 2UL;   /* Tx HE-MCS <= 80 MHz */
    }
    if ((which & MT7922_CONNAC_IE_WMM) != 0UL)
        for (j = 0UL; j < sizeof(wmm); ++j) out[n++] = wmm[j];
    *out_length = n;
    return 0;
}

int mt7922_connac_parse_peer_caps(const MT7922_FW_U8 *e, MT7922_FW_U32 length,
                                  MT7922_CONNAC_PEER_CAPS *c)
{
    MT7922_FW_U32 i = 0UL, len;
    if (c == 0 || (length != 0UL && e == 0)) return -1;
    zero_bytes((MT7922_FW_U8 *)c, sizeof(*c));
    while (i + 2UL <= length) {
        len = e[i + 1];
        if (i + 2UL + len > length) return -1;
        if (e[i] == 45U && len >= 26UL) {
            c->ht = 1;
            c->ht_cap = (MT7922_FW_U16)(e[i + 2] | (e[i + 3] << 8));
            c->ht_ampdu = e[i + 4];
            c->ht_mcs[0] = e[i + 5];
            c->ht_mcs[1] = e[i + 6];
        } else if (e[i] == 61U && len >= 22UL) {
            c->ht_op = 1;
            c->ht_primary = e[i + 2];
            c->ht_sco = (MT7922_FW_U8)(e[i + 3] & 0x03U);
            c->ht_any_width = (MT7922_FW_U8)((e[i + 3] >> 2) & 1U);
        } else if (e[i] == 191U && len >= 12UL) {
            c->vht = 1;
            c->vht_cap = get_le32(e + i + 2);
            c->vht_rx_map = (MT7922_FW_U16)(e[i + 6] | (e[i + 7] << 8));
            c->vht_tx_map = (MT7922_FW_U16)(e[i + 10] | (e[i + 11] << 8));
        } else if (e[i] == 192U && len >= 5UL) {
            c->vht_op = 1;
            c->vht_width = e[i + 2];
            c->vht_seg0 = e[i + 3];
            c->vht_seg1 = e[i + 4];
        } else if (e[i] == 0xDDU && len >= 7UL && e[i + 2] == 0x00U && e[i + 3] == 0x50U &&
                   e[i + 4] == 0xF2U && e[i + 5] == 0x02U && (e[i + 6] == 0x00U || e[i + 6] == 0x01U)) {
            c->wmm = 1;                        /* WMM Information / Parameter element */
        } else if (e[i] == 255U && len >= 22UL && e[i + 2] == 35U) {   /* R0.9.13.0: HE Capabilities */
            MT7922_FW_U32 k;
            c->he = 1;
            for (k = 0; k < 6UL; ++k) c->he_mac[k] = e[i + 3 + k];
            for (k = 0; k < 11UL; ++k) c->he_phy[k] = e[i + 9 + k];
            c->he_rx80 = (MT7922_FW_U16)(e[i + 20] | (e[i + 21] << 8));
            c->he_tx80 = (MT7922_FW_U16)(e[i + 22] | (e[i + 23] << 8));
        } else if (e[i] == 255U && len >= 7UL && e[i + 2] == 36U) {    /* R0.9.13.0: HE Operation */
            c->he_op = 1;
            c->he_params = (MT7922_FW_U32)e[i + 3] | ((MT7922_FW_U32)e[i + 4] << 8) |
                           ((MT7922_FW_U32)e[i + 5] << 16);
            c->he_color = e[i + 6];
        }
        i += 2UL + len;
    }
    return 0;
}

static int BlockAckAction(MT7922_FW_U8 *f, MT7922_FW_U32 capacity,
                          const MT7922_FW_U8 sa[6], const MT7922_FW_U8 bssid[6])
{
    if (f == 0 || sa == 0 || bssid == 0 || capacity < 36UL) return -1;
    MgmtHeader(f, 0xD0U, 0x00U, sa, bssid);    /* Action */
    f[24] = 3U;                                /* category Block Ack */
    return 0;
}

int mt7922_connac_build_addba_resp(MT7922_FW_U8 *f, MT7922_FW_U32 capacity,
                                   const MT7922_FW_U8 sa[6], const MT7922_FW_U8 bssid[6],
                                   MT7922_FW_U8 dialog, MT7922_FW_U16 status,
                                   MT7922_FW_U16 param, MT7922_FW_U16 timeout,
                                   MT7922_FW_U32 *frame_length)
{
    if (frame_length == 0 || BlockAckAction(f, capacity, sa, bssid) != 0) return -1;
    f[25] = 1U;                                /* ADDBA Response */
    f[26] = dialog;
    put_le16(f + 27, status);
    put_le16(f + 29, param);
    put_le16(f + 31, timeout);
    *frame_length = 33UL;
    return 0;
}

int mt7922_connac_build_addba_req(MT7922_FW_U8 *f, MT7922_FW_U32 capacity,
                                  const MT7922_FW_U8 sa[6], const MT7922_FW_U8 bssid[6],
                                  MT7922_FW_U8 dialog, MT7922_FW_U16 param,
                                  MT7922_FW_U16 timeout, MT7922_FW_U16 ssn,
                                  MT7922_FW_U32 *frame_length)
{
    if (frame_length == 0 || ssn > 0x0FFFU || BlockAckAction(f, capacity, sa, bssid) != 0) return -1;
    f[25] = 0U;                                /* ADDBA Request */
    f[26] = dialog;
    put_le16(f + 27, param);
    put_le16(f + 29, timeout);
    put_le16(f + 31, (MT7922_FW_U16)(ssn << 4));   /* starting sequence control */
    *frame_length = 33UL;
    return 0;
}
