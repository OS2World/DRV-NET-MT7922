/* SPDX-License-Identifier: BSD-2-Clause */
/* (c) Sigurd Fastenrath - 2026 */
#ifndef MT7922_CONNAC_H
#define MT7922_CONNAC_H

#include "mt7922_fw.h"

#define MT7922_CONNAC_MCU_TXD_BYTES       64UL /* legacy/CE MCU TXD */
#define MT7922_CONNAC_MCU_UNI_TXD_BYTES   48UL /* mt76_connac2_mcu_uni_txd */
#define MT7922_CONNAC_MCU_RXD_BYTES       36UL
/* Linux struct mt76_connac_config: le16 id, u8 type, u8 resp_type,
 * le16 data_size, le16 resv, u8 data[320] = 328 bytes. R0.9.1.4: the former
 * 321-byte layout put "KeepFullPwr 1" at offset 1, so data_size became
 * 'p','F' = 0x4670 and the firmware asserted (wsys_cfg_chip.c #2318,
 * "0, 0x4670"; G14 coredump 17.11.2026). */
#define MT7922_CONNAC_CHIP_CONFIG_BYTES       328UL
#define MT7922_CONNAC_CHIP_CONFIG_DATA_OFFSET 8UL
#define MT7922_CONNAC_HW_SCAN_REQ_BYTES   1186UL
#define MT7922_CONNAC_MCU_FRAME_MAX       (MT7922_CONNAC_MCU_TXD_BYTES + MT7922_CONNAC_HW_SCAN_REQ_BYTES)
#define MT7922_CONNAC_FW_SCATTER_CID      0xEEU
#define MT7922_CONNAC_PATCH_SEM_GET       1UL
#define MT7922_CONNAC_PATCH_SEM_RELEASE   0UL
#define MT7922_CONNAC_PATCH_NOT_DL_FAIL   0U
#define MT7922_CONNAC_PATCH_IS_DL         1U
#define MT7922_CONNAC_PATCH_NOT_DL_OK     2U
#define MT7922_CONNAC_PATCH_REL_OK        3U
#define MT7922_CONNAC_CE_GET_NIC_CAPAB     0x8AU
#define MT7922_CONNAC_CE_SET_RX_FILTER     0x0AU
#define MT7922_CONNAC_UNI_SNIFFER           0x24U
#define MT7922_CONNAC_CE_CHIP_CONFIG         0xCAU
#define MT7922_CONNAC_CE_SET_CHAN_DOMAIN     0x0FU
#define MT7922_CONNAC_EXT_MAC_INIT_CTRL     0x46U
#define MT7922_CONNAC_EXT_SET_RX_PATH       0x4EU
#define MT7922_CONNAC_EXT_CHANNEL_SWITCH    0x08U

/* Connac2 MCU TXD set_query values from Linux mt76_connac_mcu.h:
 * MCU_Q_QUERY=0, MCU_Q_SET=1, MCU_Q_RESERVED=2, MCU_Q_NA=3.
 */
enum MT7922_CONNAC_MCU_SET_QUERY {
    MT7922_CONNAC_MCU_Q_QUERY = 0,
    MT7922_CONNAC_MCU_Q_SET = 1,
    MT7922_CONNAC_MCU_Q_RESERVED = 2,
    MT7922_CONNAC_MCU_Q_NA = 3
};
#define MT7922_NIC_CAP_MAC_ADDR            7UL
#define MT7922_NIC_CAP_PHY                 8UL
#define MT7922_NIC_CAP_6G                  0x17UL
#define MT7922_NIC_CAP_CHIP_CAP            0x20UL
#define MT7922_NIC_CAP_VALID_MAC           0x0001UL
#define MT7922_NIC_CAP_VALID_PHY           0x0002UL
#define MT7922_NIC_CAP_VALID_6G            0x0004UL
#define MT7922_NIC_CAP_VALID_CHIP          0x0008UL

/* Command identifiers are the low-byte MCU_FW_PREFIX command IDs. */
typedef struct _MT7922_NIC_CAPABILITIES {
    MT7922_FW_U32 element_count;
    MT7922_FW_U32 parsed_count;
    MT7922_FW_U32 valid_mask;
    MT7922_FW_U8 mac[6];
    MT7922_FW_U8 phy_ht, phy_vht, phy_5g, phy_max_bw, phy_nss, phy_dbdc;
    MT7922_FW_U8 phy_tx_ldpc, phy_rx_ldpc, phy_tx_stbc, phy_rx_stbc;
    MT7922_FW_U8 phy_hw_path, phy_he, has_6g;
    MT7922_FW_U32 chip_cap_low, chip_cap_high;
} MT7922_NIC_CAPABILITIES;

/* R0.9.1.2: Linux mt76_connac_mcu_set_channel_domain() payload for the
 * German 2.4/5-GHz channel plan used by the passive scan (32 channels).
 * Header: alpha2[4], bw_2g, bw_5g, bw_6g, pad, n_2ch, n_5ch, n_6ch, pad;
 * then n * {le16 hw_value, le16 pad, le32 ieee80211 channel flags}. */
#define MT7922_CONNAC_CHAN_DOMAIN_HDR_BYTES   12UL
#define MT7922_CONNAC_CHAN_DOMAIN_ENTRY_BYTES 8UL
#define MT7922_CONNAC_CHAN_DOMAIN_CHANNELS    37UL   /* R0.9.9.4: 13 + 24 */
#define MT7922_CONNAC_CHAN_DOMAIN_BYTES \
    (MT7922_CONNAC_CHAN_DOMAIN_HDR_BYTES + \
     MT7922_CONNAC_CHAN_DOMAIN_CHANNELS * MT7922_CONNAC_CHAN_DOMAIN_ENTRY_BYTES)
#define MT7922_IEEE80211_CHAN_NO_IR  0x00000002UL
#define MT7922_IEEE80211_CHAN_RADAR  0x00000008UL
int mt7922_connac_build_channel_domain(MT7922_FW_U8 *payload,
                                       MT7922_FW_U32 capacity,
                                       MT7922_FW_U32 *payload_length);
int mt7922_connac_build_passive_scan_request(MT7922_FW_U8 *request,
                                                MT7922_FW_U32 capacity,
                                                MT7922_FW_U8 sequence,
                                                MT7922_FW_U32 *request_length);
int mt7922_connac_parse_nic_capability(const MT7922_FW_U8 *data,
                                       MT7922_FW_U32 length,
                                       MT7922_NIC_CAPABILITIES *caps);
int mt7922_connac_command_cid(enum MT7922_FW_COMMAND command);
int mt7922_connac_is_uni_command(enum MT7922_FW_COMMAND command);
int mt7922_connac_uni_cid(enum MT7922_FW_COMMAND command);

/* ---- R0.9.2.0 station path, Linux mt76_connac / mt7921 ---------------- */
#define MT7922_CONNAC_UNI_DEV_INFO          0x01U /* MCU_UNI_CMD_DEV_INFO_UPDATE */
#define MT7922_CONNAC_UNI_BSS_INFO          0x02U /* MCU_UNI_CMD_BSS_INFO_UPDATE */
#define MT7922_CONNAC_UNI_ROC               0x27U /* MCU_UNI_CMD_ROC */
#define MT7922_CONNAC_UNI_EVENT_ROC         0x27U /* MCU_UNI_EVENT_ROC */
#define MT7922_CONNAC_UNI_STA_REC           0x03U /* MCU_UNI_CMD_STA_REC_UPDATE */
#define MT7922_CONNAC_CONNECTION_INFRA_AP   0x00010002UL /* STA_TYPE_AP|NETWORK_INFRA */
#define MT7922_CONNAC_STA_REC_MAX_BYTES     256UL  /* R0.9.13.0: +STA_REC_HE/HE_V2 (was 224) */
#define MT7922_CONNAC_STA_KEY_BYTES         88UL  /* hdr 8 + KEY_V2 tlv 44, R0.9.9.3: 80 with two ciphers (IGTK) */
#define MT7922_CONNAC_CIPHER_BIP_CMAC_128   10U   /* MCU_CIPHER_BIP_CMAC_128 */
#define MT7922_CONNAC_CIPHER_CCMP           5U    /* MCU_CIPHER_AES_CCMP */
#define MT7922_CONNAC_STA_STATE_NONE        0U
#define MT7922_CONNAC_STA_STATE_ASSOC       2U
#define MT7922_CONNAC_UNI_DEV_INFO_BYTES    16UL  /* hdr 4 + DEV_INFO_ACTIVE tlv 12 */
#define MT7922_CONNAC_UNI_BSS_BASIC_BYTES   36UL  /* hdr 4 + bss_basic_tlv 32 */
#define MT7922_CONNAC_UNI_ROC_ACQUIRE_BYTES 28UL  /* hdr 4 + roc_acquire_tlv 24 */
#define MT7922_CONNAC_UNI_ROC_ABORT_BYTES   16UL  /* hdr 4 + roc_abort_tlv 12 */
#define MT7922_CONNAC_UNI_BSS_RLM_BYTES     20UL  /* hdr 4 + rlm_tlv 16 */
#define MT7922_CONNAC_UNI_BSS_QBSS_BYTES    8UL   /* R0.9.13.0: UNI_BSS_INFO_QBSS tlv */
#define MT7922_CONNAC_EDCA_BYTES            44UL  /* R0.9.13.0: SET_EDCA_PARMS 4x10 + 4 */
#define MT7922_CONNAC_CONNECTION_INFRA_STA  0x00010001UL /* STA_TYPE_STA|NETWORK_INFRA */
#define MT7922_CONNAC_ROC_REQ_JOIN          0U
#define MT7922_CONNAC_ROC_REQ_ROC           1U
/* Connac2 data/management TXWI = 32-byte TXD (mt76_connac2_mac_write_txwi)
 * + 32-byte struct mt76_connac_hw_txp (msdu_id[4], 2 x txp_ptr). */
#define MT7922_CONNAC_TXD_BYTES             32UL
#define MT7922_CONNAC_TXP_BYTES             32UL
#define MT7922_CONNAC_TXWI_BYTES            64UL
#define MT7922_CONNAC_LMAC_ALTX0            0x10UL
#define MT7922_CONNAC_MSDU_ID_VALID         0x8000U
#define MT7922_CONNAC_TXP_LEN_LAST          0x8000U
#define MT7922_CONNAC_TXD_PID_FIRST         3UL   /* MT_PACKET_ID_FIRST */
#define MT7922_CONNAC_MGMT_FRAME_MAX        512UL
#define MT7922_CONNAC_DATA_FRAME_MAX        1600UL /* R0.9.3.0: 32-byte header+SNAP + 1500 */
#define MT7922_CONNAC_TXD3_PROTECT_FRAME    0x00000002UL /* Linux MT_TXD3_PROTECT_FRAME */
/* RXD0 bits 31:27 (MT_RXD0_PKT_TYPE). */
#define MT7922_CONNAC_PKT_TYPE_TXS          0U
#define MT7922_CONNAC_PKT_TYPE_NORMAL       2U
#define MT7922_CONNAC_PKT_TYPE_TXRX_NOTIFY  6U
#define MT7922_CONNAC_PKT_TYPE_RX_EVENT     7U

int mt7922_connac_build_uni_dev_info(MT7922_FW_U8 *payload, MT7922_FW_U32 capacity,
                                     MT7922_FW_U8 omac_idx, MT7922_FW_U8 band_idx,
                                     const MT7922_FW_U8 mac[6], int active,
                                     MT7922_FW_U32 *payload_length);
/* R0.9.13.0: Linux parity for the BSS and the TX queues */
int mt7922_connac_set_uni_bss_basic_phymode(MT7922_FW_U8 *payload, MT7922_FW_U32 length, int is5g, int he);
int mt7922_connac_append_uni_bss_qbss(MT7922_FW_U8 *payload, MT7922_FW_U32 capacity,
                                      MT7922_FW_U32 *length, int qos);
int mt7922_connac_build_edca(MT7922_FW_U8 *p, MT7922_FW_U32 capacity, MT7922_FW_U8 bss_idx,
                             int qos, MT7922_FW_U8 wmm_idx, MT7922_FW_U32 *payload_length);
int mt7922_connac_build_uni_bss_basic(MT7922_FW_U8 *payload, MT7922_FW_U32 capacity,
                                      MT7922_FW_U8 bss_idx, MT7922_FW_U8 omac_idx,
                                      MT7922_FW_U8 band_idx, MT7922_FW_U8 wmm_idx,
                                      MT7922_FW_U32 conn_type, MT7922_FW_U16 wcid,
                                      int active, MT7922_FW_U32 *payload_length);
/* R0.9.2.1: mt76_connac_mcu_uni_add_bss(): bssid, beacon interval and
 * DTIM into an already built BSS_INFO basic payload; conn_state = !enable. */
int mt7922_connac_set_uni_bss_basic_bssid(MT7922_FW_U8 *payload, MT7922_FW_U32 length,
                                          const MT7922_FW_U8 bssid[6],
                                          MT7922_FW_U16 beacon_interval,
                                          MT7922_FW_U8 dtim_period, int enable);
int mt7922_connac_build_uni_bss_rlm(MT7922_FW_U8 *payload, MT7922_FW_U32 capacity,
                                    MT7922_FW_U8 bss_idx, MT7922_FW_U8 channel,
                                    int is_5ghz, MT7922_FW_U8 tx_streams,
                                    MT7922_FW_U8 rx_streams,
                                    MT7922_FW_U32 *payload_length);
/* R0.9.9.7: RLM with channel width like mt76_connac_mcu_uni_set_chctx():
 * bw 0 = 20, 1 = 40, 2 = 80 MHz; center = center channel of the BSS;
 * sco 1 (SCA) when the control channel is below the center, 3 (SCB) above. */
int mt7922_connac_set_uni_bss_rlm_width(MT7922_FW_U8 *payload, MT7922_FW_U32 length,
                                        MT7922_FW_U8 bw, MT7922_FW_U8 center);
/* R0.9.2.1: STA_REC_UPDATE like mt76_connac_mcu_sta_cmd():
 * sta_req_hdr + [BASIC] + [PHY, RA, STATE] + WTBL{RESET_AND_SET:
 * GENERIC, RX, HDR_TRANS}. peer == 0 builds the vif/bmc record (no BASIC,
 * WTBL generic with BSSID peer and muar 0xe). */
typedef struct _MT7922_CONNAC_STA_REC {
    MT7922_FW_U8 bss_idx;
    MT7922_FW_U8 omac_idx;
    MT7922_FW_U16 wcid;
    int enable;
    int newly;
    int with_basic;          /* sta present (or !offload_fw) */
    int with_sta_tlv;        /* PHY/RA/STATE (sta && enable) */
    MT7922_FW_U32 conn_type;
    MT7922_FW_U16 aid;
    MT7922_FW_U8 peer[6];
    MT7922_FW_U8 qos;
    MT7922_FW_U8 phy_type;
    MT7922_FW_U16 basic_rate;
    MT7922_FW_U16 legacy;
    MT7922_FW_U8 rcpi;
    MT7922_FW_U8 state;
    int bmc;                 /* WTBL generic for the vif bmc entry */
    int ht;                  /* R0.9.9.2: STA_REC_HT, HT phy type, MCS mask, A-MPDU params */
    MT7922_FW_U16 ht_cap;    /* R0.9.9.2: HT capability info of the peer */
    MT7922_FW_U8 rx_mcs[2];  /* R0.9.9.2: MCS 0-15 the peer receives */
    /* R0.9.9.7 (all zero = layout before R0.9.9.7) */
    MT7922_FW_U8 ampdu;      /* PHY A-MPDU params of the peer (factor | density << 2) */
    MT7922_FW_U8 ampdu_valid;/* 0: 0x17 like R0.9.9.2 */
    int wtbl_ht;             /* WTBL_HT {ht, ldpc, af, mm} */
    MT7922_FW_U8 ldpc;       /* peer receives LDPC (HT) */
    int vht;                 /* STA_REC_VHT + WTBL_VHT, PHY type |VHT */
    MT7922_FW_U32 vht_cap;   /* VHT capability info of the peer */
    MT7922_FW_U16 vht_rx_map;
    MT7922_FW_U16 vht_tx_map;
    MT7922_FW_U8 vht_ldpc;
    MT7922_FW_U8 bw;         /* 0 = 20, 1 = 40, 2 = 80 MHz (STATE vht_opmode) */
    MT7922_FW_U8 nss;        /* spatial streams of the peer (1 or 2) */
    /* R0.9.13.0: 802.11ax (all zero = no HE) */
    int he;                  /* STA_REC_HE + STA_REC_HE_V2, PHY type |HE */
    MT7922_FW_U8 he_mac[6];  /* HE MAC capabilities of the peer */
    MT7922_FW_U8 he_phy[11]; /* HE PHY capabilities of the peer */
    MT7922_FW_U16 he_mcs80;  /* HE-MCS map <= 80 MHz both sides support */
} MT7922_CONNAC_STA_REC;

int mt7922_connac_build_sta_rec(MT7922_FW_U8 *payload, MT7922_FW_U32 capacity,
                                const MT7922_CONNAC_STA_REC *rec,
                                MT7922_FW_U32 *payload_length);
/* mt76_connac_mcu_add_key(): sta_req_hdr + STA_REC_KEY_V2 (one sec_key). */
int mt7922_connac_build_sta_key(MT7922_FW_U8 *payload, MT7922_FW_U32 capacity,
                                MT7922_FW_U8 bss_idx, MT7922_FW_U8 omac_idx,
                                MT7922_FW_U16 wcid, MT7922_FW_U8 key_index,
                                const MT7922_FW_U8 *key, MT7922_FW_U32 key_length,
                                MT7922_FW_U32 *payload_length);
/* R0.9.9.3 (PMF): STA_REC_KEY_V2 with two ciphers like mt76 for
 * BIP-CMAC-128: the group CCMP key again plus the IGTK (bss wcid). */
int mt7922_connac_build_sta_key_igtk(MT7922_FW_U8 *payload, MT7922_FW_U32 capacity,
                                     MT7922_FW_U8 bss_idx, MT7922_FW_U8 omac_idx,
                                     MT7922_FW_U16 wcid, MT7922_FW_U8 gtk_index,
                                     const MT7922_FW_U8 gtk[16], const MT7922_FW_U8 igtk[16],
                                     MT7922_FW_U32 *payload_length);
int mt7922_connac_build_auth(MT7922_FW_U8 *frame, MT7922_FW_U32 capacity,
                             const MT7922_FW_U8 sa[6], const MT7922_FW_U8 bssid[6],
                             MT7922_FW_U32 *frame_length);
int mt7922_connac_build_assoc_req(MT7922_FW_U8 *frame, MT7922_FW_U32 capacity,
                                  const MT7922_FW_U8 sa[6], const MT7922_FW_U8 bssid[6],
                                  const MT7922_FW_U8 *ssid, MT7922_FW_U32 ssid_length,
                                  int is_5ghz, const MT7922_FW_U8 *rsn_ie,
                                  MT7922_FW_U32 rsn_ie_length, MT7922_FW_U32 *frame_length);
int mt7922_connac_build_deauth(MT7922_FW_U8 *frame, MT7922_FW_U32 capacity,
                               const MT7922_FW_U8 sa[6], const MT7922_FW_U8 bssid[6],
                               MT7922_FW_U16 reason, MT7922_FW_U32 *frame_length);
int mt7922_connac_build_eapol_data(MT7922_FW_U8 *frame, MT7922_FW_U32 capacity,
                                   const MT7922_FW_U8 sa[6], const MT7922_FW_U8 bssid[6],
                                   const MT7922_FW_U8 *eapol, MT7922_FW_U32 eapol_length,
                                   MT7922_FW_U32 *frame_length);
/* R0.9.9.7: STA_REC_BA (mt76_connac_mcu_sta_ba): sta_req_hdr + one
 * sta_rec_ba {tid, ba_type, amsdu, ba_en = enable << tid, ssn, winsize}. */
#define MT7922_CONNAC_BA_ORIGINATOR   1U
#define MT7922_CONNAC_BA_RECIPIENT    2U
#define MT7922_CONNAC_STA_BA_BYTES    20UL
int mt7922_connac_build_sta_ba(MT7922_FW_U8 *payload, MT7922_FW_U32 capacity,
                               MT7922_FW_U8 bss_idx, MT7922_FW_U8 omac_idx,
                               MT7922_FW_U16 wcid, MT7922_FW_U8 tid, MT7922_FW_U8 ba_type,
                               int enable, MT7922_FW_U16 ssn, MT7922_FW_U16 winsize,
                               MT7922_FW_U32 *payload_length);
/* R0.9.9.7: Association Request with extra elements (HT/VHT/WMM built by
 * mt7922_connac_build_rate_ies); ies may hold RSN/RSNXE/HT/VHT/WMM. */
int mt7922_connac_build_assoc_req_ex(MT7922_FW_U8 *frame, MT7922_FW_U32 capacity,
                                     const MT7922_FW_U8 sa[6], const MT7922_FW_U8 bssid[6],
                                     const MT7922_FW_U8 *ssid, MT7922_FW_U32 ssid_length,
                                     int is_5ghz, const MT7922_FW_U8 *ies,
                                     MT7922_FW_U32 ies_length, MT7922_FW_U32 *frame_length);
/* R0.9.9.7: our capability elements for the Association Request.
 * rsn (RSN, RSNXE from MT7922FWLOAD) is copied; HT Capabilities (and VHT
 * Capabilities on 5 GHz) go before an RSNXE, the WMM element comes last.
 * An HT element already present in rsn is kept and not added twice. */
#define MT7922_CONNAC_IE_HT      0x01UL   /* HT Capabilities, 2 streams, SGI20 */
#define MT7922_CONNAC_IE_HT40    0x02UL   /* ... 40 MHz and SGI40 */
#define MT7922_CONNAC_IE_VHT     0x04UL   /* VHT Capabilities (5 GHz), MCS 0-9, 2 streams */
#define MT7922_CONNAC_IE_WMM     0x08UL   /* WMM Information Element (QoS) */
#define MT7922_CONNAC_IE_HE      0x10UL   /* R0.9.13.0: HE Capabilities (802.11ax), MCS 0-11, 2 streams */
#define MT7922_CONNAC_IE_HE5G    0x20UL   /* R0.9.13.0: ... with 40/80 MHz in 5 GHz (else 40 MHz in 2.4 GHz) */
#define MT7922_CONNAC_HE_MAP_2SS 0xFFFAU  /* R0.9.13.0: HE-MCS 0-11 on 2 streams */
#define MT7922_CONNAC_HE_CAP_IE_BYTES 24UL /* 255, len 22, ext 35, MAC 6, PHY 11, MCS 4 */
#define MT7922_CONNAC_HT_CAP_OWN  0x012DU /* LDPC, SM-PS off, SGI20, RX-STBC 1 */
#define MT7922_CONNAC_VHT_CAP_OWN 0x338001B0UL
#define MT7922_CONNAC_VHT_MAP_2SS 0xFFFAU
#define MT7922_CONNAC_RATE_IES_MAX 160UL
int mt7922_connac_build_rate_ies(MT7922_FW_U8 *out, MT7922_FW_U32 capacity,
                                 const MT7922_FW_U8 *rsn, MT7922_FW_U32 rsn_length,
                                 MT7922_FW_U32 which, MT7922_FW_U32 *out_length);
/* R0.9.9.7: capabilities of the AP from an (Re)Association Response body
 * (after the 6 fixed bytes) or a Beacon body. */
typedef struct _MT7922_CONNAC_PEER_CAPS {
    int wmm;                 /* WMM Parameter/Information element present */
    int ht;                  /* HT Capabilities present */
    MT7922_FW_U16 ht_cap;
    MT7922_FW_U8 ht_ampdu;
    MT7922_FW_U8 ht_mcs[2];
    int ht_op;               /* HT Operation present */
    MT7922_FW_U8 ht_primary;
    MT7922_FW_U8 ht_sco;     /* 0 none, 1 above, 3 below */
    MT7922_FW_U8 ht_any_width;
    int vht;                 /* VHT Capabilities present */
    MT7922_FW_U32 vht_cap;
    MT7922_FW_U16 vht_rx_map;
    MT7922_FW_U16 vht_tx_map;
    int vht_op;              /* VHT Operation present */
    MT7922_FW_U8 vht_width;  /* 0 = 20/40, 1 = 80 (or 160/80+80) */
    MT7922_FW_U8 vht_seg0;
    MT7922_FW_U8 vht_seg1;
    /* R0.9.13.0: 802.11ax */
    int he;                  /* HE Capabilities (255/35) present */
    MT7922_FW_U8 he_mac[6];
    MT7922_FW_U8 he_phy[11];
    MT7922_FW_U16 he_rx80;   /* Rx HE-MCS map <= 80 MHz */
    MT7922_FW_U16 he_tx80;
    int he_op;               /* HE Operation (255/36) present */
    MT7922_FW_U32 he_params; /* HE Operation Parameters (24 bits) */
    MT7922_FW_U8 he_color;   /* BSS Color Information */
} MT7922_CONNAC_PEER_CAPS;
/* R0.9.13.0: HE-MCS map with the lower value per stream (3 = not supported) */
MT7922_FW_U16 mt7922_connac_he_mcs_min(MT7922_FW_U16 a, MT7922_FW_U16 b);
/* R0.9.13.0: BSS_INFO HE_BASIC (5) + BSS_COLOR (4) like mt76_connac_mcu_uni_add_bss */
#define MT7922_CONNAC_UNI_BSS_HE_BYTES 28UL   /* hdr 4 + he 16 + color 8 */
int mt7922_connac_build_uni_bss_he(MT7922_FW_U8 *payload, MT7922_FW_U32 capacity, MT7922_FW_U8 bss_idx,
                                   MT7922_FW_U16 rts_thres, MT7922_FW_U8 pe_duration, MT7922_FW_U16 mcs80,
                                   int color_enable, MT7922_FW_U8 color, MT7922_FW_U32 *payload_length);
int mt7922_connac_parse_peer_caps(const MT7922_FW_U8 *ies, MT7922_FW_U32 length,
                                  MT7922_CONNAC_PEER_CAPS *caps);
/* R0.9.9.7: ADDBA Request/Response action frames (category 3, Block Ack).
 * param = BA parameter set (bit0 A-MSDU, bit1 immediate, tid << 2, size << 6). */
int mt7922_connac_build_addba_resp(MT7922_FW_U8 *frame, MT7922_FW_U32 capacity,
                                   const MT7922_FW_U8 sa[6], const MT7922_FW_U8 bssid[6],
                                   MT7922_FW_U8 dialog, MT7922_FW_U16 status,
                                   MT7922_FW_U16 param, MT7922_FW_U16 timeout,
                                   MT7922_FW_U32 *frame_length);
int mt7922_connac_build_addba_req(MT7922_FW_U8 *frame, MT7922_FW_U32 capacity,
                                  const MT7922_FW_U8 sa[6], const MT7922_FW_U8 bssid[6],
                                  MT7922_FW_U8 dialog, MT7922_FW_U16 param,
                                  MT7922_FW_U16 timeout, MT7922_FW_U16 ssn,
                                  MT7922_FW_U32 *frame_length);
/* Generic 802.11 TXWI: lmac queue (ALTX0 for management, AC01 = BE for
 * non-QoS data); fixed lowest rate for both (mac80211 USE_MINRATE). */
#define MT7922_CONNAC_TXWI_AUTORATE 0x00000001UL   /* R0.9.6.0: unicast data without fixed rate */
#define MT7922_CONNAC_TXWI_BA       0x00000002UL   /* R0.9.9.7: QoS data may be aggregated (no BA_DISABLE) */
#define MT7922_CONNAC_TXWI_SN       0x00000004UL   /* R0.9.9.7: TXD3 SN_VALID, sequence in bits 16..27 */
#define MT7922_CONNAC_TXWI_SN_SHIFT 16
int mt7922_connac_build_txwi_80211_ex(MT7922_FW_U8 *txwi, const MT7922_FW_U8 *frame,
                                      MT7922_FW_U32 frame_length, MT7922_FW_U16 wcid,
                                      MT7922_FW_U8 omac_idx, int is_5ghz,
                                      MT7922_FW_U8 pid, MT7922_FW_U16 token,
                                      MT7922_FW_U32 frame_bus, MT7922_FW_U32 lmac_queue,
                                      MT7922_FW_U32 flags);
int mt7922_connac_build_txwi_80211(MT7922_FW_U8 *txwi, const MT7922_FW_U8 *frame,
                                   MT7922_FW_U32 frame_length, MT7922_FW_U16 wcid,
                                   MT7922_FW_U8 omac_idx, int is_5ghz,
                                   MT7922_FW_U8 pid, MT7922_FW_U16 token,
                                   MT7922_FW_U32 frame_bus, MT7922_FW_U32 lmac_queue);
int mt7922_connac_build_uni_roc_acquire(MT7922_FW_U8 *payload, MT7922_FW_U32 capacity,
                                        MT7922_FW_U8 bss_idx, MT7922_FW_U8 token,
                                        MT7922_FW_U8 channel, int is_5ghz,
                                        MT7922_FW_U32 max_interval_ms,
                                        MT7922_FW_U8 req_type,
                                        MT7922_FW_U32 *payload_length);
int mt7922_connac_build_uni_roc_abort(MT7922_FW_U8 *payload, MT7922_FW_U32 capacity,
                                      MT7922_FW_U8 bss_idx, MT7922_FW_U8 token,
                                      MT7922_FW_U32 *payload_length);
int mt7922_connac_build_probe_request(MT7922_FW_U8 *frame, MT7922_FW_U32 capacity,
                                      const MT7922_FW_U8 sa[6],
                                      const MT7922_FW_U8 bssid[6],
                                      const MT7922_FW_U8 *ssid, MT7922_FW_U32 ssid_length,
                                      int is_5ghz, MT7922_FW_U32 *frame_length);
int mt7922_connac_build_mgmt_txwi(MT7922_FW_U8 *txwi, const MT7922_FW_U8 *frame,
                                  MT7922_FW_U32 frame_length, MT7922_FW_U16 wcid,
                                  MT7922_FW_U8 omac_idx, int is_5ghz,
                                  MT7922_FW_U8 pid, MT7922_FW_U16 token,
                                  MT7922_FW_U32 frame_bus);
int mt7922_connac_build_mcu_frame(MT7922_FW_U8 *frame,
                                  MT7922_FW_U32 capacity,
                                  enum MT7922_FW_COMMAND command,
                                  MT7922_FW_U8 sequence,
                                  const MT7922_FW_U8 *payload,
                                  MT7922_FW_U32 payload_length,
                                  MT7922_FW_U32 *frame_length);
int mt7922_connac_parse_response(const MT7922_FW_U8 *data,
                                 MT7922_FW_U32 length,
                                 MT7922_FW_U8 expected_sequence,
                                 enum MT7922_FW_COMMAND command,
                                 MT7922_FW_U8 *response_code);
int mt7922_connac_map_response(enum MT7922_FW_COMMAND command,
                               const MT7922_FW_U8 *request_payload,
                               MT7922_FW_U32 request_length,
                               MT7922_FW_U8 response_code);

#endif
