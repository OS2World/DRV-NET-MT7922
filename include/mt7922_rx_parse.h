/* SPDX-License-Identifier: BSD-2-Clause */
/* (c) Sigurd Fastenrath - 2026 */
#ifndef MT7922_RX_PARSE_H
#define MT7922_RX_PARSE_H

#include "mt7922_fw.h"

#define MT7922_RX_BEACON_SSID_MAX 32U

typedef struct _MT7922_RX_BEACON_INFO {
    MT7922_FW_U32 frame_offset;
    MT7922_FW_U16 frame_control;
    MT7922_FW_U8 bssid[6];
    MT7922_FW_U8 ssid[MT7922_RX_BEACON_SSID_MAX + 1U];
    MT7922_FW_U8 ssid_length;
    MT7922_FW_U8 hidden_ssid;
    MT7922_FW_U8 channel;
    MT7922_FW_U8 rsn_present;
    MT7922_FW_U8 wpa2_psk;
    MT7922_FW_U8 wpa2_enterprise;
    MT7922_FW_U8 wpa3_sae;
    MT7922_FW_U8 wpa3_enterprise_suite_b;
    MT7922_FW_U8 wpa3_enterprise_192;
    MT7922_FW_U8 owe;
    MT7922_FW_U8 rsn_mfpc;
    MT7922_FW_U8 rsn_mfpr;
    MT7922_FW_U8 ccmp_pairwise;
    MT7922_FW_U8 ccmp256_pairwise;
    MT7922_FW_U8 gcmp_pairwise;
    MT7922_FW_U8 gcmp256_pairwise;
    MT7922_FW_U8 signal_valid;
    MT7922_FW_U8 rcpi;
    signed char rssi_dbm;
    /* R0.9.9.3: exact AKMs for the connection choice (wpa2_psk also counts FT) */
    MT7922_FW_U8 akm_psk;          /* 00-0F-AC:2 */
    MT7922_FW_U8 akm_psk_sha256;   /* 00-0F-AC:6 */
    MT7922_FW_U8 akm_sae;          /* 00-0F-AC:8 */
    MT7922_FW_U8 sae_h2e;          /* RSNXE bit 5: SAE hash-to-element */
} MT7922_RX_BEACON_INFO;

/* Returns 1 for a valid Beacon/Probe Response, 0 for another frame,
 * and -1 for a truncated or structurally invalid RXD/management frame. */
int mt7922_rx_parse_beacon(const MT7922_FW_U8 *raw,
                           MT7922_FW_U32 raw_length,
                           MT7922_RX_BEACON_INFO *info);

/* R0.9.2.0: offset of the 802.11 header behind a normal RXD (same group
 * order as mt7922_rx_parse_beacon). Returns 0 when at least a 24-byte
 * 802.11 header follows, -1 otherwise. */
int mt7922_rx_frame_offset(const MT7922_FW_U8 *raw, MT7922_FW_U32 raw_length,
                           MT7922_FW_U32 *frame_offset);

const char *mt7922_rx_security_name(const MT7922_RX_BEACON_INFO *info);
const char *mt7922_rx_cipher_name(const MT7922_RX_BEACON_INFO *info);
const char *mt7922_rx_pmf_name(const MT7922_RX_BEACON_INFO *info);

#endif
