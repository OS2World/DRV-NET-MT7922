/* SPDX-License-Identifier: BSD-2-Clause */
/* (c) Sigurd Fastenrath - 2026 */
#ifndef MT7922_PACKET_H
#define MT7922_PACKET_H
#include "mt7922_net.h"
#define MTPKT_MAX_FRAME 2304UL
#define MTPKT_MAX_SLOTS 128UL  /* 1.0 Test 2: 94 RX + reorder + TX headroom; R0.9.9.8: 96 */
#define MTPKT_FREE 0U
#define MTPKT_RX_READY 1U
#define MTPKT_RX_HELD 2U
#define MTPKT_TX_QUEUED 3U
#define MTPKT_TX_DEVICE 4U
#define MTPKT_E_NOT_OWNER -20
typedef struct MTPKT_SLOT {
    MTNET_U32 generation;
    MTNET_U32 length;
    MTNET_U32 state;
    MTNET_U8 data[MTPKT_MAX_FRAME];
} MTPKT_SLOT;
typedef struct MTPKT_POOL {
    MTNET_U32 count;
    MTPKT_SLOT *slots;
} MTPKT_POOL;
void mtpkt_pool_init(MTPKT_POOL *pool, MTPKT_SLOT *slots, MTNET_U32 count);
int mtpkt_acquire(MTPKT_POOL *pool, MTNET_U32 *token, MTNET_U8 **data);
/* R0.9.9.8: free slots (the receive path keeps a headroom for sending) */
MTNET_U32 mtpkt_free_count(const MTPKT_POOL *pool);
int mtpkt_set_length(MTPKT_POOL *pool, MTNET_U32 token, MTNET_U32 length);
int mtpkt_rx_indicate(MTPKT_POOL *pool, MTNET_U32 token, int wait_release);
int mtpkt_rx_release(MTPKT_POOL *pool, MTNET_U32 token);
int mtpkt_tx_submit(MTPKT_POOL *pool, MTNET_U32 token);
int mtpkt_tx_complete(MTPKT_POOL *pool, MTNET_U32 token);
int mtpkt_cancel(MTPKT_POOL *pool, MTNET_U32 token);
/* Station-mode Ethernet <-> 802.11 data framing. QoS, WDS and four-address
 * frames are intentionally rejected until their queue/control semantics exist. */
int mtpkt_eth_to_80211(const MTNET_U8 *eth, MTNET_U32 eth_len,
                       const MTNET_U8 sta[6], const MTNET_U8 bssid[6],
                       MTNET_U16 sequence, MTNET_U8 *out,
                       MTNET_U32 out_cap, MTNET_U32 *out_len);
int mtpkt_eth_to_80211_qos(const MTNET_U8 *eth, MTNET_U32 eth_len,
                           const MTNET_U8 sta[6], const MTNET_U8 bssid[6],
                           MTNET_U16 sequence, MTNET_U8 tid,
                           MTNET_U8 *out, MTNET_U32 out_cap,
                           MTNET_U32 *out_len);
int mtpkt_80211_to_eth(const MTNET_U8 *wifi, MTNET_U32 wifi_len,
                       MTNET_U8 *out, MTNET_U32 out_cap, MTNET_U32 *out_len);
/* R0.9.3.0 station data path (802.11 header format on TX ring 0).
 * TX: Ethernet II -> Data, ToDS, A1=BSSID A2=STA A3=DA, RFC 1042 SNAP
 * (bridge tunnel for IPX/AppleTalk-AARP), sequence number left to the
 * hardware; MTPKT_TXF_PROTECT sets the Protected bit so the MAC inserts the
 * CCMP header and MIC with the installed PTK (Linux: hw_key without
 * GENERATE_IV/PUT_IV_SPACE, mac80211 sets FCTL_PROTECTED). */
#define MTPKT_TXF_PROTECT        0x00000001UL
#define MTPKT_TXF_QOS            0x00000002UL  /* R0.9.9.7: QoS Data (26-byte header) */
#define MTPKT_TXF_TID_SHIFT      4             /* R0.9.9.7: TID in bits 4..6 */
#define MTPKT_TXF_SN_SHIFT       20            /* R0.9.9.7: sequence number in bits 20..31 */
#define MTPKT_ETH_MAX            1514UL
#define MTPKT_E_NOT_FOR_US       -21
#define MTPKT_E_OWN_ECHO         -22
#define MTPKT_E_NULL_DATA        -23
/* RX flags returned by mtpkt_rx_80211_to_eth */
#define MTPKT_RXF_PROTECTED      0x00000001UL
#define MTPKT_RXF_CCMP_HDR       0x00000002UL  /* 8-byte CCMP header still present */
#define MTPKT_RXF_QOS            0x00000004UL
#define MTPKT_RXF_GROUP          0x00000008UL
#define MTPKT_RXF_RETRY          0x00000010UL
#define MTPKT_RXF_BRIDGE_TUNNEL  0x00000020UL
int mtpkt_eth_to_80211_sta(const MTNET_U8 *eth, MTNET_U32 eth_len,
                           const MTNET_U8 sta[6], const MTNET_U8 bssid[6],
                           MTNET_U32 flags, MTNET_U8 *out, MTNET_U32 out_cap,
                           MTNET_U32 *out_len);
/* RX: FromDS data from the AP (A2 = BSSID) addressed to sta or to a group;
 * QoS/HTC header lengths, CCMP header present or stripped by the hardware,
 * RFC 1042 / bridge-tunnel SNAP. Own frames reflected by the AP are refused. */
int mtpkt_rx_80211_to_eth(const MTNET_U8 *wifi, MTNET_U32 wifi_len,
                          const MTNET_U8 sta[6], const MTNET_U8 bssid[6],
                          MTNET_U8 *out, MTNET_U32 out_cap,
                          MTNET_U32 *out_len, MTNET_U32 *flags);
#endif
