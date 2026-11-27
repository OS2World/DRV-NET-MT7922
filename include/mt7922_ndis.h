/* SPDX-License-Identifier: BSD-2-Clause */
/* (c) Sigurd Fastenrath - 2026 */
#ifndef MT7922_NDIS_H
#define MT7922_NDIS_H
#include "mt7922_packet.h"
#define MTNDIS_CLOSED 0UL
#define MTNDIS_OPEN 1UL
#define MTNDIS_WAIT_FOR_RELEASE 1
#define MTNDIS_RX_ACCEPTED 0
#define MTNDIS_RX_REJECTED 1
typedef struct MTNDIS_ADAPTER {
    MTNET_U32 state;
    MTNET_U32 open_count;
    MTNET_U32 tx_packets;
    MTNET_U32 rx_indications;
    MTNET_U32 rx_wait_release;
    MTNET_U32 rx_releases;
    MTNET_U32 tx_rejects;
    MTPKT_POOL *pool;
} MTNDIS_ADAPTER;
void mtndis_init(MTNDIS_ADAPTER *a, MTPKT_POOL *pool);
int mtndis_open(MTNDIS_ADAPTER *a);
int mtndis_close(MTNDIS_ADAPTER *a);
int mtndis_tx_chain(MTNDIS_ADAPTER *a, const MTNET_U8 *const *segments,
                    const MTNET_U32 *lengths, MTNET_U32 count,
                    MTNET_U32 *token);
int mtndis_tx_confirm(MTNDIS_ADAPTER *a, MTNET_U32 token);
int mtndis_rx_indicate(MTNDIS_ADAPTER *a, MTNET_U32 token, int protocol_result);
int mtndis_rx_release(MTNDIS_ADAPTER *a, MTNET_U32 token);
#endif
