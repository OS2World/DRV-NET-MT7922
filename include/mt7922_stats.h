/* SPDX-License-Identifier: BSD-2-Clause */
/* (c) Sigurd Fastenrath - 2026 */
#ifndef MT7922_STATS_H
#define MT7922_STATS_H
#include "mt7922_net.h"
typedef struct MT7922_STATS {
    MTNET_U32 tx_packets,tx_bytes,tx_errors,tx_retries,tx_timeouts;
    MTNET_U32 rx_packets,rx_bytes,rx_errors,rx_drops,rx_reorders;
    MTNET_U32 scan_count,bss_count,auth_fail,assoc_fail,key_fail,recoveries;
} MT7922_STATS;
void mtstats_clear(MT7922_STATS *s);
void mtstats_tx(MT7922_STATS *s,MTNET_U32 bytes,MTNET_U32 retries);
void mtstats_rx(MT7922_STATS *s,MTNET_U32 bytes);
#endif
