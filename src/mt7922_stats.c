/* SPDX-License-Identifier: BSD-2-Clause */
/* (c) Sigurd Fastenrath - 2026 */
#include <string.h>
#include "mt7922_stats.h"
void mtstats_clear(MT7922_STATS *s){if(s)memset(s,0,sizeof(*s));}
void mtstats_tx(MT7922_STATS *s,MTNET_U32 bytes,MTNET_U32 retries){if(s){++s->tx_packets;s->tx_bytes+=bytes;s->tx_retries+=retries;}}
void mtstats_rx(MT7922_STATS *s,MTNET_U32 bytes){if(s){++s->rx_packets;s->rx_bytes+=bytes;}}
