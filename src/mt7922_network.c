/* SPDX-License-Identifier: BSD-2-Clause */
/* (c) Sigurd Fastenrath - 2026 */
#include <string.h>
#include "mt7922_network.h"
int mt7922_network_init(MT7922_NETWORK_CONTEXT *c,MTPKT_SLOT *slots,
                        MTNET_U32 count,MTNET_U32 ifnum)
{
    if(!c||!slots||!count||count>MTPKT_MAX_SLOTS)return MTNET_E_ARGUMENT;
    memset(c,0,sizeof(*c));
    mtnet_init(&c->interface_state);
    mtwork_init(&c->worker);
    mtpkt_pool_init(&c->packet_pool,slots,count);
    mtndis_init(&c->ndis,&c->packet_pool);
    mtgen_init(&c->genmac,ifnum);
    mtsta_init(&c->stations);
    mtba_init(&c->reorder,0UL,MTBA_WINDOW);
    mtdata_init(&c->data_queues,4UL);
    mtstats_clear(&c->stats);
    /* Publish the complete portable service surface. Keeping the API table in
     * the live adapter context also prevents the native linker from discarding
     * functions that are activated by later NDIS/worker integration stages. */
    c->api.interface_event=mtnet_event;
    c->api.ethernet_to_wifi=mtpkt_eth_to_80211;
    c->api.ethernet_to_wifi_qos=mtpkt_eth_to_80211_qos;
    c->api.wifi_to_ethernet=mtpkt_80211_to_eth;
    c->api.ndis_tx=mtndis_tx_chain;
    c->api.ndis_tx_complete=mtndis_tx_confirm;
    c->api.ndis_rx_indicate=mtndis_rx_indicate;
    c->api.ndis_rx_release=mtndis_rx_release;
    c->api.worker_post=mtwork_post;
    c->api.worker_take=mtwork_take;
    c->api.genmac_ioctl=mtgen_ioctl;
    c->api.genmac_get=mtgen_get;
    c->api.genmac_set=mtgen_set;
    c->api.station_add=mtsta_add;
    c->api.station_transition=mtsta_transition;
    c->api.station_remove=mtsta_remove;
    c->api.ba_push=mtba_push;
    c->api.data_enqueue=mtdata_enqueue;
    c->api.data_dequeue=mtdata_dequeue;
    c->api.data_complete=mtdata_complete;
    c->api.regulatory_check=mtreg_channel_allowed;
    c->api.regulatory_power_check=mtreg_power_allowed;
    c->api.power_transition=mtpm_transition;
    c->api.recovery_step=mtrec_next;
    c->power_state=MTPM_ACTIVE;
    c->recovery_state=MTREC_IDLE;
    c->initialized=1UL;
    return MTNET_OK;
}
