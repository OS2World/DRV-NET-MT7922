/* SPDX-License-Identifier: BSD-2-Clause */
/* (c) Sigurd Fastenrath - 2026 */
#include <string.h>
#include "mt7922_ndis.h"
void mtndis_init(MTNDIS_ADAPTER *a,MTPKT_POOL *p)
{
    if(!a) return;
    memset(a,0,sizeof(*a));
    a->pool=p;
    a->state=MTNDIS_CLOSED;
}
int mtndis_open(MTNDIS_ADAPTER *a)
{
    if(!a||!a->pool)return MTNET_E_ARGUMENT;
    if(a->state==MTNDIS_OPEN)return MTNET_E_STATE;
    a->state=MTNDIS_OPEN;++a->open_count;return MTNET_OK;
}
int mtndis_close(MTNDIS_ADAPTER *a)
{
    MTNET_U32 i;
    if(!a||a->state!=MTNDIS_OPEN||!a->pool)return MTNET_E_STATE;
    for(i=0;i<a->pool->count;i++)
        if(a->pool->slots[i].state!=MTPKT_FREE)return MTNET_E_STATE;
    a->state=MTNDIS_CLOSED;return MTNET_OK;
}
int mtndis_tx_chain(MTNDIS_ADAPTER *a,const MTNET_U8 *const *seg,
 const MTNET_U32 *len,MTNET_U32 count,MTNET_U32 *token)
{
    MTNET_U32 i,total=0UL;MTNET_U8 *dst;int r;
    if(!a||a->state!=MTNDIS_OPEN||!seg||!len||!count||!token)return MTNET_E_ARGUMENT;
    for(i=0;i<count;i++){if(!seg[i]||len[i]>MTPKT_MAX_FRAME-total)return MTNET_E_NOSPACE;total+=len[i];}
    r=mtpkt_acquire(a->pool,token,&dst);if(r){++a->tx_rejects;return r;}
    total=0UL;for(i=0;i<count;i++){memcpy(dst+total,seg[i],len[i]);total+=len[i];}
    r=mtpkt_set_length(a->pool,*token,total);
    if(!r)r=mtpkt_tx_submit(a->pool,*token);
    if(r){(void)mtpkt_cancel(a->pool,*token);++a->tx_rejects;return r;}
    ++a->tx_packets;return MTNET_OK;
}
int mtndis_tx_confirm(MTNDIS_ADAPTER *a,MTNET_U32 t)
{
    if(!a||!a->pool) return MTNET_E_ARGUMENT;
    return mtpkt_tx_complete(a->pool,t);
}
int mtndis_rx_indicate(MTNDIS_ADAPTER *a,MTNET_U32 t,int pr)
{
    int r;if(!a||a->state!=MTNDIS_OPEN)return MTNET_E_STATE;
    if(pr!=MTNDIS_WAIT_FOR_RELEASE && pr!=MTNDIS_RX_ACCEPTED)return MTNET_E_ARGUMENT;
    r=mtpkt_rx_indicate(a->pool,t,pr==MTNDIS_WAIT_FOR_RELEASE);
    if(!r){++a->rx_indications;if(pr==MTNDIS_WAIT_FOR_RELEASE)++a->rx_wait_release;}
    return r;
}
int mtndis_rx_release(MTNDIS_ADAPTER *a,MTNET_U32 t)
{
    int r;if(!a||!a->pool)return MTNET_E_ARGUMENT;
    r=mtpkt_rx_release(a->pool,t);if(!r)++a->rx_releases;return r;
}
