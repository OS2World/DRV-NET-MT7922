/* SPDX-License-Identifier: BSD-2-Clause */
/* (c) Sigurd Fastenrath - 2026 */
#include <string.h>
#include "mt7922_packet.h"
static MTNET_U32 token_slot(MTNET_U32 token) { return token & 0xffffUL; }
static MTNET_U32 token_gen(MTNET_U32 token) { return token >> 16; }
static int get_slot(MTPKT_POOL *p, MTNET_U32 t, MTPKT_SLOT **s)
{
    MTNET_U32 i;
    if (!p || !p->slots || !s) return MTNET_E_ARGUMENT;
    i=token_slot(t);
    if (i>=p->count || p->slots[i].generation!=token_gen(t)) return MTNET_E_STALE;
    *s=&p->slots[i]; return MTNET_OK;
}
void mtpkt_pool_init(MTPKT_POOL *p, MTPKT_SLOT *s, MTNET_U32 n)
{
    MTNET_U32 i;
    if (!p) return;
    p->slots=s; p->count=(s && n<=MTPKT_MAX_SLOTS)?n:0UL;
    for(i=0;i<p->count;i++){s[i].generation=1UL;s[i].length=0UL;s[i].state=MTPKT_FREE;}
}
int mtpkt_acquire(MTPKT_POOL *p, MTNET_U32 *t, MTNET_U8 **d)
{
    MTNET_U32 i;
    if(!p||!t||!d||!p->slots)return MTNET_E_ARGUMENT;
    for(i=0;i<p->count;i++) if(p->slots[i].state==MTPKT_FREE){
        p->slots[i].state=MTPKT_RX_READY;p->slots[i].length=0UL;
        *t=((p->slots[i].generation&0xffffUL)<<16)|i;*d=p->slots[i].data;return MTNET_OK;
    }
    return MTNET_E_FULL;
}
MTNET_U32 mtpkt_free_count(const MTPKT_POOL *p)
{
    MTNET_U32 i,n=0UL;
    if(!p||!p->slots)return 0UL;
    for(i=0;i<p->count;i++) if(p->slots[i].state==MTPKT_FREE) ++n;
    return n;
}
int mtpkt_set_length(MTPKT_POOL *p,MTNET_U32 t,MTNET_U32 n)
{
    MTPKT_SLOT *s;int r=get_slot(p,t,&s);if(r)return r;
    if(s->state!=MTPKT_RX_READY && s->state!=MTPKT_TX_QUEUED)return MTPKT_E_NOT_OWNER;
    if(n>MTPKT_MAX_FRAME) return MTNET_E_NOSPACE;
    s->length=n;
    return MTNET_OK;
}
int mtpkt_rx_indicate(MTPKT_POOL *p,MTNET_U32 t,int wait)
{
    MTPKT_SLOT *s;int r=get_slot(p,t,&s);if(r)return r;
    if(s->state!=MTPKT_RX_READY || !s->length)return MTPKT_E_NOT_OWNER;
    if(wait)s->state=MTPKT_RX_HELD;else{s->state=MTPKT_FREE;s->length=0UL;++s->generation;}
    return MTNET_OK;
}
int mtpkt_rx_release(MTPKT_POOL *p,MTNET_U32 t)
{
    MTPKT_SLOT *s;int r=get_slot(p,t,&s);if(r)return r;
    if(s->state!=MTPKT_RX_HELD)return MTPKT_E_NOT_OWNER;
    s->state=MTPKT_FREE;s->length=0UL;++s->generation;return MTNET_OK;
}
int mtpkt_tx_submit(MTPKT_POOL *p,MTNET_U32 t)
{
    MTPKT_SLOT *s;int r=get_slot(p,t,&s);if(r)return r;
    if(s->state!=MTPKT_RX_READY||!s->length)return MTPKT_E_NOT_OWNER;
    s->state=MTPKT_TX_DEVICE;return MTNET_OK;
}
int mtpkt_tx_complete(MTPKT_POOL *p,MTNET_U32 t)
{
    MTPKT_SLOT *s;int r=get_slot(p,t,&s);if(r)return r;
    if(s->state!=MTPKT_TX_DEVICE)return MTPKT_E_NOT_OWNER;
    s->state=MTPKT_FREE;s->length=0UL;++s->generation;return MTNET_OK;
}
int mtpkt_cancel(MTPKT_POOL *p,MTNET_U32 t)
{
    MTPKT_SLOT *s;int r=get_slot(p,t,&s);if(r)return r;
    if(s->state==MTPKT_TX_DEVICE||s->state==MTPKT_RX_HELD)return MTPKT_E_NOT_OWNER;
    s->state=MTPKT_FREE;s->length=0UL;++s->generation;return MTNET_OK;
}
int mtpkt_eth_to_80211(const MTNET_U8 *e,MTNET_U32 n,const MTNET_U8 sta[6],
 const MTNET_U8 bssid[6],MTNET_U16 seq,MTNET_U8 *o,MTNET_U32 cap,MTNET_U32 *olen)
{
    MTNET_U32 payload;
    if(!e||!sta||!bssid||!o||!olen||n<14UL)return MTNET_E_ARGUMENT;
    payload=n-14UL;
    if(cap<24UL+8UL+payload)return MTNET_E_NOSPACE;
    /* Data, ToDS=1: Addr1=AP, Addr2=station, Addr3=Ethernet destination. */
    o[0]=0x08;o[1]=0x01;o[2]=0;o[3]=0;
    memcpy(o+4,bssid,6);memcpy(o+10,sta,6);memcpy(o+16,e,6);
    o[22]=(MTNET_U8)((seq&0x0fU)<<4);o[23]=(MTNET_U8)(seq>>4);
    o[24]=0xaa;o[25]=0xaa;o[26]=0x03;o[27]=0;
    o[28]=0;o[29]=0;memcpy(o+30,e+12,2);memcpy(o+32,e+14,payload);
    *olen=32UL+payload;return MTNET_OK;
}

int mtpkt_eth_to_80211_qos(const MTNET_U8 *e,MTNET_U32 n,
 const MTNET_U8 sta[6],const MTNET_U8 bssid[6],MTNET_U16 seq,
 MTNET_U8 tid,MTNET_U8 *o,MTNET_U32 cap,MTNET_U32 *olen)
{
    MTNET_U32 payload;
    if(!e||!sta||!bssid||!o||!olen||n<14UL||tid>7U)return MTNET_E_ARGUMENT;
    payload=n-14UL;if(cap<34UL+payload)return MTNET_E_NOSPACE;
    o[0]=0x88;o[1]=0x01;o[2]=0;o[3]=0;
    memcpy(o+4,bssid,6);memcpy(o+10,sta,6);memcpy(o+16,e,6);
    o[22]=(MTNET_U8)((seq&0x0fU)<<4);o[23]=(MTNET_U8)(seq>>4);
    o[24]=tid;o[25]=0;
    o[26]=0xaa;o[27]=0xaa;o[28]=0x03;o[29]=0;
    o[30]=0;o[31]=0;memcpy(o+32,e+12,2);memcpy(o+34,e+14,payload);
    *olen=34UL+payload;return MTNET_OK;
}

int mtpkt_80211_to_eth(const MTNET_U8 *w,MTNET_U32 n,MTNET_U8 *o,
 MTNET_U32 cap,MTNET_U32 *olen)
{
    MTNET_U16 fc;MTNET_U32 hdr=24UL,payload,ieoff;
    if(!w||!o||!olen||n<32UL)return MTNET_E_ARGUMENT;
    fc=(MTNET_U16)(w[0]|((MTNET_U16)w[1]<<8));
    if((fc&0x000cU)!=0x0008U || (fc&0x0300U)!=0x0200U)
        return MTNET_E_UNSUPPORTED;
    if(fc&0x0080U){
        if(n<34UL)return MTNET_E_ARGUMENT;
        hdr=26UL;
        if(w[24]&0x80U)return MTNET_E_UNSUPPORTED; /* A-MSDU not yet supported */
    }
    ieoff=hdr;
    if(w[ieoff]!=0xaa||w[ieoff+1]!=0xaa||w[ieoff+2]!=0x03||
       w[ieoff+3]!=0||w[ieoff+4]!=0||w[ieoff+5]!=0)
        return MTNET_E_UNSUPPORTED;
    payload=n-hdr-8UL;if(cap<14UL+payload)return MTNET_E_NOSPACE;
    memcpy(o,w+4,6);memcpy(o+6,w+16,6);memcpy(o+12,w+ieoff+6,2);
    memcpy(o+14,w+ieoff+8,payload);*olen=14UL+payload;return MTNET_OK;
}

static int is_snap(const MTNET_U8 *p, int *tunnel)
{
    if (p[0] != 0xaaU || p[1] != 0xaaU || p[2] != 0x03U || p[3] != 0U || p[4] != 0U)
        return 0;
    if (p[5] == 0U) { *tunnel = 0; return 1; }
    if (p[5] == 0xf8U) { *tunnel = 1; return 1; }
    return 0;
}

int mtpkt_eth_to_80211_sta(const MTNET_U8 *e, MTNET_U32 n, const MTNET_U8 sta[6],
 const MTNET_U8 bssid[6], MTNET_U32 flags, MTNET_U8 *o, MTNET_U32 cap, MTNET_U32 *olen)
{
    MTNET_U32 payload, type, h = 24UL;
    if (!e || !sta || !bssid || !o || !olen || n < 14UL || n > MTPKT_ETH_MAX)
        return MTNET_E_ARGUMENT;
    type = ((MTNET_U32)e[12] << 8) | e[13];
    if (type < 0x0600UL) return MTNET_E_UNSUPPORTED;      /* 802.3 length field */
    payload = n - 14UL;
    if (flags & MTPKT_TXF_QOS) h = 26UL;                  /* R0.9.9.7: QoS Data */
    if (cap < h + 8UL + payload) return MTNET_E_NOSPACE;
    o[0] = (MTNET_U8)((flags & MTPKT_TXF_QOS) ? 0x88U : 0x08U);
    o[1] = (MTNET_U8)(0x01U | ((flags & MTPKT_TXF_PROTECT) ? 0x40U : 0U));
    o[2] = 0U; o[3] = 0U;
    memcpy(o + 4, bssid, 6); memcpy(o + 10, sta, 6); memcpy(o + 16, e, 6);
    o[22] = (MTNET_U8)((flags >> MTPKT_TXF_SN_SHIFT) << 4);   /* SN (hardware unless TXD3 SN_VALID) */
    o[23] = (MTNET_U8)(flags >> (MTPKT_TXF_SN_SHIFT + 4));
    if (h == 26UL) {
        o[24] = (MTNET_U8)((flags >> MTPKT_TXF_TID_SHIFT) & 0x07UL);   /* QoS control: TID */
        o[25] = 0U;
    }
    o[h] = 0xaaU; o[h + 1] = 0xaaU; o[h + 2] = 0x03U; o[h + 3] = 0U; o[h + 4] = 0U;
    o[h + 5] = (MTNET_U8)((type == 0x8137UL || type == 0x80f3UL) ? 0xf8U : 0U);
    o[h + 6] = e[12]; o[h + 7] = e[13];
    memcpy(o + h + 8UL, e + 14, payload);
    *olen = h + 8UL + payload;
    return MTNET_OK;
}

int mtpkt_rx_80211_to_eth(const MTNET_U8 *w, MTNET_U32 n, const MTNET_U8 sta[6],
 const MTNET_U8 bssid[6], MTNET_U8 *o, MTNET_U32 cap, MTNET_U32 *olen, MTNET_U32 *flags)
{
    MTNET_U32 fc, hdr, body, payload, f = 0UL, i;
    int tunnel = 0, group;
    if (!w || !sta || !bssid || !o || !olen || !flags || n < 24UL) return MTNET_E_ARGUMENT;
    *flags = 0UL; *olen = 0UL;
    fc = (MTNET_U32)w[0] | ((MTNET_U32)w[1] << 8);
    if ((fc & 0x000cUL) != 0x0008UL) return MTNET_E_UNSUPPORTED;     /* not data */
    if ((fc & 0x0300UL) != 0x0200UL) return MTNET_E_UNSUPPORTED;     /* FromDS only */
    for (i = 0UL; i < 6UL; ++i) if (w[10 + i] != bssid[i]) return MTPKT_E_NOT_FOR_US;
    group = (w[4] & 1U) != 0U;
    if (!group) {
        for (i = 0UL; i < 6UL; ++i) if (w[4 + i] != sta[i]) return MTPKT_E_NOT_FOR_US;
    } else {
        f |= MTPKT_RXF_GROUP;
        for (i = 0UL; i < 6UL && w[16 + i] == sta[i]; ++i) ;
        if (i == 6UL) return MTPKT_E_OWN_ECHO;                         /* our broadcast */
    }
    if (fc & 0x0040UL) return MTPKT_E_NULL_DATA;                       /* (QoS) Null etc. */
    if (fc & 0x0800UL) f |= MTPKT_RXF_RETRY;
    hdr = 24UL;
    if (fc & 0x0080UL) {
        f |= MTPKT_RXF_QOS;
        hdr = 26UL;
        if (n < 26UL) return MTNET_E_ARGUMENT;
        if (w[24] & 0x80U) return MTNET_E_UNSUPPORTED;                  /* A-MSDU */
        if (fc & 0x8000UL) hdr += 4UL;                                  /* HT control */
    }
    body = hdr;
    if (fc & 0x4000UL) {
        f |= MTPKT_RXF_PROTECTED;
        /* The MAC normally strips the CCMP header after decryption (Linux
         * RX_FLAG_IV_STRIPPED); accept it when still present (ExtIV bit). */
        if (n >= body + 16UL && !is_snap(w + body, &tunnel) &&
            (w[body + 3] & 0x20U) != 0U && is_snap(w + body + 8UL, &tunnel)) {
            body += 8UL; f |= MTPKT_RXF_CCMP_HDR;
        }
    }
    if (n < body + 8UL || !is_snap(w + body, &tunnel)) return MTNET_E_UNSUPPORTED;
    if (tunnel) f |= MTPKT_RXF_BRIDGE_TUNNEL;
    payload = n - body - 8UL;
    if (14UL + payload > MTPKT_ETH_MAX) {          /* tolerate an unstripped 8-byte MIC */
        if (14UL + payload > MTPKT_ETH_MAX + 8UL) return MTNET_E_UNSUPPORTED;
        payload = MTPKT_ETH_MAX - 14UL;
    }
    if (cap < 14UL + payload) return MTNET_E_NOSPACE;
    memcpy(o, w + 4, 6);                   /* DA = A1 */
    memcpy(o + 6, w + 16, 6);              /* SA = A3 */
    o[12] = w[body + 6]; o[13] = w[body + 7];
    memcpy(o + 14, w + body + 8UL, payload);
    *olen = 14UL + payload;
    *flags = f;
    return MTNET_OK;
}
