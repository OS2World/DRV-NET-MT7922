/* SPDX-License-Identifier: BSD-2-Clause */
/* (c) Sigurd Fastenrath - 2026 */
#include <string.h>
#include "mt7922_station.h"
void mtsta_init(MTSTA_TABLE *t){if(t)memset(t,0,sizeof(*t));}
int mtsta_find(const MTSTA_TABLE *t,const MTNET_U8 mac[6],MTNET_U32 *idx)
{
    MTNET_U32 i;if(!t||!mac||!idx)return MTNET_E_ARGUMENT;
    for(i=0;i<MTSTA_MAX;i++)if(t->entry[i].state!=MTSTA_EMPTY&&memcmp(t->entry[i].mac,mac,6)==0){*idx=i;return MTNET_OK;}
    return MTNET_E_STALE;
}
int mtsta_add(MTSTA_TABLE *t,const MTNET_U8 mac[6],MTNET_U32 aid,MTNET_U32 wcid)
{
    MTNET_U32 i,unused;if(!t||!mac||aid>2007UL||wcid==0xffffffffUL)return MTNET_E_ARGUMENT;
    if(mtsta_find(t,mac,&unused)==MTNET_OK)return MTNET_E_STATE;
    for(i=0;i<MTSTA_MAX;i++)if(t->entry[i].state==MTSTA_EMPTY){
        memcpy(t->entry[i].mac,mac,6);t->entry[i].aid=aid;t->entry[i].wcid=wcid;
        t->entry[i].state=MTSTA_DISCOVERED;t->entry[i].key_index=0xffffffffUL;++t->used;return (int)i;
    }return MTNET_E_FULL;
}
int mtsta_transition(MTSTA_TABLE *t,const MTNET_U8 mac[6],MTNET_U32 state)
{
    MTNET_U32 i,old;if(mtsta_find(t,mac,&i))return MTNET_E_STALE;old=t->entry[i].state;
    if(state==MTSTA_EMPTY||state>MTSTA_CONNECTED)return MTNET_E_ARGUMENT;
    if(state==MTSTA_DISCOVERED||state==MTSTA_AUTHENTICATED||state==MTSTA_ASSOCIATED||
       state==MTSTA_KEYED||state==MTSTA_CONNECTED){
        if(state<old || state>old+1UL)return MTNET_E_STATE;
    }
    t->entry[i].state=state;return MTNET_OK;
}
int mtsta_remove(MTSTA_TABLE *t,const MTNET_U8 mac[6])
{
    MTNET_U32 i;if(mtsta_find(t,mac,&i))return MTNET_E_STALE;
    memset(&t->entry[i],0,sizeof(t->entry[i]));if(t->used)--t->used;return MTNET_OK;
}
