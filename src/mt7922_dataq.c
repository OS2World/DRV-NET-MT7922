/* SPDX-License-Identifier: BSD-2-Clause */
/* (c) Sigurd Fastenrath - 2026 */
#include <string.h>
#include "mt7922_dataq.h"
void mtdata_init(MTDATA_SCHED *s,MTNET_U32 max){if(s){memset(s,0,sizeof(*s));s->max_inflight=max?max:1UL;}}
MTNET_U32 mtdata_tid_to_ac(MTNET_U32 tid)
{
    static const MTNET_U8 map[8]={0,1,1,0,2,2,3,3};
    return tid<8UL?map[tid]:0xffffffffUL;
}
int mtdata_enqueue(MTDATA_SCHED *s,MTNET_U32 tid,MTNET_U32 token)
{
    MTNET_U32 ac;if(!s)return MTNET_E_ARGUMENT;ac=mtdata_tid_to_ac(tid);if(ac>=MTDATA_AC_COUNT)return MTNET_E_ARGUMENT;
    if(s->ac[ac].count>=MTDATA_DEPTH){++s->ac[ac].dropped;return MTNET_E_FULL;}
    s->ac[ac].item[s->ac[ac].head]=token;s->ac[ac].head=(s->ac[ac].head+1UL)%MTDATA_DEPTH;++s->ac[ac].count;return MTNET_OK;
}
int mtdata_dequeue(MTDATA_SCHED *s,MTNET_U32 *ac,MTNET_U32 *token)
{
    MTNET_U32 i;if(!s||!ac||!token)return MTNET_E_ARGUMENT;
    if(s->ac[3].inflight+s->ac[2].inflight+s->ac[1].inflight+s->ac[0].inflight>=s->max_inflight)return MTNET_E_FULL;
    for(i=0;i<MTDATA_AC_COUNT;i++){
        MTNET_U32 q=(3UL-i);if(s->ac[q].count){*token=s->ac[q].item[s->ac[q].tail];s->ac[q].tail=(s->ac[q].tail+1UL)%MTDATA_DEPTH;--s->ac[q].count;++s->ac[q].inflight;*ac=q;return MTNET_OK;}
    }return MTNET_E_EMPTY;
}
int mtdata_complete(MTDATA_SCHED *s,MTNET_U32 ac)
{
    if(!s||ac>=MTDATA_AC_COUNT||!s->ac[ac].inflight)return MTNET_E_STATE;
    --s->ac[ac].inflight;return MTNET_OK;
}
