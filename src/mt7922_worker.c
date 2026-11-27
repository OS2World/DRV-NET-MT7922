/* SPDX-License-Identifier: BSD-2-Clause */
/* (c) Sigurd Fastenrath - 2026 */
#include <string.h>
#include "mt7922_worker.h"
void mtwork_init(MTWORK_QUEUE *q){if(q)memset(q,0,sizeof(*q));}
int mtwork_post(MTWORK_QUEUE *q,MTNET_U32 type,MTNET_U32 seq,const MTNET_U8 *d,MTNET_U32 n)
{
    MTWORK_ITEM *it;
    if(!q||n>MTWORK_PAYLOAD||(n&&!d))return MTNET_E_ARGUMENT;
    if(q->count>=MTWORK_DEPTH){++q->dropped;return MTNET_E_FULL;}
    it=&q->items[q->head];it->type=type;it->sequence=seq;
    memset(it->data,0,sizeof(it->data));if(n)memcpy(it->data,d,n);
    q->head=(q->head+1UL)%MTWORK_DEPTH;++q->count;return MTNET_OK;
}
int mtwork_take(MTWORK_QUEUE *q,MTWORK_ITEM *it)
{
    if(!q||!it) return MTNET_E_ARGUMENT;
    if(!q->count) return MTNET_E_EMPTY;
    *it=q->items[q->tail];q->tail=(q->tail+1UL)%MTWORK_DEPTH;--q->count;return MTNET_OK;
}
