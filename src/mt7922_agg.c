/* SPDX-License-Identifier: BSD-2-Clause */
/* (c) Sigurd Fastenrath - 2026 */
#include <string.h>
#include "mt7922_agg.h"
static MTNET_U32 seq_delta(MTNET_U32 a,MTNET_U32 b){return (a-b)&MTBA_SEQ_MASK;}
void mtba_init(MTBA_REORDER *r,MTNET_U32 start,MTNET_U32 win)
{
    if(!r) return;
    memset(r,0,sizeof(*r));
    r->head_sequence=start&MTBA_SEQ_MASK;
    r->window=(win&&win<=MTBA_WINDOW)?win:MTBA_WINDOW;r->initialized=1UL;
}
int mtba_push(MTBA_REORDER *r,MTNET_U32 seq,MTNET_U32 token,
 MTNET_U32 *ready,MTNET_U32 cap,MTNET_U32 *count)
{
    MTNET_U32 delta,index,n=0,advance,i,flush_count=0UL;
    MTNET_U32 probe,post_head,need=0UL,unique;
    if(!r||!ready||!count||!r->initialized||!r->window||
       r->window>MTBA_WINDOW)return MTNET_E_ARGUMENT;
    *count=0;seq&=MTBA_SEQ_MASK;delta=seq_delta(seq,r->head_sequence);
    if(delta>=2048UL)return MTNET_E_STALE;

    /* Preflight the output capacity before changing the reorder window.  The
     * old implementation could clear several slots and then return NOSPACE;
     * because ready_count was still zero, those frames were irretrievably lost. */
    advance=(delta>=r->window)?(delta-r->window+1UL):0UL;
    unique=(advance<r->window)?advance:r->window;
    for(i=0;i<unique;i++){
        index=(r->head_sequence+i)&MTBA_SEQ_MASK;
        index%=r->window;
        if(r->slot[index].occupied)++flush_count;
    }
    post_head=(r->head_sequence+advance)&MTBA_SEQ_MASK;
    probe=post_head;
    while(probe!=seq){
        index=probe%r->window;
        if(!r->slot[index].occupied||r->slot[index].sequence!=probe)break;
        ++need;
        probe=(probe+1UL)&MTBA_SEQ_MASK;
    }
    if(probe==seq)++need; /* the incoming frame becomes contiguous */
    if(flush_count+need>cap)return MTNET_E_NOSPACE;

    if(advance){
        for(i=0;i<advance;i++){
            index=r->head_sequence%r->window;
            if(r->slot[index].occupied){ready[n++]=r->slot[index].token;}
            memset(&r->slot[index],0,sizeof(r->slot[index]));
            r->head_sequence=(r->head_sequence+1UL)&MTBA_SEQ_MASK;
        }
    }
    index=seq%r->window;
    if(r->slot[index].occupied && r->slot[index].sequence==seq)return MTNET_E_STATE;
    r->slot[index].sequence=seq;r->slot[index].token=token;r->slot[index].occupied=1UL;
    while(n<cap){
        index=r->head_sequence%r->window;
        if(!r->slot[index].occupied||r->slot[index].sequence!=r->head_sequence)break;
        ready[n++]=r->slot[index].token;memset(&r->slot[index],0,sizeof(r->slot[index]));
        r->head_sequence=(r->head_sequence+1UL)&MTBA_SEQ_MASK;
    }
    *count=n;return MTNET_OK;
}

/* R0.9.9.7: move the window start to new_head. Held frames below new_head
 * and the contiguous frames from there on are handed out in order. Stops
 * early when ready[] is full (nothing is lost: the rest stays held). */
int mtba_advance(MTBA_REORDER *r,MTNET_U32 new_head,MTNET_U32 *ready,
 MTNET_U32 cap,MTNET_U32 *count)
{
    MTNET_U32 n=0UL,index;
    if(!r||!ready||!count||!r->initialized||!r->window)return MTNET_E_ARGUMENT;
    *count=0UL;new_head&=MTBA_SEQ_MASK;
    if(seq_delta(new_head,r->head_sequence)>=2048UL)return MTNET_OK;   /* behind: nothing */
    while(r->head_sequence!=new_head){
        index=r->head_sequence%r->window;
        if(r->slot[index].occupied&&r->slot[index].sequence==r->head_sequence){
            if(n>=cap){*count=n;return MTNET_OK;}
            ready[n++]=r->slot[index].token;
        }
        memset(&r->slot[index],0,sizeof(r->slot[index]));
        r->head_sequence=(r->head_sequence+1UL)&MTBA_SEQ_MASK;
    }
    while(n<cap){
        index=r->head_sequence%r->window;
        if(!r->slot[index].occupied||r->slot[index].sequence!=r->head_sequence)break;
        ready[n++]=r->slot[index].token;memset(&r->slot[index],0,sizeof(r->slot[index]));
        r->head_sequence=(r->head_sequence+1UL)&MTBA_SEQ_MASK;
    }
    *count=n;return MTNET_OK;
}

/* R0.9.9.7: number of held frames; *first = lowest held sequence. */
MTNET_U32 mtba_held(const MTBA_REORDER *r,MTNET_U32 *first)
{
    MTNET_U32 i,n=0UL,best=0UL,bestDelta=0xFFFFFFFFUL,d;
    if(!r||!r->initialized||!r->window)return 0UL;
    for(i=0;i<r->window;i++) if(r->slot[i].occupied){
        ++n;d=seq_delta(r->slot[i].sequence,r->head_sequence);
        if(d<bestDelta){bestDelta=d;best=r->slot[i].sequence;}
    }
    if(first)*first=best;
    return n;
}

/* R0.9.9.7: all held tokens in sequence order (session end); window reset. */
int mtba_drain(MTBA_REORDER *r,MTNET_U32 *ready,MTNET_U32 cap,MTNET_U32 *count)
{
    MTNET_U32 first,n=0UL,k;
    if(!r||!ready||!count)return MTNET_E_ARGUMENT;
    *count=0UL;
    while(n<cap&&mtba_held(r,&first)!=0UL){
        if(mtba_advance(r,first,ready+n,cap-n,&k)!=MTNET_OK)break;
        n+=k;
        if(k==0UL)break;
    }
    *count=n;return MTNET_OK;
}
