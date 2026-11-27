/* SPDX-License-Identifier: BSD-2-Clause */
/* (c) Sigurd Fastenrath - 2026 */
#ifndef MT7922_DATAQ_H
#define MT7922_DATAQ_H
#include "mt7922_net.h"
#define MTDATA_AC_COUNT 4UL
#define MTDATA_DEPTH 64UL
typedef struct MTDATA_QUEUE { MTNET_U32 item[MTDATA_DEPTH];MTNET_U32 head,tail,count,inflight,dropped; } MTDATA_QUEUE;
typedef struct MTDATA_SCHED { MTDATA_QUEUE ac[MTDATA_AC_COUNT];MTNET_U32 max_inflight; } MTDATA_SCHED;
void mtdata_init(MTDATA_SCHED *s,MTNET_U32 max_inflight);
MTNET_U32 mtdata_tid_to_ac(MTNET_U32 tid);
int mtdata_enqueue(MTDATA_SCHED *s,MTNET_U32 tid,MTNET_U32 token);
int mtdata_dequeue(MTDATA_SCHED *s,MTNET_U32 *ac,MTNET_U32 *token);
int mtdata_complete(MTDATA_SCHED *s,MTNET_U32 ac);
#endif
