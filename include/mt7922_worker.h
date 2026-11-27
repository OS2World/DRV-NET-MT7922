/* SPDX-License-Identifier: BSD-2-Clause */
/* (c) Sigurd Fastenrath - 2026 */
#ifndef MT7922_WORKER_H
#define MT7922_WORKER_H
#include "mt7922_net.h"
#define MTWORK_DEPTH 64UL
#define MTWORK_PAYLOAD 16UL
typedef struct MTWORK_ITEM { MTNET_U32 type; MTNET_U32 sequence; MTNET_U8 data[MTWORK_PAYLOAD]; } MTWORK_ITEM;
typedef struct MTWORK_QUEUE { MTNET_U32 head,tail,count,dropped; MTWORK_ITEM items[MTWORK_DEPTH]; } MTWORK_QUEUE;
void mtwork_init(MTWORK_QUEUE *q);
int mtwork_post(MTWORK_QUEUE *q, MTNET_U32 type, MTNET_U32 sequence, const MTNET_U8 *data, MTNET_U32 length);
int mtwork_take(MTWORK_QUEUE *q, MTWORK_ITEM *item);
#endif
