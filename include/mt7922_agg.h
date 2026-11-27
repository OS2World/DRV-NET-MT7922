/* SPDX-License-Identifier: BSD-2-Clause */
/* (c) Sigurd Fastenrath - 2026 */
#ifndef MT7922_AGG_H
#define MT7922_AGG_H
#include "mt7922_net.h"
#define MTBA_WINDOW 64UL
#define MTBA_SEQ_MASK 0x0fffUL
typedef struct MTBA_SLOT { MTNET_U32 sequence; MTNET_U32 token; MTNET_U32 occupied; } MTBA_SLOT;
typedef struct MTBA_REORDER { MTNET_U32 head_sequence; MTNET_U32 initialized; MTNET_U32 window; MTBA_SLOT slot[MTBA_WINDOW]; } MTBA_REORDER;
void mtba_init(MTBA_REORDER *r,MTNET_U32 start,MTNET_U32 window);
int mtba_push(MTBA_REORDER *r,MTNET_U32 sequence,MTNET_U32 token,
              MTNET_U32 *ready,MTNET_U32 capacity,MTNET_U32 *ready_count);
/* R0.9.9.7: BAR / reorder timeout / session end */
int mtba_advance(MTBA_REORDER *r,MTNET_U32 new_head,MTNET_U32 *ready,MTNET_U32 capacity,MTNET_U32 *ready_count);
MTNET_U32 mtba_held(const MTBA_REORDER *r,MTNET_U32 *first);
int mtba_drain(MTBA_REORDER *r,MTNET_U32 *ready,MTNET_U32 capacity,MTNET_U32 *ready_count);
#endif
