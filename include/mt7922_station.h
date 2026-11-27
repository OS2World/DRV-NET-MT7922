/* SPDX-License-Identifier: BSD-2-Clause */
/* (c) Sigurd Fastenrath - 2026 */
#ifndef MT7922_STATION_H
#define MT7922_STATION_H
#include "mt7922_net.h"
#define MTSTA_MAX 16UL
#define MTSTA_EMPTY 0UL
#define MTSTA_DISCOVERED 1UL
#define MTSTA_AUTHENTICATED 2UL
#define MTSTA_ASSOCIATED 3UL
#define MTSTA_KEYED 4UL
#define MTSTA_CONNECTED 5UL
typedef struct MTSTA_ENTRY {
    MTNET_U32 state;
    MTNET_U32 aid;
    MTNET_U32 wcid;
    MTNET_U32 key_index;
    MTNET_U8 mac[6];
} MTSTA_ENTRY;
typedef struct MTSTA_TABLE { MTSTA_ENTRY entry[MTSTA_MAX]; MTNET_U32 used; } MTSTA_TABLE;
void mtsta_init(MTSTA_TABLE *t);
int mtsta_add(MTSTA_TABLE *t,const MTNET_U8 mac[6],MTNET_U32 aid,MTNET_U32 wcid);
int mtsta_transition(MTSTA_TABLE *t,const MTNET_U8 mac[6],MTNET_U32 state);
int mtsta_remove(MTSTA_TABLE *t,const MTNET_U8 mac[6]);
int mtsta_find(const MTSTA_TABLE *t,const MTNET_U8 mac[6],MTNET_U32 *index);
#endif
