/* SPDX-License-Identifier: BSD-2-Clause */
/* (c) Sigurd Fastenrath - 2026 */
#ifndef MT7922_POWER_H
#define MT7922_POWER_H
#include "mt7922_net.h"
#define MTPM_ACTIVE 0UL
#define MTPM_IDLE 1UL
#define MTPM_PREPARE_SLEEP 2UL
#define MTPM_WOWLAN 3UL
#define MTPM_SUSPENDED 4UL
#define MTPM_RESUMING 5UL
#define MTPM_FAILED 6UL
#define MTPM_EVENT_IDLE 1UL
#define MTPM_EVENT_WAKE 2UL
#define MTPM_EVENT_SUSPEND 3UL
#define MTPM_EVENT_WOWLAN 4UL
#define MTPM_EVENT_RESUME 5UL
#define MTPM_EVENT_FAIL 6UL
int mtpm_transition(MTNET_U32 *state, MTNET_U32 event);
#endif
