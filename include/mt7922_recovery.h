/* SPDX-License-Identifier: BSD-2-Clause */
/* (c) Sigurd Fastenrath - 2026 */
#ifndef MT7922_RECOVERY_H
#define MT7922_RECOVERY_H
#include "mt7922_net.h"
#define MTREC_IDLE 0UL
#define MTREC_QUIESCE 1UL
#define MTREC_STOP_DMA 2UL
#define MTREC_RESET 3UL
#define MTREC_FW_RELOAD 4UL
#define MTREC_REINIT 5UL
#define MTREC_DONE 6UL
#define MTREC_FAILED 7UL
#define MTREC_EVENT_STEP_OK 0UL
#define MTREC_EVENT_STEP_FAIL 1UL
#define MTREC_EVENT_START 2UL
int mtrec_next(MTNET_U32 *state, MTNET_U32 result);
#endif
