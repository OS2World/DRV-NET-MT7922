/* SPDX-License-Identifier: BSD-2-Clause */
/* (c) Sigurd Fastenrath - 2026 */
#ifndef MT7922_REGULATORY_H
#define MT7922_REGULATORY_H
#include "mt7922_net.h"
#define MTREG_BAND_2GHZ 1U
#define MTREG_BAND_5GHZ 2U
#define MTREG_BAND_6GHZ 3U
#define MTREG_DISABLED 0x0001UL
#define MTREG_DFS 0x0002UL
#define MTREG_NO_IR 0x0004UL
#define MTREG_PASSIVE_ONLY 0x0008UL
typedef struct MTREG_CHANNEL {
    MTNET_U32 band;
    MTNET_U32 channel;
    MTNET_U32 flags;
    MTNET_U32 max_eirp_mbm;
    MTNET_U32 cac_complete;
    MTNET_U32 radar_blocked;
} MTREG_CHANNEL;
int mtreg_channel_allowed(const MTREG_CHANNEL *c, int transmit, int active_scan);
int mtreg_power_allowed(const MTREG_CHANNEL *c, MTNET_U32 requested_eirp_mbm);
#endif
