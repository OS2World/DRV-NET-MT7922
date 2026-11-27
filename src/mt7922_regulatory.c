/* SPDX-License-Identifier: BSD-2-Clause */
/* (c) Sigurd Fastenrath - 2026 */
#include "mt7922_regulatory.h"
int mtreg_channel_allowed(const MTREG_CHANNEL *c,int tx,int active)
{
    if(!c||!c->channel||c->band<MTREG_BAND_2GHZ||c->band>MTREG_BAND_6GHZ)
        return MTNET_E_ARGUMENT;
    if(c->flags&MTREG_DISABLED)return MTNET_E_UNSUPPORTED;
    if(c->radar_blocked)return MTNET_E_UNSUPPORTED;
    if(tx && (c->flags&(MTREG_NO_IR|MTREG_PASSIVE_ONLY)))return MTNET_E_UNSUPPORTED;
    if(active && (c->flags&(MTREG_NO_IR|MTREG_PASSIVE_ONLY)))return MTNET_E_UNSUPPORTED;
    /* DFS transmit is allowed only after the regulatory CAC state is complete. */
    if(tx && (c->flags&MTREG_DFS) && !c->cac_complete)return MTNET_E_UNSUPPORTED;
    return MTNET_OK;
}

int mtreg_power_allowed(const MTREG_CHANNEL *c,MTNET_U32 requested)
{
    if(!c||!c->max_eirp_mbm)return MTNET_E_ARGUMENT;
    if(c->flags&MTREG_DISABLED || c->radar_blocked)return MTNET_E_UNSUPPORTED;
    if(requested>c->max_eirp_mbm)return MTNET_E_UNSUPPORTED;
    return MTNET_OK;
}
