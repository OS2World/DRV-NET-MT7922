/* SPDX-License-Identifier: BSD-2-Clause */
/* (c) Sigurd Fastenrath - 2026 */
#include "mt7922_power.h"
int mtpm_transition(MTNET_U32 *s,MTNET_U32 e)
{
    if(!s)return MTNET_E_ARGUMENT;
    switch(e){
    case MTPM_EVENT_IDLE: if(*s!=MTPM_ACTIVE)return MTNET_E_STATE;*s=MTPM_IDLE;break;
    case MTPM_EVENT_WAKE: if(*s!=MTPM_IDLE&&*s!=MTPM_WOWLAN)return MTNET_E_STATE;*s=MTPM_ACTIVE;break;
    case MTPM_EVENT_SUSPEND: if(*s!=MTPM_ACTIVE&&*s!=MTPM_IDLE)return MTNET_E_STATE;*s=MTPM_PREPARE_SLEEP;break;
    case MTPM_EVENT_WOWLAN: if(*s!=MTPM_PREPARE_SLEEP)return MTNET_E_STATE;*s=MTPM_WOWLAN;break;
    case MTPM_EVENT_RESUME: if(*s!=MTPM_PREPARE_SLEEP&&*s!=MTPM_SUSPENDED&&*s!=MTPM_WOWLAN)return MTNET_E_STATE;*s=MTPM_RESUMING;break;
    case MTPM_EVENT_FAIL: *s=MTPM_FAILED;break;
    default:return MTNET_E_ARGUMENT;
    }return MTNET_OK;
}
