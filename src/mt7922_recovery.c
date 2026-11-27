/* SPDX-License-Identifier: BSD-2-Clause */
/* (c) Sigurd Fastenrath - 2026 */
#include "mt7922_recovery.h"
/* result: 0=step succeeded, 1=step failed, 2=start request */
int mtrec_next(MTNET_U32 *s,MTNET_U32 r)
{
    if(!s)return MTNET_E_ARGUMENT;
    if(r==2UL){if(*s!=MTREC_IDLE&&*s!=MTREC_DONE&&*s!=MTREC_FAILED)return MTNET_E_STATE;*s=MTREC_QUIESCE;return MTNET_OK;}
    if(r>1UL)return MTNET_E_ARGUMENT;
    if(r==1UL){*s=MTREC_FAILED;return MTNET_OK;}
    switch(*s){
    case MTREC_QUIESCE:*s=MTREC_STOP_DMA;break;
    case MTREC_STOP_DMA:*s=MTREC_RESET;break;
    case MTREC_RESET:*s=MTREC_FW_RELOAD;break;
    case MTREC_FW_RELOAD:*s=MTREC_REINIT;break;
    case MTREC_REINIT:*s=MTREC_DONE;break;
    default:return MTNET_E_STATE;
    }return MTNET_OK;
}
