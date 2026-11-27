/* SPDX-License-Identifier: BSD-2-Clause */
/* (c) Sigurd Fastenrath - 2026 */
#include <string.h>
#include "mt7922_wlan_ctrl.h"
int mtwlan_profile_validate(const MTWLAN_PROFILE *p)
{
    if(!p||p->ssid_length>MTWLAN_MAX_SSID)return MTNET_E_ARGUMENT;
    if(p->auth_mode>MTWLAN_AUTH_WPA3_SAE)return MTNET_E_UNSUPPORTED;
    if(p->auth_mode==MTWLAN_AUTH_OPEN && p->pairwise_cipher!=MTWLAN_CIPHER_NONE)
        return MTNET_E_ARGUMENT;
    if(p->auth_mode!=MTWLAN_AUTH_OPEN &&
       p->pairwise_cipher!=MTWLAN_CIPHER_CCMP &&
       p->pairwise_cipher!=MTWLAN_CIPHER_GCMP)return MTNET_E_UNSUPPORTED;
    if(p->pmf_required && p->auth_mode!=MTWLAN_AUTH_WPA3_SAE)
        return MTNET_E_ARGUMENT;
    return MTNET_OK;
}
int mtwlan_parse_eapol(const MTNET_U8 *f,MTNET_U32 n,MTWLAN_EAPOL_INFO *i)
{
    MTNET_U32 body;
    if(!f||!i||n<4UL)return MTNET_E_ARGUMENT;
    body=((MTNET_U32)f[2]<<8)|(MTNET_U32)f[3];
    if(body>MTWLAN_MAX_EAPOL||body+4UL>n)return MTNET_E_ARGUMENT;
    memset(i,0,sizeof(*i));i->version=f[0];i->type=f[1];i->body_length=(MTNET_U16)body;
    if(i->version<1U||i->version>3U)return MTNET_E_UNSUPPORTED;
    if(i->type==MTWLAN_EAPOL_KEY){
        if(body<95UL)return MTNET_E_ARGUMENT;
        i->descriptor_type=f[4];
        i->key_info=((MTNET_U32)f[5]<<8)|f[6];
        i->replay_counter_hi=((MTNET_U32)f[7]<<24)|((MTNET_U32)f[8]<<16)|
                             ((MTNET_U32)f[9]<<8)|f[10];
        i->replay_counter_lo=((MTNET_U32)f[11]<<24)|((MTNET_U32)f[12]<<16)|
                             ((MTNET_U32)f[13]<<8)|f[14];
    }
    return MTNET_OK;
}
