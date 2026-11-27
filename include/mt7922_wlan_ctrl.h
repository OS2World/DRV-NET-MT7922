/* SPDX-License-Identifier: BSD-2-Clause */
/* (c) Sigurd Fastenrath - 2026 */
#ifndef MT7922_WLAN_CTRL_H
#define MT7922_WLAN_CTRL_H
#include "mt7922_net.h"
#define MTWLAN_AUTH_OPEN 0UL
#define MTWLAN_AUTH_WPA2_PSK 1UL
#define MTWLAN_AUTH_WPA3_SAE 2UL
#define MTWLAN_CIPHER_NONE 0UL
#define MTWLAN_CIPHER_CCMP 1UL
#define MTWLAN_CIPHER_GCMP 2UL
#define MTWLAN_MAX_SSID 32UL
#define MTWLAN_MAX_EAPOL 2048UL
#define MTWLAN_EAPOL_PACKET 0UL
#define MTWLAN_EAPOL_START 1UL
#define MTWLAN_EAPOL_LOGOFF 2UL
#define MTWLAN_EAPOL_KEY 3UL
typedef struct MTWLAN_PROFILE {
    MTNET_U32 auth_mode;
    MTNET_U32 pairwise_cipher;
    MTNET_U32 group_cipher;
    MTNET_U32 pmf_required;
    MTNET_U32 ssid_length;
    MTNET_U8 ssid[MTWLAN_MAX_SSID];
    MTNET_U8 bssid[6];
} MTWLAN_PROFILE;
typedef struct MTWLAN_EAPOL_INFO {
    MTNET_U8 version;
    MTNET_U8 type;
    MTNET_U16 body_length;
    MTNET_U32 descriptor_type;
    MTNET_U32 key_info;
    MTNET_U32 replay_counter_hi;
    MTNET_U32 replay_counter_lo;
} MTWLAN_EAPOL_INFO;
int mtwlan_profile_validate(const MTWLAN_PROFILE *profile);
int mtwlan_parse_eapol(const MTNET_U8 *frame, MTNET_U32 length, MTWLAN_EAPOL_INFO *info);
#endif
