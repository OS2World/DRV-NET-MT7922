/* SPDX-License-Identifier: BSD-2-Clause */
/* (c) Sigurd Fastenrath - 2026 */
#ifndef MT7922_GENMAC_H
#define MT7922_GENMAC_H
#include "mt7922_net.h"
#define MTGEN_IOCTL_CATEGORY 0x99U
#define MTGEN_IOCTL_GET 0x40U
#define MTGEN_IOCTL_SET 0x41U
#define MTGEN_OID_INTERFACE_NUMBER 0xFFFFFF00UL
#define MTGEN_OID_IS_WLAN 0xFFFFFF01UL
#define MTGEN_OID_LINK_STATUS 0xFFFFFF02UL
#define MTGEN_OID_NIF_NAME 0xFFFFFF08UL
#define MTGEN_OID_VERSION 0xFFFFFF09UL
#define MTGEN_OID_EAPOL_STATE 0xFFFFFF0BUL
#define MTGEN_OID_EAPOL_READY 0xFFFFFF0CUL
#define MTGEN_OID_EAPOL_RECEIVE 0xFFFFFF0DUL
#define MTGEN_OID_EAPOL_SEND 0xFFFFFF0EUL
#define MTGEN_STATUS_OK 0UL
#define MTGEN_STATUS_INVALID 1UL
#define MTGEN_STATUS_BUFFER_TOO_SHORT 2UL
#define MTGEN_STATUS_NOT_SUPPORTED 3UL
#define MTGEN_STATUS_NOT_READY 4UL
#define MTGEN_FUNCTION_GET 0x40UL
#define MTGEN_FUNCTION_SET 0x41UL
#define MTGEN_OID_802_11_BSSID 0x0D010101UL
#define MTGEN_OID_802_11_SSID 0x0D010102UL
#define MTGEN_OID_802_11_BSSID_LIST 0x0D010217UL
#define MTGEN_OID_802_11_RSSI 0x0D010206UL
#define MTGEN_OID_802_11_SCAN 0x0D01011AUL
#define MTGEN_OID_802_11_ADD_KEY 0x0D01011DUL
#define MTGEN_OID_802_11_REMOVE_KEY 0x0D01011EUL
typedef struct MTGEN_IOCTL_PARAMS {
    MTNET_U32 oid;
    MTNET_U32 data_length;
    MTNET_U32 bytes_returned;
    MTNET_U32 ndis_status;
} MTGEN_IOCTL_PARAMS;
typedef struct MTGEN_CONTEXT {
    MTNET_U32 interface_number;
    MTNET_U32 link_up;
    MTNET_U32 genmac_version;
    MTNET_U32 eapol_state;
    MTNET_U32 eapol_waiting;
    MTNET_U8 nif_name[32];
} MTGEN_CONTEXT;
typedef struct MTGEN_RESULT { MTNET_U32 status; MTNET_U32 bytes_written; MTNET_U32 bytes_needed; } MTGEN_RESULT;
void mtgen_init(MTGEN_CONTEXT *ctx, MTNET_U32 ifnum);
int mtgen_get(MTGEN_CONTEXT *ctx, MTNET_U32 oid, MTNET_U8 *out,
              MTNET_U32 capacity, MTGEN_RESULT *result);
int mtgen_ioctl(MTGEN_CONTEXT *ctx, MTNET_U32 function,
                MTGEN_IOCTL_PARAMS *params, MTNET_U8 *data,
                MTNET_U32 data_capacity);
int mtgen_set(MTGEN_CONTEXT *ctx, MTNET_U32 oid, const MTNET_U8 *data,
              MTNET_U32 length, MTGEN_RESULT *result);
#endif
