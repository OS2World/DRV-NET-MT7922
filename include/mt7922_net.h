/* SPDX-License-Identifier: BSD-2-Clause */
/* (c) Sigurd Fastenrath - 2026 */
#ifndef MT7922_NET_H
#define MT7922_NET_H
#ifdef __WATCOMC__
typedef unsigned char MTNET_U8;
typedef unsigned short MTNET_U16;
typedef unsigned long MTNET_U32;
#else
#include <stdint.h>
typedef uint8_t MTNET_U8;
typedef uint16_t MTNET_U16;
typedef uint32_t MTNET_U32;
#endif
#define MTNET_OK 0
#define MTNET_E_ARGUMENT -1
#define MTNET_E_STATE -2
#define MTNET_E_FULL -3
#define MTNET_E_EMPTY -4
#define MTNET_E_STALE -5
#define MTNET_E_NOSPACE -6
#define MTNET_E_UNSUPPORTED -7
#define MTNET_STATE_DOWN 0
#define MTNET_STATE_READY 1
#define MTNET_STATE_SCANNING 2
#define MTNET_STATE_AUTHENTICATING 3
#define MTNET_STATE_ASSOCIATING 4
#define MTNET_STATE_KEYING 5
#define MTNET_STATE_CONNECTED 6
#define MTNET_STATE_STOPPING 7
#define MTNET_STATE_FAILED 8
#define MTNET_EV_START 1
#define MTNET_EV_STOP 2
#define MTNET_EV_SCAN_BEGIN 3
#define MTNET_EV_SCAN_DONE 4
#define MTNET_EV_AUTH_BEGIN 5
#define MTNET_EV_AUTH_OK 6
#define MTNET_EV_AUTH_FAIL 7
#define MTNET_EV_ASSOC_BEGIN 8
#define MTNET_EV_ASSOC_OK 9
#define MTNET_EV_ASSOC_FAIL 10
#define MTNET_EV_KEYS_BEGIN 11
#define MTNET_EV_KEYS_READY 12
#define MTNET_EV_LINK_LOST 13
#define MTNET_EV_RECOVERED 14
typedef struct MTNET_CONTEXT {
    MTNET_U32 version;
    MTNET_U32 state;
    MTNET_U32 last_event;
    MTNET_U32 transition_count;
    MTNET_U32 last_error;
} MTNET_CONTEXT;
void mtnet_init(MTNET_CONTEXT *ctx);
int mtnet_event(MTNET_CONTEXT *ctx, MTNET_U32 event, MTNET_U32 detail);
const char *mtnet_state_name(MTNET_U32 state);
#endif
