/* SPDX-License-Identifier: BSD-2-Clause */
/* (c) Sigurd Fastenrath - 2026 */
#ifndef MT7922_BRIDGE_H
#define MT7922_BRIDGE_H
#include "mt7922_net.h"
#define MTBR_MAGIC 0x4D543242UL /* MT2B */
#define MTBR_VERSION 1U
#define MTBR_IOCTL_CATEGORY 0xA7U
#define MTBR_IOCTL_FUNCTION 0x50U
#define MTBR_OP_QUERY 1U
#define MTBR_OP_TX_SUBMIT 2U
#define MTBR_OP_TX_STATUS 3U
#define MTBR_OP_RX_FETCH 4U
#define MTBR_OP_RX_RELEASE 5U
#define MTBR_OP_GET_STATE 6U
#define MTBR_FLAG_IN 0x0001U
#define MTBR_FLAG_OUT 0x0002U
#define MTBR_STATUS_OK 0UL
#define MTBR_STATUS_BAD_ABI 1UL
#define MTBR_STATUS_BAD_OFFSET 2UL
#define MTBR_STATUS_BAD_LENGTH 3UL
#define MTBR_STATUS_NO_SLOT 4UL
/* No pointer crosses the 16:16 / 0:32 boundary. Data is addressed by
 * checked offsets into a caller-owned IOCTL packet or by opaque slot token. */
typedef struct MTBR_HEADER {
    MTNET_U32 magic;
    MTNET_U16 version;
    MTNET_U16 header_size;
    MTNET_U32 total_size;
    MTNET_U32 operation;
    MTNET_U32 request_id;
    MTNET_U32 status;
    MTNET_U32 payload_offset;
    MTNET_U32 payload_length;
    MTNET_U32 slot_token;
    MTNET_U32 flags;
} MTBR_HEADER;
int mtbr_validate(const MTBR_HEADER *h, MTNET_U32 input_length,
                  MTNET_U32 output_length);
#endif
