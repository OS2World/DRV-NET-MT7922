/* SPDX-License-Identifier: BSD-2-Clause */
/* (c) Sigurd Fastenrath - 2026 */
#include "mt7922_bridge.h"
int mtbr_validate(const MTBR_HEADER *h,MTNET_U32 inlen,MTNET_U32 outlen)
{
    MTNET_U32 allowed;
    if(!h||inlen<sizeof(*h)||h->magic!=MTBR_MAGIC||
       h->version!=MTBR_VERSION||h->header_size!=sizeof(*h))
        return MTNET_E_ARGUMENT;
    allowed=MTBR_FLAG_IN|MTBR_FLAG_OUT;
    if((h->flags&~allowed)!=0UL || (h->flags&allowed)==0UL)
        return MTNET_E_ARGUMENT;
    if(h->total_size<sizeof(*h))return MTNET_E_ARGUMENT;
    if((h->flags&MTBR_FLAG_IN) && h->total_size>inlen)
        return MTNET_E_NOSPACE;
    if((h->flags&MTBR_FLAG_OUT) && h->total_size>outlen)
        return MTNET_E_NOSPACE;
    if(h->payload_offset<sizeof(*h)||
       h->payload_offset>h->total_size||
       h->payload_length>h->total_size-h->payload_offset)
        return MTNET_E_ARGUMENT;
    if(h->operation<MTBR_OP_QUERY||h->operation>MTBR_OP_GET_STATE)
        return MTNET_E_UNSUPPORTED;
    return MTNET_OK;
}
