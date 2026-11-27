/* SPDX-License-Identifier: BSD-2-Clause */
/* (c) Sigurd Fastenrath - 2026 */
#include <string.h>
#include "mt7922_genmac.h"
static int put_value(MTNET_U8 *o,MTNET_U32 cap,const void *v,MTNET_U32 n,MTGEN_RESULT *r)
{
    if(cap<n){r->status=MTGEN_STATUS_BUFFER_TOO_SHORT;r->bytes_needed=n;return MTNET_E_NOSPACE;}
    if(n) memcpy(o,v,n);
    r->status=MTGEN_STATUS_OK;
    r->bytes_written=n;
    r->bytes_needed=n;
    return MTNET_OK;
}
void mtgen_init(MTGEN_CONTEXT *c,MTNET_U32 n)
{
    static const MTNET_U8 name[]="MT7922.NIF";
    if(!c) return;
    memset(c,0,sizeof(*c));
    c->interface_number=n;
    c->genmac_version=0x00020000UL;
    memcpy(c->nif_name,name,sizeof(name));
}
int mtgen_get(MTGEN_CONTEXT *c,MTNET_U32 oid,MTNET_U8 *o,MTNET_U32 cap,MTGEN_RESULT *r)
{
    MTNET_U32 v;
    if(!r)return MTNET_E_ARGUMENT;
    r->status=MTGEN_STATUS_INVALID;r->bytes_written=0;r->bytes_needed=0;
    if(!c||!o)return MTNET_E_ARGUMENT;
    r->status=MTGEN_STATUS_NOT_SUPPORTED;
    switch(oid){
    case MTGEN_OID_INTERFACE_NUMBER:
        if(c->interface_number==0xffffffffUL){r->status=MTGEN_STATUS_NOT_READY;return MTNET_E_STATE;}
        v=c->interface_number;break;
    case MTGEN_OID_IS_WLAN:v=1UL;break;
    case MTGEN_OID_LINK_STATUS:v=c->link_up?2UL:0UL;break;
    case MTGEN_OID_VERSION:v=c->genmac_version;break;
    case MTGEN_OID_NIF_NAME:return put_value(o,cap,c->nif_name,32UL,r);
    case MTGEN_OID_EAPOL_READY:v=c->eapol_waiting;break;
    case MTGEN_OID_EAPOL_RECEIVE:
        r->status=MTGEN_STATUS_NOT_READY;return MTNET_E_STATE;
    default:return MTNET_E_UNSUPPORTED;
    }
    return put_value(o,cap,&v,sizeof(v),r);
}
int mtgen_ioctl(MTGEN_CONTEXT *c,MTNET_U32 fn,MTGEN_IOCTL_PARAMS *p,
                MTNET_U8 *data,MTNET_U32 cap)
{
    MTGEN_RESULT r;
    int rc;
    if(!c||!p)return MTNET_E_ARGUMENT;
    p->bytes_returned=0UL;
    p->ndis_status=MTGEN_STATUS_INVALID;
    memset(&r,0,sizeof(r));
    if(p->data_length>cap){p->ndis_status=MTGEN_STATUS_BUFFER_TOO_SHORT;return MTNET_E_NOSPACE;}
    if(!data && p->data_length){p->ndis_status=MTGEN_STATUS_INVALID;return MTNET_E_ARGUMENT;}
    if(fn==MTGEN_FUNCTION_GET){
        rc=mtgen_get(c,p->oid,data,p->data_length,&r);
    } else if(fn==MTGEN_FUNCTION_SET){
        rc=mtgen_set(c,p->oid,data,p->data_length,&r);
    } else return MTNET_E_ARGUMENT;
    p->bytes_returned=r.bytes_written;
    p->ndis_status=r.status;
    return rc;
}
int mtgen_set(MTGEN_CONTEXT *c,MTNET_U32 oid,const MTNET_U8 *d,MTNET_U32 n,MTGEN_RESULT *r)
{
    if(!r)return MTNET_E_ARGUMENT;
    r->status=MTGEN_STATUS_INVALID;r->bytes_written=0;r->bytes_needed=0;
    if(!c)return MTNET_E_ARGUMENT;
    if(oid==MTGEN_OID_EAPOL_STATE){
        if(!d || n!=4UL){r->status=MTGEN_STATUS_INVALID;return MTNET_E_ARGUMENT;}
        memcpy(&c->eapol_state,d,4);
        r->status=MTGEN_STATUS_OK;r->bytes_written=0UL;r->bytes_needed=0UL;
        return MTNET_OK;
    }
    if(oid==MTGEN_OID_EAPOL_SEND){
        /* EAPOL must be queued to the 802.11 control/data path. Until that
         * path is connected, refuse instead of silently discarding frames. */
        r->status=MTGEN_STATUS_NOT_READY;return MTNET_E_UNSUPPORTED;
    }
    r->status=MTGEN_STATUS_NOT_SUPPORTED;return MTNET_E_UNSUPPORTED;
}
