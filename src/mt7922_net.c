/* SPDX-License-Identifier: BSD-2-Clause */
/* (c) Sigurd Fastenrath - 2026 */
#include "mt7922_net.h"
void mtnet_init(MTNET_CONTEXT *ctx)
{
    if (!ctx) return;
    ctx->version = 1UL; ctx->state = MTNET_STATE_DOWN;
    ctx->last_event = 0UL; ctx->transition_count = 0UL; ctx->last_error = 0UL;
}
int mtnet_event(MTNET_CONTEXT *ctx, MTNET_U32 ev, MTNET_U32 detail)
{
    MTNET_U32 next;
    if (!ctx || ctx->version != 1UL) return MTNET_E_ARGUMENT;
    next = ctx->state;
    switch (ev) {
    case MTNET_EV_START:
        if (ctx->state != MTNET_STATE_DOWN && ctx->state != MTNET_STATE_FAILED)
            return MTNET_E_STATE;
        next = MTNET_STATE_READY; break;
    case MTNET_EV_STOP:
        if (ctx->state == MTNET_STATE_DOWN) return MTNET_E_STATE;
        next = MTNET_STATE_STOPPING; break;
    case MTNET_EV_SCAN_BEGIN:
        if (ctx->state != MTNET_STATE_READY && ctx->state != MTNET_STATE_CONNECTED)
            return MTNET_E_STATE;
        next = MTNET_STATE_SCANNING; break;
    case MTNET_EV_SCAN_DONE:
        if (ctx->state != MTNET_STATE_SCANNING) return MTNET_E_STATE;
        next = MTNET_STATE_READY; break;
    case MTNET_EV_AUTH_BEGIN:
        if (ctx->state != MTNET_STATE_READY) return MTNET_E_STATE;
        next = MTNET_STATE_AUTHENTICATING; break;
    case MTNET_EV_AUTH_OK:
        if (ctx->state != MTNET_STATE_AUTHENTICATING) return MTNET_E_STATE;
        next = MTNET_STATE_ASSOCIATING; break;
    case MTNET_EV_AUTH_FAIL:
        if (ctx->state != MTNET_STATE_AUTHENTICATING) return MTNET_E_STATE;
        next = MTNET_STATE_READY; break;
    case MTNET_EV_ASSOC_BEGIN:
        if (ctx->state != MTNET_STATE_AUTHENTICATING &&
            ctx->state != MTNET_STATE_ASSOCIATING) return MTNET_E_STATE;
        next = MTNET_STATE_ASSOCIATING; break;
    case MTNET_EV_ASSOC_OK:
        if (ctx->state != MTNET_STATE_ASSOCIATING) return MTNET_E_STATE;
        next = MTNET_STATE_KEYING; break;
    case MTNET_EV_ASSOC_FAIL:
        if (ctx->state != MTNET_STATE_ASSOCIATING) return MTNET_E_STATE;
        next = MTNET_STATE_READY; break;
    case MTNET_EV_KEYS_BEGIN:
        if (ctx->state != MTNET_STATE_KEYING) return MTNET_E_STATE;
        next = MTNET_STATE_KEYING; break;
    case MTNET_EV_KEYS_READY:
        if (ctx->state != MTNET_STATE_KEYING) return MTNET_E_STATE;
        next = MTNET_STATE_CONNECTED; break;
    case MTNET_EV_LINK_LOST:
        if (ctx->state != MTNET_STATE_CONNECTED) return MTNET_E_STATE;
        next = MTNET_STATE_READY; break;
    case MTNET_EV_RECOVERED:
        if (ctx->state != MTNET_STATE_FAILED && ctx->state != MTNET_STATE_STOPPING)
            return MTNET_E_STATE;
        next = MTNET_STATE_READY; break;
    default: return MTNET_E_ARGUMENT;
    }
    ctx->state = next; ctx->last_event = ev; ctx->last_error = detail;
    ++ctx->transition_count;
    return MTNET_OK;
}
const char *mtnet_state_name(MTNET_U32 s)
{
    switch(s) {
    case MTNET_STATE_DOWN:return "down"; case MTNET_STATE_READY:return "ready";
    case MTNET_STATE_SCANNING:return "scanning"; case MTNET_STATE_AUTHENTICATING:return "authenticating";
    case MTNET_STATE_ASSOCIATING:return "associating"; case MTNET_STATE_KEYING:return "keying";
    case MTNET_STATE_CONNECTED:return "connected"; case MTNET_STATE_STOPPING:return "stopping";
    case MTNET_STATE_FAILED:return "failed"; default:return "unknown";
    }
}
