/* SPDX-License-Identifier: BSD-2-Clause */
/* (c) Sigurd Fastenrath - 2026 */
#ifndef MT7922_NETWORK_H
#define MT7922_NETWORK_H
#include "mt7922_net.h"
#include "mt7922_packet.h"
#include "mt7922_ndis.h"
#include "mt7922_worker.h"
#include "mt7922_wlan_ctrl.h"
#include "mt7922_genmac.h"
#include "mt7922_power.h"
#include "mt7922_recovery.h"
#include "mt7922_station.h"
#include "mt7922_agg.h"
#include "mt7922_dataq.h"
#include "mt7922_stats.h"
#include "mt7922_regulatory.h"
typedef struct MT7922_NETWORK_API {
    int (*interface_event)(MTNET_CONTEXT *, MTNET_U32, MTNET_U32);
    int (*ethernet_to_wifi)(const MTNET_U8 *, MTNET_U32, const MTNET_U8[6],
                            const MTNET_U8[6], MTNET_U16, MTNET_U8 *,
                            MTNET_U32, MTNET_U32 *);
    int (*ethernet_to_wifi_qos)(const MTNET_U8 *, MTNET_U32, const MTNET_U8[6],
                                const MTNET_U8[6], MTNET_U16, MTNET_U8,
                                MTNET_U8 *, MTNET_U32, MTNET_U32 *);
    int (*wifi_to_ethernet)(const MTNET_U8 *, MTNET_U32, MTNET_U8 *,
                            MTNET_U32, MTNET_U32 *);
    int (*ndis_tx)(MTNDIS_ADAPTER *, const MTNET_U8 *const *,
                   const MTNET_U32 *, MTNET_U32, MTNET_U32 *);
    int (*ndis_tx_complete)(MTNDIS_ADAPTER *, MTNET_U32);
    int (*ndis_rx_indicate)(MTNDIS_ADAPTER *, MTNET_U32, int);
    int (*ndis_rx_release)(MTNDIS_ADAPTER *, MTNET_U32);
    int (*worker_post)(MTWORK_QUEUE *, MTNET_U32, MTNET_U32,
                       const MTNET_U8 *, MTNET_U32);
    int (*worker_take)(MTWORK_QUEUE *, MTWORK_ITEM *);
    int (*genmac_ioctl)(MTGEN_CONTEXT *, MTNET_U32, MTGEN_IOCTL_PARAMS *, MTNET_U8 *, MTNET_U32);
    int (*genmac_get)(MTGEN_CONTEXT *, MTNET_U32, MTNET_U8 *,
                      MTNET_U32, MTGEN_RESULT *);
    int (*genmac_set)(MTGEN_CONTEXT *, MTNET_U32, const MTNET_U8 *,
                      MTNET_U32, MTGEN_RESULT *);
    int (*station_add)(MTSTA_TABLE *, const MTNET_U8[6], MTNET_U32, MTNET_U32);
    int (*station_transition)(MTSTA_TABLE *, const MTNET_U8[6], MTNET_U32);
    int (*station_remove)(MTSTA_TABLE *, const MTNET_U8[6]);
    int (*ba_push)(MTBA_REORDER *, MTNET_U32, MTNET_U32,
                   MTNET_U32 *, MTNET_U32, MTNET_U32 *);
    int (*data_enqueue)(MTDATA_SCHED *, MTNET_U32, MTNET_U32);
    int (*data_dequeue)(MTDATA_SCHED *, MTNET_U32 *, MTNET_U32 *);
    int (*data_complete)(MTDATA_SCHED *, MTNET_U32);
    int (*regulatory_check)(const MTREG_CHANNEL *, int, int);
    int (*regulatory_power_check)(const MTREG_CHANNEL *, MTNET_U32);
    int (*power_transition)(MTNET_U32 *, MTNET_U32);
    int (*recovery_step)(MTNET_U32 *, MTNET_U32);
} MT7922_NETWORK_API;
typedef struct MT7922_NETWORK_CONTEXT {
    MTNET_CONTEXT interface_state;
    MTWORK_QUEUE worker;
    MTPKT_POOL packet_pool;
    MTNDIS_ADAPTER ndis;
    MTGEN_CONTEXT genmac;
    MTSTA_TABLE stations;
    MTBA_REORDER reorder;
    MTDATA_SCHED data_queues;
    MT7922_STATS stats;
    MTNET_U32 power_state;
    MTNET_U32 recovery_state;
    MTNET_U32 initialized;
    MT7922_NETWORK_API api;
} MT7922_NETWORK_CONTEXT;
int mt7922_network_init(MT7922_NETWORK_CONTEXT *ctx,
                        MTPKT_SLOT *packet_slots, MTNET_U32 slot_count,
                        MTNET_U32 interface_number);
#endif
