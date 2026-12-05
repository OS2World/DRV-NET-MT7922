/* (c) Sigurd Fastenrath - 2026 */
#include <stdio.h>
#include <string.h>
#include "mt7922_net.h"
#include "mt7922_packet.h"
#include "mt7922_ndis.h"
#include "mt7922_worker.h"
#include "mt7922_wlan_ctrl.h"
#include "mt7922_bridge.h"
#include "mt7922_power.h"
#include "mt7922_recovery.h"
#include "mt7922_regulatory.h"
#include "mt7922_station.h"
#include "mt7922_agg.h"
#include "mt7922_dataq.h"
#include "mt7922_stats.h"
#include "mt7922_network.h"
static int fails;
#define CHECK(x,n) do{if(x)printf("PASS: %s\n",n);else{printf("FAIL: %s\n",n);++fails;}}while(0)
int main(void)
{
    MTNET_CONTEXT c; MTWORK_QUEUE q; MTWORK_ITEM it; MTNET_U8 d[2]={1,2};
    MTPKT_SLOT slots[4]; MTPKT_POOL pool; MTNDIS_ADAPTER ndis;
    MTNET_U32 token,olen,state; MTNET_U8 *buf,eth[64],wifi[128],back[64],mac[6]={2,1,2,3,4,5},bssid[6]={2,6,7,8,9,10};
    MTNET_U32 i; MTNET_U8 eapol[99]; MTWLAN_EAPOL_INFO ei; MTWLAN_PROFILE prof;
    MTBR_HEADER bh;
    MTREG_CHANNEL ch; MTSTA_TABLE st; MTBA_REORDER ba; MTDATA_SCHED dq; MT7922_STATS stats; MT7922_NETWORK_CONTEXT network; MTPKT_SLOT framework_slots[2]; MTNET_U32 sid,ac,ready[8],ready_count;
    mtnet_init(&c);
    CHECK(mtnet_event(&c,MTNET_EV_START,0)==0&&c.state==MTNET_STATE_READY,"interface start -> ready");
    CHECK(mtnet_event(&c,MTNET_EV_AUTH_BEGIN,0)==0&&mtnet_event(&c,MTNET_EV_AUTH_OK,0)==0&&
          mtnet_event(&c,MTNET_EV_ASSOC_OK,0)==0&&mtnet_event(&c,MTNET_EV_KEYS_READY,0)==0&&
          c.state==MTNET_STATE_CONNECTED,"authentication/association/key lifecycle -> connected");
    CHECK(mtnet_event(&c,MTNET_EV_AUTH_BEGIN,0)==MTNET_E_STATE,"reject a second authentication while connected");
    mtwork_init(&q);
    CHECK(mtwork_post(&q,7,99,d,2)==0&&mtwork_take(&q,&it)==0&&it.type==7&&it.sequence==99&&it.data[1]==2,
          "deferred worker queue preserves event and payload");
    mtpkt_pool_init(&pool,slots,4);mtndis_init(&ndis,&pool);CHECK(mtndis_open(&ndis)==0,"NDIS model open");
    CHECK(mtpkt_acquire(&pool,&token,&buf)==0,"RX slot acquired");
    for(i=0;i<60;i++)eth[i]=(MTNET_U8)i;
    CHECK(mtpkt_set_length(&pool,token,60)==0&&mtndis_rx_indicate(&ndis,token,MTNDIS_WAIT_FOR_RELEASE)==0,
          "ReceiveChain WAIT_FOR_RELEASE holds buffer");
    CHECK(mtndis_close(&ndis)==MTNET_E_STATE,
          "NDIS close refuses while protocol stack still owns RX buffer");
    CHECK(mtndis_rx_release(&ndis,token)==0&&mtndis_rx_release(&ndis,token)==MTNET_E_STALE,
          "ReceiveRelease returns slot and rejects stale duplicate");
    {
        const MTNET_U8 *segs[2];MTNET_U32 lens[2];segs[0]=eth;segs[1]=eth+20;lens[0]=20;lens[1]=40;
        CHECK(mtndis_tx_chain(&ndis,segs,lens,2,&token)==0&&mtndis_tx_confirm(&ndis,token)==0,
              "TransmitChain scatter/gather copies and completes owned TX slot");
    }
    CHECK(mtpkt_eth_to_80211(eth,60,mac,bssid,3,wifi,sizeof(wifi),&olen)==0 &&
          wifi[1]==1 && wifi[4]==bssid[0] && wifi[10]==mac[0],
          "station TX builds ToDS data header with AP and station addresses");
    wifi[0]=0x08;wifi[1]=0x02;memcpy(wifi+4,eth,6);memcpy(wifi+10,bssid,6);
    memcpy(wifi+16,eth+6,6);
    CHECK(mtpkt_80211_to_eth(wifi,olen,back,sizeof(back),&i)==0&&i==60&&memcmp(eth,back,60)==0,
          "station RX decapsulates FromDS data to Ethernet");
    CHECK(mtpkt_eth_to_80211_qos(eth,60,mac,bssid,4,5,wifi,sizeof(wifi),&olen)==0 &&
          wifi[0]==0x88 && wifi[24]==5,
          "station TX builds QoS ToDS frame with user priority");
    wifi[0]=0x88;wifi[1]=0x02;memcpy(wifi+4,eth,6);memcpy(wifi+10,bssid,6);
    memcpy(wifi+16,eth+6,6);
    CHECK(mtpkt_80211_to_eth(wifi,olen,back,sizeof(back),&i)==0&&i==60&&memcmp(eth,back,60)==0,
          "station RX decapsulates QoS FromDS frame");

    memset(&prof,0,sizeof(prof));prof.auth_mode=MTWLAN_AUTH_WPA2_PSK;
    prof.pairwise_cipher=MTWLAN_CIPHER_CCMP;prof.group_cipher=MTWLAN_CIPHER_CCMP;
    prof.ssid_length=4;memcpy(prof.ssid,"test",4);
    CHECK(mtwlan_profile_validate(&prof)==0,"WPA2/CCMP profile validation");
    memset(eapol,0,sizeof(eapol));eapol[0]=2;eapol[1]=MTWLAN_EAPOL_KEY;eapol[2]=0;eapol[3]=95;eapol[4]=2;
    CHECK(mtwlan_parse_eapol(eapol,sizeof(eapol),&ei)==0&&ei.type==MTWLAN_EAPOL_KEY,
          "EAPOL-Key frame length and fixed header parser");
    memset(&bh,0,sizeof(bh));bh.magic=MTBR_MAGIC;bh.version=MTBR_VERSION;
    bh.header_size=sizeof(bh);bh.total_size=sizeof(bh)+8;bh.operation=MTBR_OP_QUERY;
    bh.payload_offset=sizeof(bh);bh.payload_length=8;bh.flags=MTBR_FLAG_IN;
    CHECK(mtbr_validate(&bh,bh.total_size,bh.total_size)==0,"16:16/0:32 bridge offset packet validates");
    bh.payload_offset=bh.total_size-2;bh.payload_length=8;
    CHECK(mtbr_validate(&bh,bh.total_size,bh.total_size)==MTNET_E_ARGUMENT,"bridge rejects out-of-range payload");
    bh.payload_offset=sizeof(bh);bh.payload_length=8;bh.flags=MTBR_FLAG_IN|MTBR_FLAG_OUT;
    CHECK(mtbr_validate(&bh,bh.total_size,bh.total_size-1)==MTNET_E_NOSPACE,
          "bridge checks both input and output extents for bidirectional packets");
    bh.flags=MTBR_FLAG_IN|0x8000UL;
    CHECK(mtbr_validate(&bh,bh.total_size,bh.total_size)==MTNET_E_ARGUMENT,
          "bridge rejects unknown direction flags");
    bh.flags=0;
    CHECK(mtbr_validate(&bh,bh.total_size,bh.total_size)==MTNET_E_ARGUMENT,
          "bridge requires an explicit input or output direction");
    state=MTPM_ACTIVE;
    CHECK(mtpm_transition(&state,1)==0&&state==MTPM_IDLE&&mtpm_transition(&state,2)==0&&state==MTPM_ACTIVE,
          "power manager active/idle/wake lifecycle");
    state=MTREC_IDLE;
    CHECK(mtrec_next(&state,2)==0&&mtrec_next(&state,0)==0&&state==MTREC_STOP_DMA,
          "recovery state machine begins with quiesce then DMA stop");
    ch.band=MTREG_BAND_5GHZ;ch.channel=52;ch.flags=MTREG_DFS;ch.max_eirp_mbm=2300;ch.cac_complete=0;ch.radar_blocked=0;
    CHECK(mtreg_channel_allowed(&ch,1,0)==MTNET_E_UNSUPPORTED&&mtreg_channel_allowed(&ch,0,0)==0,
          "regulatory gate forbids DFS TX until CAC but permits passive receive");
    ch.cac_complete=1;
    CHECK(mtreg_channel_allowed(&ch,1,0)==0,
          "regulatory gate permits DFS TX only after CAC completion");

    mtsta_init(&st);
    CHECK(mtsta_add(&st,bssid,1,7)>=0&&mtsta_find(&st,bssid,&sid)==0,
          "station table allocates and locates peer WCID");
    CHECK(mtsta_transition(&st,bssid,MTSTA_AUTHENTICATED)==0&&
          mtsta_transition(&st,bssid,MTSTA_ASSOCIATED)==0&&
          mtsta_transition(&st,bssid,MTSTA_KEYED)==0&&
          mtsta_transition(&st,bssid,MTSTA_CONNECTED)==0,
          "station lifecycle advances through auth, association, keys and connected");
    CHECK(mtsta_remove(&st,bssid)==0&&mtsta_find(&st,bssid,&sid)==MTNET_E_STALE,
          "station removal clears WCID entry");
    mtba_init(&ba,100,64);
    CHECK(mtba_push(&ba,101,0x101,ready,8,&ready_count)==0&&ready_count==0&&
          mtba_push(&ba,100,0x100,ready,8,&ready_count)==0&&ready_count==2&&
          ready[0]==0x100&&ready[1]==0x101,
          "BA reorder holds out-of-order frame and releases contiguous sequence");
    mtba_init(&ba,100,4);
    CHECK(mtba_push(&ba,101,0x101,ready,8,&ready_count)==0&&ready_count==0&&
          mtba_push(&ba,102,0x102,ready,8,&ready_count)==0&&ready_count==0&&
          mtba_push(&ba,103,0x103,ready,8,&ready_count)==0&&ready_count==0&&
          mtba_push(&ba,107,0x107,ready,2,&ready_count)==MTNET_E_NOSPACE&&ready_count==0&&
          ba.head_sequence==100,
          "BA reorder output-capacity failure leaves window and frames unchanged");
    CHECK(mtba_push(&ba,107,0x107,ready,8,&ready_count)==0&&ready_count==3&&
          ready[0]==0x101&&ready[1]==0x102&&ready[2]==0x103,
          "BA reorder retry after NOSPACE returns every previously held frame");
    mtba_init(&ba,4094,4);
    CHECK(mtba_push(&ba,0,0x200,ready,8,&ready_count)==0&&ready_count==0&&
          mtba_push(&ba,4094,0x1fe,ready,8,&ready_count)==0&&ready_count==1&&
          ready[0]==0x1fe&&
          mtba_push(&ba,4095,0x1ff,ready,8,&ready_count)==0&&ready_count==2&&
          ready[0]==0x1ff&&ready[1]==0x200,
          "BA reorder sequence arithmetic wraps cleanly at 4095 to 0");
    CHECK(mtba_push(&ba,2049,0x300,ready,8,&ready_count)==MTNET_E_STALE,
          "BA reorder rejects sequence values outside the forward half-range");
    mtdata_init(&dq,4);
    CHECK(mtdata_enqueue(&dq,0,10)==0&&mtdata_enqueue(&dq,6,60)==0&&
          mtdata_dequeue(&dq,&ac,&token)==0&&ac==3&&token==60&&
          mtdata_complete(&dq,ac)==0,
          "WMM scheduler prioritizes voice AC and tracks inflight completion");
    mtstats_clear(&stats);mtstats_tx(&stats,100,2);mtstats_rx(&stats,80);
    CHECK(stats.tx_packets==1&&stats.tx_bytes==100&&stats.tx_retries==2&&
          stats.rx_packets==1&&stats.rx_bytes==80,
          "network telemetry accumulates TX/RX packets, bytes and retries");
    CHECK(mt7922_network_init(&network,framework_slots,2,0xffffffffUL)==0 &&
          network.initialized==1UL && network.api.interface_event!=0 &&
          network.api.ethernet_to_wifi_qos!=0 && network.api.ndis_rx_release!=0 &&
          network.api.station_add!=0 && network.api.ba_push!=0 &&
          network.api.data_enqueue!=0 && network.api.regulatory_check!=0,
          "network framework initializes and publishes all staged subsystem APIs");
    CHECK(mtndis_close(&ndis)==0,"NDIS model close");
    /* R0.9.3.0 station data path framing */
    {
        static const MTNET_U8 sta[6]={0xE8,0x65,0x38,0x70,0x7A,0x6F}, ap[6]={0x4A,0xCA,0x71,0x2F,0x4E,0xDF};
        static const MTNET_U8 gw[6]={2,0x11,0x22,0x33,0x44,0x55};
        MTNET_U8 e[64], w[128], o[128]; MTNET_U32 n, fl;
        memset(e,0x5A,sizeof(e)); memcpy(e,gw,6); memcpy(e+6,sta,6); e[12]=0x81; e[13]=0x37;
        CHECK(mtpkt_eth_to_80211_sta(e,60,sta,ap,MTPKT_TXF_PROTECT,w,sizeof(w),&n)==0 && n==78 &&
              w[0]==0x08 && w[1]==0x41 && w[22]==0 && w[23]==0 && w[29]==0xF8 && w[30]==0x81,
              "R0.9.3.0 TX: Protected ToDS data, SN left to hardware, IPX uses bridge-tunnel SNAP");
        e[12]=0x00; e[13]=0x40;
        CHECK(mtpkt_eth_to_80211_sta(e,60,sta,ap,0,w,sizeof(w),&n)==MTNET_E_UNSUPPORTED,
              "R0.9.3.0 TX: 802.3 length field (no Ethertype) refused");
        memset(w,0,sizeof(w)); w[0]=0x88; w[1]=0x0A|0x80; memcpy(w+4,sta,6); memcpy(w+10,ap,6); memcpy(w+16,gw,6);
        w[24]=0; w[25]=0; w[26]=1;w[27]=2;w[28]=3;w[29]=4; /* QoS + HT control (Order) */
        w[30]=0xAA;w[31]=0xAA;w[32]=3;w[33]=0;w[34]=0;w[35]=0;w[36]=0x08;w[37]=0x00; w[38]=0x45;
        CHECK(mtpkt_rx_80211_to_eth(w,60,sta,ap,o,sizeof(o),&n,&fl)==0 && n==14+22 && o[14]==0x45 &&
              (fl&MTPKT_RXF_QOS) && (fl&MTPKT_RXF_RETRY),
              "R0.9.3.0 RX: QoS data with HT control and retry flag decapsulated");
        w[0]=0xC8;
        CHECK(mtpkt_rx_80211_to_eth(w,60,sta,ap,o,sizeof(o),&n,&fl)==MTPKT_E_NULL_DATA,
              "R0.9.3.0 RX: QoS Null frame refused as no-data");
        w[0]=0x08; w[1]=0x02; w[4]=0x01;
        w[24]=0xAA;w[25]=0xAA;w[26]=3;w[27]=0;w[28]=0;w[29]=0;w[30]=0x08;w[31]=0x06;
        CHECK(mtpkt_rx_80211_to_eth(w,60,sta,ap,o,sizeof(o),&n,&fl)==0 && (fl&MTPKT_RXF_GROUP) && o[0]==0x01,
              "R0.9.3.0 RX: multicast data accepted (group flag)");
        w[4]=0x02; w[10]^=1;
        CHECK(mtpkt_rx_80211_to_eth(w,60,sta,ap,o,sizeof(o),&n,&fl)==MTPKT_E_NOT_FOR_US,
              "R0.9.3.0 RX: frame from another BSSID refused");
        w[10]^=1; w[1]=0x01;
        CHECK(mtpkt_rx_80211_to_eth(w,60,sta,ap,o,sizeof(o),&n,&fl)==MTNET_E_UNSUPPORTED,
              "R0.9.3.0 RX: ToDS frame (not from the AP) refused");
    }
    {   /* R0.9.9.7: BlockAckReq / timeout / session end, QoS data TX */
        static MTBA_REORDER r7;MTNET_U32 rd[8],k=0,first=0;
        static MTNET_U8 e7[60],o7[128];MTNET_U32 n7=0;
        static const MTNET_U8 s7[6]={2,0,0,0,0,1},b7[6]={2,0,0,0,0,2};
        mtba_init(&r7,10,32);
        CHECK(mtba_push(&r7,12,0x12,rd,8,&k)==0&&k==0&&mtba_push(&r7,14,0x14,rd,8,&k)==0&&k==0&&
              mtba_held(&r7,&first)==2&&first==12,"R0.9.9.7 reorder: 12 and 14 held, lowest 12");
        CHECK(mtba_advance(&r7,13,rd,8,&k)==0&&k==1&&rd[0]==0x12&&r7.head_sequence==13&&mtba_held(&r7,0)==1,
              "R0.9.9.7 BAR SSN 13: 12 released, 14 still held");
        CHECK(mtba_advance(&r7,5,rd,8,&k)==0&&k==0&&r7.head_sequence==13,"R0.9.9.7 BAR behind the window: nothing");
        CHECK(mtba_push(&r7,15,0x15,rd,8,&k)==0&&k==0&&mtba_held(&r7,&first)==2&&first==14&&
              mtba_advance(&r7,first,rd,1,&k)==0&&k==1&&rd[0]==0x14&&mtba_held(&r7,0)==1,
              "R0.9.9.7 timeout release with a 1-slot queue stops early, nothing lost");
        CHECK(mtba_drain(&r7,rd,8,&k)==0&&k==1&&rd[0]==0x15&&mtba_held(&r7,0)==0,"R0.9.9.7 session end drains in order");
        memset(e7,0,sizeof(e7));memcpy(e7,b7,6);memcpy(e7+6,s7,6);e7[12]=8;e7[13]=0;
        CHECK(mtpkt_eth_to_80211_sta(e7,60,s7,b7,MTPKT_TXF_PROTECT|MTPKT_TXF_QOS|(0x123UL<<MTPKT_TXF_SN_SHIFT),
              o7,sizeof(o7),&n7)==0&&n7==80&&o7[0]==0x88&&o7[1]==0x41&&o7[24]==0&&o7[25]==0&&
              o7[22]==0x30&&o7[23]==0x12&&o7[26]==0xAA&&o7[32]==8,"R0.9.9.7 TX: QoS Data, TID 0, SN 0x123, SNAP at 26");
        CHECK(mtpkt_eth_to_80211_sta(e7,60,s7,b7,MTPKT_TXF_PROTECT,o7,sizeof(o7),&n7)==0&&n7==78&&o7[0]==0x08&&
              o7[22]==0&&o7[23]==0,"R0.9.9.7 TX default unchanged: Data, SN from hardware");
    }
    if(fails){printf("netstack tests: %d failures\n",fails);return 1;}
    printf("R0.9.1/R0.9.3.0 network contract tests: PASS\n");return 0;
}
