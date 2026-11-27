/* SPDX-License-Identifier: BSD-2-Clause */
/* (c) Sigurd Fastenrath - 2026 */
/* R0.9.5.0/R0.9.5.1: GenMAC-compatible OID layer for the Wireless LAN Monitor (XWLAN,
 * genmac.dim) and wpa_supplicant. Own implementation from the public NDIS
 * 802.11 OID definitions and interface facts (docs/XWLAN_PLAN_DE.md).
 * Portable C89, no OS/2 dependency: MT7922.c fills MTXW_STATE and calls
 * mtxw_request() for every IOCTL category 0x99 request. */
#ifndef MT7922_XWLAN_H
#define MT7922_XWLAN_H

#include "mt7922_rx_parse.h"

typedef unsigned long MTXW_U32;
typedef unsigned char MTXW_U8;

#define MTXW_IOCTL_CATEGORY            0x99U
#define MTXW_IOCTL_GET                 0x40U
#define MTXW_IOCTL_SET                 0x41U

/* NDIS status values (parameter block word 3, also word 1 on return) */
#define MTXW_ST_SUCCESS                0x00000000UL
#define MTXW_ST_FAILURE                0xC0000001UL
#define MTXW_ST_NOT_SUPPORTED          0xC00000BBUL
#define MTXW_ST_ADAPTER_NOT_READY      0xC0010011UL
#define MTXW_ST_BUFFER_TOO_SHORT       0xC0010016UL
#define MTXW_ST_INVALID_LENGTH         0xC0010014UL
#define MTXW_ST_INVALID_DATA           0xC0010015UL

/* private wrapper OIDs */
#define MTXW_OID_LANNUMBER             0xFFFFFF00UL
#define MTXW_OID_ISWIRELESS            0xFFFFFF01UL
#define MTXW_OID_LINKSTATUS            0xFFFFFF02UL
#define MTXW_OID_STATUSCHANGE          0xFFFFFF03UL
#define MTXW_OID_NIFNAME               0xFFFFFF08UL
#define MTXW_OID_GENMAC_VERSION        0xFFFFFF09UL
#define MTXW_OID_8021X_STATE           0xFFFFFF0BUL
#define MTXW_OID_8021X_READY           0xFFFFFF0CUL
#define MTXW_OID_8021X_RX              0xFFFFFF0DUL
#define MTXW_OID_8021X_TX              0xFFFFFF0EUL

/* general and 802.3 OIDs */
#define MTXW_OID_GEN_HARDWARE_STATUS   0x00010102UL
#define MTXW_OID_GEN_MEDIA_SUPPORTED   0x00010103UL
#define MTXW_OID_GEN_MEDIA_IN_USE      0x00010104UL
#define MTXW_OID_GEN_MAXIMUM_FRAME_SIZE 0x00010106UL
#define MTXW_OID_GEN_LINK_SPEED        0x00010107UL
#define MTXW_OID_GEN_VENDOR_ID         0x0001010CUL
#define MTXW_OID_GEN_VENDOR_DESCRIPTION 0x0001010DUL
#define MTXW_OID_GEN_CURRENT_PACKET_FILTER 0x0001010EUL
#define MTXW_OID_GEN_DRIVER_VERSION    0x00010110UL
#define MTXW_OID_GEN_MEDIA_CONNECT_STATUS 0x00010114UL
#define MTXW_OID_802_3_PERMANENT_ADDRESS 0x01010101UL
#define MTXW_OID_802_3_CURRENT_ADDRESS 0x01010102UL
#define MTXW_OID_802_3_MULTICAST_LIST  0x01010103UL

/* 802.11 OIDs */
#define MTXW_OID_BSSID                 0x0D010101UL
#define MTXW_OID_SSID                  0x0D010102UL
#define MTXW_OID_INFRASTRUCTURE_MODE   0x0D010108UL
#define MTXW_OID_DISASSOCIATE          0x0D010115UL
#define MTXW_OID_AUTHENTICATION_MODE   0x0D010118UL
#define MTXW_OID_PRIVACY_FILTER        0x0D010119UL
#define MTXW_OID_BSSID_LIST_SCAN       0x0D01011AUL
#define MTXW_OID_ENCRYPTION_STATUS     0x0D01011BUL
#define MTXW_OID_ADD_KEY               0x0D01011DUL
#define MTXW_OID_REMOVE_KEY            0x0D01011EUL
#define MTXW_OID_ASSOCIATION_INFORMATION 0x0D01011FUL
#define MTXW_OID_RELOAD_DEFAULTS       0x0D01011CUL
#define MTXW_OID_CAPABILITY            0x0D010122UL
#define MTXW_OID_ADD_WEP               0x0D010113UL
#define MTXW_OID_REMOVE_WEP            0x0D010114UL
#define MTXW_OID_SUPPORTED_RATES       0x0D01020EUL
#define MTXW_OID_PMKID                 0x0D010123UL
#define MTXW_OID_NETWORK_TYPE_IN_USE   0x0D010204UL
#define MTXW_OID_RSSI                  0x0D010206UL
#define MTXW_OID_CONFIGURATION         0x0D010211UL
#define MTXW_OID_POWER_MODE            0x0D010216UL
#define MTXW_OID_BSSID_LIST            0x0D010217UL

/* NDIS 802.11 enumerations used here */
#define MTXW_AUTH_OPEN                 0UL
#define MTXW_AUTH_AUTOSWITCH           2UL
#define MTXW_AUTH_WPA2PSK              7UL
#define MTXW_ENC_DISABLED              1UL     /* Encryption1... naming per NDIS: 1 = disabled */
#define MTXW_ENC_AES_ENABLED           6UL
#define MTXW_ENC_AES_KEY_ABSENT        7UL

#define MTXW_GENMAC_VERSION_VALUE      0x00020000UL   /* >= 2.00: monitor offers WPA */
#define MTXW_GENMAC_VERSION_SHORT      0x0200U        /* R0.9.5.6: same version as 16-bit major.minor */
#define MTXW_BSS_ITEM_FIXED            116UL         /* NDIS_WLAN_BSSID_EX up to IEs */
#define MTXW_ASSOC_INFO_FIXED          40UL          /* NDIS_802_11_ASSOCIATION_INFORMATION */
#define MTXW_ASSOC_IE_MAX              64UL
#define MTXW_RSN_STRIDE                48UL          /* per BSS: [length][up to 47 bytes RSN IE] */
#define MTXW_KEY_PAIRWISE              0x40000000UL  /* NDIS_802_11_KEY KeyIndex bit 30 */
#define MTXW_TRACE_ENTRIES             16UL

#define MTXW_OID_TABLE                 32UL
typedef struct MTXW_OIDSTAT {    /* R0.9.5.2: every OID the monitor used */
    MTXW_U32 oid;
    MTXW_U32 gets, sets;
    MTXW_U32 last_status;
} MTXW_OIDSTAT;
typedef struct MTXW_TRACE {
    MTXW_U32 oid;
    MTXW_U32 info;       /* bit31 SET, bits 0..15 request length, bits 16..23 low byte of status */
} MTXW_TRACE;

/* driver snapshot + persistent settings (owned by MT7922.c, static storage) */
typedef struct MTXW_STATE {
    /* snapshot filled by the driver before each request */
    MTXW_U32 hw_ready;          /* firmware running and MAC initialised (XWLANINIT) */
    MTXW_U32 link_up;           /* associated with keys installed */
    MTXW_U32 lan_number;        /* position in [TCPIP_NIF] Bindings, 0xFFFFFFFF = unknown */
    MTXW_U32 channel;           /* current channel when linked */
    MTXW_U32 tx_rate_100bps;    /* link speed in units of 100 bit/s */
    long rssi_dbm;              /* current RSSI when linked */
    MTXW_U8 mac[6];
    MTXW_U8 mac_valid;
    MTXW_U8 bssid[6];
    MTXW_U8 ssid[32];
    MTXW_U32 ssid_length;
    MTXW_U32 eapol_waiting;
    const MT7922_RX_BEACON_INFO *bss;   /* scan table */
    MTXW_U32 bss_count;
    const MTXW_U8 *rsn_ies;     /* R0.9.5.1: real RSN IE per table entry (MTXW_RSN_STRIDE), may be 0 */
    MTXW_U32 associated;        /* R0.9.5.1: authenticated + associated (keys may still be missing) */
    MTXW_U32 aid;
    MTXW_U8 assoc_ie[MTXW_ASSOC_IE_MAX];  /* IEs of our Association Request (SSID + RSN) */
    MTXW_U32 assoc_ie_length;
    /* settings remembered from SET requests */
    MTXW_U32 infrastructure;    /* 1 = infrastructure */
    MTXW_U32 auth_mode;
    MTXW_U32 encryption;
    MTXW_U32 power_mode;
    MTXW_U32 privacy_filter;
    MTXW_U32 packet_filter;
    MTXW_U32 eapol_enabled;
    MTXW_U8 want_bssid[6];
    MTXW_U8 want_ssid[32];
    MTXW_U32 want_ssid_length;
    MTXW_U32 want_ssid_requests;
    /* statistics */
    MTXW_U32 gets, sets, unsupported, scans, scan_errors, last_scan_rc;
    MTXW_U32 joins, join_errors, last_join_rc, leaves;
    MTXW_U32 eapol_rx, eapol_tx, eapol_errors, keys_set, key_errors;
    MTXW_U32 last_oid, last_unsupported_oid;
    MTXW_U32 trace_next;
    MTXW_TRACE trace[MTXW_TRACE_ENTRIES];
    MTXW_U32 oid_count;
    MTXW_OIDSTAT oids[MTXW_OID_TABLE];
    /* R0.9.5.6: refused requests (status other than SUCCESS and ADAPTER_NOT_READY) */
    MTXW_U32 fail_count;
    MTXW_U32 fail_oid;
    MTXW_U32 fail_info;         /* bit31 SET, bits 0..15 request length, bits 16..23 low byte of status */
    MTXW_U32 version_short;     /* GENMAC_VERSION answered with 2 bytes (0x0200) */
    MTXW_U32 ssid_raw;          /* last SET SSID: SsidLength field (bits 0..15), request length (bits 16..31) */
    MTXW_U32 ssid_flags;        /* bit0 trailing NULs removed, bit1 treated as disconnect */
} MTXW_STATE;

/* hooks into the driver (may be 0 in host tests) */
typedef struct MTXW_HOOKS {
    int (*scan)(void);                                      /* 0 = done, <0 error */
    MTXW_U32 (*eapol_get)(MTXW_U8 *out, MTXW_U32 cap);     /* Ethernet frame length, 0 = none */
    /* R0.9.5.1: connection control (0 = not available, e.g. while a scan runs) */
    int (*join)(const MTXW_U8 *ssid, MTXW_U32 ssidLength, const MTXW_U8 *bssid);
    int (*leave)(void);
    int (*eapol_send)(const MTXW_U8 *eth, MTXW_U32 length); /* Ethernet frame, type 888E */
    int (*add_key)(int pairwise, MTXW_U32 index, const MTXW_U8 *key, MTXW_U32 keyLength);
} MTXW_HOOKS;

void mtxw_init(MTXW_STATE *st);

/* One GenMAC request. isSet: function 0x41. data/len: caller buffer.
 * Returns the NDIS status; *bytes = bytes written (GET) or needed (too short). */
MTXW_U32 mtxw_request(MTXW_STATE *st, const MTXW_HOOKS *hooks, int isSet,
                      MTXW_U32 oid, MTXW_U8 *data, MTXW_U32 len, MTXW_U32 *bytes);

/* NDIS_802_11_BSSID_LIST_EX serializer (exposed for tests) */
/* R0.9.5.1: copy the RSN IE (id 48) from beacon/probe-response IEs into
 * out[0] = length, out[1..] = IE (header included); returns the IE length or 0. */
MTXW_U32 mtxw_extract_rsn(const MTXW_U8 *ies, MTXW_U32 length, MTXW_U8 *out, MTXW_U32 stride);
MTXW_U32 mtxw_bss_list_rsn(const MT7922_RX_BEACON_INFO *bss, const MTXW_U8 *rsn, MTXW_U32 count,
                           MTXW_U8 *out, MTXW_U32 cap, MTXW_U32 *bytes);
MTXW_U32 mtxw_bss_list(const MT7922_RX_BEACON_INFO *bss, MTXW_U32 count,
                       MTXW_U8 *out, MTXW_U32 cap, MTXW_U32 *bytes);

/* channel number -> centre frequency in kHz (NDIS DSConfig) */
MTXW_U32 mtxw_channel_khz(MTXW_U32 channel);

#endif
