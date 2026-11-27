/* SPDX-License-Identifier: BSD-2-Clause */
/* (c) Sigurd Fastenrath - 2026 */
/* R0.9.3.0 minimal IPv4 test stack for MT7922FWLOAD /DHCP: builds and parses
 * Ethernet II frames for DHCP (RFC 2131/2132), ARP (RFC 826) and ICMP echo
 * (RFC 792). It only proves the encrypted data path on the G14; the real
 * IP stack is OS/2 TCP/IP over NDIS (R0.9.4.0). */
#ifndef MT7922_IP_H
#define MT7922_IP_H
#include "mt7922_fw.h"

#define MT7922_IP_ETH_MAX          1514UL
#define MT7922_DHCP_DISCOVER       1U
#define MT7922_DHCP_OFFER          2U
#define MT7922_DHCP_REQUEST        3U
#define MT7922_DHCP_ACK            5U
#define MT7922_DHCP_NAK            6U
#define MT7922_DHCP_RELEASE        7U

typedef struct _MT7922_DHCP_INFO {
    MT7922_FW_U8  msg_type;
    MT7922_FW_U8  yiaddr[4];
    MT7922_FW_U8  server_id[4];
    MT7922_FW_U8  mask[4];
    MT7922_FW_U8  router[4];
    MT7922_FW_U8  dns1[4];
    MT7922_FW_U8  dns2[4];
    MT7922_FW_U32 lease_seconds;
    MT7922_FW_U8  server_mac[6];
    int has_mask, has_router, has_dns1, has_dns2;
} MT7922_DHCP_INFO;

MT7922_FW_U16 mt7922_ip_checksum(const MT7922_FW_U8 *data, MT7922_FW_U32 length,
                                 MT7922_FW_U32 initial);
/* DHCP client message as a complete Ethernet frame. DISCOVER/REQUEST are
 * broadcast from 0.0.0.0; RELEASE is unicast from ciaddr to the server.
 * broadcast_flag requests broadcast replies (bootp flags 0x8000). */
int mt7922_dhcp_build(MT7922_FW_U8 *frame, MT7922_FW_U32 capacity,
                      const MT7922_FW_U8 mac[6], MT7922_FW_U32 xid,
                      MT7922_FW_U8 msg_type, const MT7922_FW_U8 requested_ip[4],
                      const MT7922_FW_U8 server_id[4], const MT7922_FW_U8 ciaddr[4],
                      const MT7922_FW_U8 server_mac[6], int broadcast_flag,
                      MT7922_FW_U32 *frame_length);
/* 0 = DHCP reply for xid/mac parsed, 1 = not a matching DHCP reply, <0 malformed */
int mt7922_dhcp_parse(const MT7922_FW_U8 *frame, MT7922_FW_U32 length,
                      MT7922_FW_U32 xid, const MT7922_FW_U8 mac[6],
                      MT7922_DHCP_INFO *info);
#define MT7922_ARP_REQUEST 1U
#define MT7922_ARP_REPLY   2U
int mt7922_arp_build(MT7922_FW_U8 *frame, MT7922_FW_U32 capacity, MT7922_FW_U8 op,
                     const MT7922_FW_U8 smac[6], const MT7922_FW_U8 sip[4],
                     const MT7922_FW_U8 tmac[6], const MT7922_FW_U8 tip[4],
                     MT7922_FW_U32 *frame_length);
/* 0 = ARP parsed (op, sender, target), 1 = not ARP */
int mt7922_arp_parse(const MT7922_FW_U8 *frame, MT7922_FW_U32 length, MT7922_FW_U8 *op,
                     MT7922_FW_U8 smac[6], MT7922_FW_U8 sip[4], MT7922_FW_U8 tip[4]);
#define MT7922_ICMP_ECHO_REPLY   0U
#define MT7922_ICMP_ECHO_REQUEST 8U
int mt7922_icmp_echo_build(MT7922_FW_U8 *frame, MT7922_FW_U32 capacity, MT7922_FW_U8 type,
                           const MT7922_FW_U8 smac[6], const MT7922_FW_U8 dmac[6],
                           const MT7922_FW_U8 sip[4], const MT7922_FW_U8 dip[4],
                           MT7922_FW_U16 ident, MT7922_FW_U16 seq,
                           const MT7922_FW_U8 *data, MT7922_FW_U32 data_length,
                           MT7922_FW_U16 ip_id, MT7922_FW_U32 *frame_length);
/* 0 = ICMP echo (request or reply) to dip parsed; checksums verified.
 * data/data_length point into frame. 1 = other frame, <0 = bad checksum. */
int mt7922_icmp_echo_parse(const MT7922_FW_U8 *frame, MT7922_FW_U32 length,
                           const MT7922_FW_U8 dip[4], MT7922_FW_U8 *type,
                           MT7922_FW_U8 sip[4], MT7922_FW_U16 *ident, MT7922_FW_U16 *seq,
                           const MT7922_FW_U8 **data, MT7922_FW_U32 *data_length);
/* Short German description of an Ethernet frame for the log ("ARP", "IPv4 UDP 67->68", ...) */
void mt7922_ip_describe(const MT7922_FW_U8 *frame, MT7922_FW_U32 length,
                        char *out, MT7922_FW_U32 capacity);
#endif
