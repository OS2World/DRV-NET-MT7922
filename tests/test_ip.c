/* (c) Sigurd Fastenrath - 2026 */
/* R0.9.3.0 IPv4 test stack (DHCP/ARP/ICMP) against independent Python vectors. */
#include <stdio.h>
#include <string.h>
#include "mt7922_ip.h"
#include "ip_vectors.h"
static int fails, passes;
#define CHECK(x, n) do { if (x) { ++passes; printf("PASS: %s\n", n); } else { ++fails; printf("FAIL: %s\n", n); } } while (0)
int main(void)
{
    static const MT7922_FW_U8 mac[6] = {0xE8,0x65,0x38,0x70,0x7A,0x6F};
    static const MT7922_FW_U8 srv[6] = {0x4A,0xCA,0x71,0x2F,0x4E,0xDF};
    static const MT7922_FW_U8 rfc[20] = {0x45,0x00,0x00,0x73,0x00,0x00,0x40,0x00,0x40,0x11,
                                         0x00,0x00,0xc0,0xa8,0x00,0x01,0xc0,0xa8,0x00,0xc7};
    MT7922_FW_U8 f[1600], yi[4] = {192,168,43,17}, sid[4] = {192,168,43,1}, op, smac[6], sip[4], tip[4], type;
    MT7922_FW_U32 n, dlen;
    MT7922_FW_U16 ident, seq;
    const MT7922_FW_U8 *data;
    MT7922_DHCP_INFO info;
    char d[80];

    CHECK(mt7922_ip_checksum(rfc, 20, 0) == 0xB861U, "IPv4 header checksum = 0xB861 (RFC 1071 example)");
    CHECK(mt7922_dhcp_build(f, sizeof(f), mac, 0x12345678UL, MT7922_DHCP_DISCOVER, 0, 0, 0, 0, 0, &n) == 0 &&
          n == sizeof(kDiscover) && memcmp(f, kDiscover, n) == 0,
          "DHCPDISCOVER byte-identical to the Python reference (Ethernet/IP/UDP checksum, options)");
    CHECK(mt7922_ip_checksum(f + 14, 20, 0) == 0, "DISCOVER IP header checksum verifies");
    CHECK(mt7922_dhcp_parse(kAck, sizeof(kAck), 0x12345678UL, mac, &info) == 0 &&
          info.msg_type == MT7922_DHCP_ACK && memcmp(info.yiaddr, yi, 4) == 0 &&
          memcmp(info.server_id, sid, 4) == 0 && info.has_mask && info.mask[3] == 0 &&
          info.has_router && memcmp(info.router, sid, 4) == 0 && info.has_dns1 && info.has_dns2 &&
          info.dns2[0] == 8 && info.lease_seconds == 3600UL && memcmp(info.server_mac, srv, 6) == 0,
          "DHCPACK parsed: address, server, mask, router, 2 DNS, lease 3600 s, server MAC (pad option skipped)");
    CHECK(mt7922_dhcp_parse(kAck, sizeof(kAck), 0x12345679UL, mac, &info) == 1,
          "DHCP reply with a foreign xid is ignored");
    memcpy(f, kAck, sizeof(kAck)); f[14 + 10] ^= 0x01U;
    CHECK(mt7922_dhcp_parse(f, sizeof(kAck), 0x12345678UL, mac, &info) == 1,
          "corrupt IPv4 header checksum is rejected");
    CHECK(mt7922_dhcp_build(f, sizeof(f), mac, 1UL, MT7922_DHCP_REQUEST, yi, sid, 0, 0, 1, &n) == 0 &&
          f[14 + 20 + 8 + 10] == 0x80U && mt7922_ip_checksum(f + 14, 20, 0) == 0,
          "DHCPREQUEST with broadcast flag and valid header checksum");
    {   /* option 50/54 present in REQUEST */
        MT7922_FW_U32 i; int o50 = 0, o54 = 0;
        for (i = 14 + 20 + 8 + 240; i + 6 < n; ++i) {
            if (f[i] == 50 && f[i + 1] == 4 && memcmp(f + i + 2, yi, 4) == 0) o50 = 1;
            if (f[i] == 54 && f[i + 1] == 4 && memcmp(f + i + 2, sid, 4) == 0) o54 = 1;
        }
        CHECK(o50 && o54, "DHCPREQUEST carries requested IP (50) and server id (54)");
    }
    CHECK(mt7922_dhcp_build(f, sizeof(f), mac, 2UL, MT7922_DHCP_RELEASE, 0, sid, yi, srv, 0, &n) == 0 &&
          memcmp(f, srv, 6) == 0 && memcmp(f + 14 + 12, yi, 4) == 0 && memcmp(f + 14 + 16, sid, 4) == 0,
          "DHCPRELEASE is unicast from the leased address to the server");
    CHECK(mt7922_dhcp_build(f, sizeof(f), mac, 1UL, MT7922_DHCP_REQUEST, 0, 0, 0, 0, 0, &n) == -1,
          "DHCPREQUEST without address/server is refused");
    CHECK(mt7922_arp_parse(kArpReq, sizeof(kArpReq), &op, smac, sip, tip) == 0 && op == MT7922_ARP_REQUEST &&
          memcmp(smac, srv, 6) == 0 && memcmp(sip, sid, 4) == 0 && memcmp(tip, yi, 4) == 0,
          "ARP request (who has 192.168.43.17) parsed");
    CHECK(mt7922_arp_build(f, sizeof(f), MT7922_ARP_REPLY, mac, yi, smac, sip, &n) == 0 && n == 60UL &&
          memcmp(f, srv, 6) == 0 && f[21] == 2U && memcmp(f + 14 + 8, mac, 6) == 0 &&
          memcmp(f + 14 + 18, srv, 6) == 0 && memcmp(f + 14 + 24, sid, 4) == 0,
          "ARP reply addressed to the requester, padded to 60 bytes");
    CHECK(mt7922_icmp_echo_parse(kEchoReply, sizeof(kEchoReply), yi, &type, sip, &ident, &seq, &data, &dlen) == 0 &&
          type == MT7922_ICMP_ECHO_REPLY && ident == 0x4F32U && seq == 1U && dlen == 32UL &&
          memcmp(data, "ArcaOS MT7922 R0.9.3.0 Ping-Test", 32) == 0 && memcmp(sip, sid, 4) == 0,
          "ICMP echo reply (Python reference) parsed with checksum");
    CHECK(mt7922_icmp_echo_build(f, sizeof(f), MT7922_ICMP_ECHO_REQUEST, mac, srv, yi, sid, 0x4F32U, 1U,
                                 (const MT7922_FW_U8 *)"ArcaOS MT7922 R0.9.3.0 Ping-Test", 32UL, 0x1001U, &n) == 0 &&
          n == 74UL && f[34] == 8U && mt7922_ip_checksum(f + 34, 40, 0) == 0 &&
          mt7922_ip_checksum(f + 14, 20, 0) == 0,
          "ICMP echo request: 74 bytes, ICMP and IP checksums verify");
    memcpy(f, kEchoReply, sizeof(kEchoReply)); f[sizeof(kEchoReply) - 1] ^= 0x10U;
    CHECK(mt7922_icmp_echo_parse(f, sizeof(kEchoReply), yi, &type, sip, &ident, &seq, &data, &dlen) == -2,
          "ICMP payload corruption detected by checksum");
    mt7922_ip_describe(kAck, sizeof(kAck), d, sizeof(d));
    CHECK(strcmp(d, "IPv4 von 192.168.43.1 UDP 67->68") == 0, "frame description for the log");
    mt7922_ip_describe(kArpReq, sizeof(kArpReq), d, sizeof(d));
    CHECK(strcmp(d, "ARP-Anfrage") == 0, "ARP description");
    printf("test_ip: %d PASS, %d FAIL\n", passes, fails);
    return fails ? 1 : 0;
}
