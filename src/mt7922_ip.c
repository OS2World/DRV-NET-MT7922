/* SPDX-License-Identifier: BSD-2-Clause */
/* (c) Sigurd Fastenrath - 2026 */
/* R0.9.3.0 minimal IPv4 test stack (DHCP, ARP, ICMP echo) for MT7922FWLOAD.
 * Pure C89, bounded, no allocation. Frame layout: Ethernet II (14) + IPv4
 * (20, no options on transmit) + UDP/ICMP. */
#include "mt7922_ip.h"

static void put16(MT7922_FW_U8 *p, MT7922_FW_U32 v) { p[0] = (MT7922_FW_U8)(v >> 8); p[1] = (MT7922_FW_U8)v; }
static MT7922_FW_U32 get16(const MT7922_FW_U8 *p) { return ((MT7922_FW_U32)p[0] << 8) | p[1]; }
static void cpy(MT7922_FW_U8 *d, const MT7922_FW_U8 *s, MT7922_FW_U32 n) { while (n--) *d++ = *s++; }
static void zero(MT7922_FW_U8 *d, MT7922_FW_U32 n) { while (n--) *d++ = 0U; }
static int eq(const MT7922_FW_U8 *a, const MT7922_FW_U8 *b, MT7922_FW_U32 n)
{
    while (n--) if (*a++ != *b++) return 0;
    return 1;
}

static const MT7922_FW_U8 kBcastMac[6] = {0xFF,0xFF,0xFF,0xFF,0xFF,0xFF};
static const MT7922_FW_U8 kZeroIp[4] = {0,0,0,0};
static const MT7922_FW_U8 kBcastIp[4] = {255,255,255,255};

MT7922_FW_U16 mt7922_ip_checksum(const MT7922_FW_U8 *d, MT7922_FW_U32 n, MT7922_FW_U32 sum)
{
    MT7922_FW_U32 i;
    for (i = 0UL; i + 1UL < n; i += 2UL) sum += ((MT7922_FW_U32)d[i] << 8) | d[i + 1UL];
    if (n & 1UL) sum += (MT7922_FW_U32)d[n - 1UL] << 8;
    while (sum >> 16) sum = (sum & 0xFFFFUL) + (sum >> 16);
    return (MT7922_FW_U16)(~sum & 0xFFFFUL);
}

static void eth_hdr(MT7922_FW_U8 *f, const MT7922_FW_U8 dst[6], const MT7922_FW_U8 src[6],
                    MT7922_FW_U32 type)
{
    cpy(f, dst, 6UL); cpy(f + 6, src, 6UL); put16(f + 12, type);
}

static void ip_hdr(MT7922_FW_U8 *ip, MT7922_FW_U32 total, MT7922_FW_U32 id, MT7922_FW_U8 proto,
                   const MT7922_FW_U8 src[4], const MT7922_FW_U8 dst[4])
{
    ip[0] = 0x45U; ip[1] = 0U; put16(ip + 2, total); put16(ip + 4, id);
    ip[6] = 0U; ip[7] = 0U; ip[8] = 64U; ip[9] = proto; ip[10] = 0U; ip[11] = 0U;
    cpy(ip + 12, src, 4UL); cpy(ip + 16, dst, 4UL);
    put16(ip + 10, mt7922_ip_checksum(ip, 20UL, 0UL));
}

/* UDP checksum over the pseudo header. */
static MT7922_FW_U16 udp_sum(const MT7922_FW_U8 *ip, const MT7922_FW_U8 *udp, MT7922_FW_U32 len)
{
    MT7922_FW_U32 s = 0UL;
    s += get16(ip + 12) + get16(ip + 14) + get16(ip + 16) + get16(ip + 18);
    s += 17UL + len;
    return mt7922_ip_checksum(udp, len, s);
}

int mt7922_dhcp_build(MT7922_FW_U8 *f, MT7922_FW_U32 cap, const MT7922_FW_U8 mac[6],
                      MT7922_FW_U32 xid, MT7922_FW_U8 type, const MT7922_FW_U8 req_ip[4],
                      const MT7922_FW_U8 server_id[4], const MT7922_FW_U8 ciaddr[4],
                      const MT7922_FW_U8 server_mac[6], int bflag, MT7922_FW_U32 *flen)
{
    static const MT7922_FW_U8 params[8] = {1, 3, 6, 15, 28, 51, 58, 59};
    static const char host[] = "ArcaOS-MT7922";
    MT7922_FW_U8 *ip, *udp, *b, *o;
    MT7922_FW_U32 n, i, blen, udplen;
    MT7922_FW_U16 c;
    if (!f || !mac || !flen || cap < 14UL + 20UL + 8UL + 300UL) return -1;
    if (type != MT7922_DHCP_DISCOVER && type != MT7922_DHCP_REQUEST && type != MT7922_DHCP_RELEASE)
        return -1;
    if (type == MT7922_DHCP_RELEASE && (!ciaddr || !server_id || !server_mac)) return -1;
    if (type == MT7922_DHCP_REQUEST && (!req_ip || !server_id)) return -1;
    zero(f, 14UL + 20UL + 8UL + 300UL);
    ip = f + 14; udp = ip + 20; b = udp + 8;
    /* BOOTP fixed part (236 bytes) */
    b[0] = 1U; b[1] = 1U; b[2] = 6U; b[3] = 0U;
    b[4] = (MT7922_FW_U8)(xid >> 24); b[5] = (MT7922_FW_U8)(xid >> 16);
    b[6] = (MT7922_FW_U8)(xid >> 8); b[7] = (MT7922_FW_U8)xid;
    if (bflag && type != MT7922_DHCP_RELEASE) b[10] = 0x80U;
    if (type == MT7922_DHCP_RELEASE) cpy(b + 12, ciaddr, 4UL);
    cpy(b + 28, mac, 6UL);
    b[236] = 99U; b[237] = 130U; b[238] = 83U; b[239] = 99U;   /* magic cookie */
    o = b + 240;
    *o++ = 53U; *o++ = 1U; *o++ = type;
    *o++ = 61U; *o++ = 7U; *o++ = 1U; cpy(o, mac, 6UL); o += 6;
    if (type == MT7922_DHCP_REQUEST) {
        *o++ = 50U; *o++ = 4U; cpy(o, req_ip, 4UL); o += 4;
    }
    if (type == MT7922_DHCP_REQUEST || type == MT7922_DHCP_RELEASE) {
        *o++ = 54U; *o++ = 4U; cpy(o, server_id, 4UL); o += 4;
    }
    if (type != MT7922_DHCP_RELEASE) {
        *o++ = 57U; *o++ = 2U; *o++ = 0x05U; *o++ = 0xDCU;    /* max message 1500 */
        *o++ = 12U; *o++ = (MT7922_FW_U8)(sizeof(host) - 1U);
        for (i = 0UL; i < sizeof(host) - 1U; ++i) *o++ = (MT7922_FW_U8)host[i];
        *o++ = 55U; *o++ = 8U; cpy(o, params, 8UL); o += 8;
    }
    *o++ = 255U;
    blen = (MT7922_FW_U32)(o - b);
    if (blen < 300UL) blen = 300UL;                           /* BOOTP minimum */
    udplen = 8UL + blen;
    n = 14UL + 20UL + udplen;
    if (n > cap) return -1;
    if (type == MT7922_DHCP_RELEASE) {
        eth_hdr(f, server_mac, mac, 0x0800UL);
        ip_hdr(ip, 20UL + udplen, xid & 0xFFFFUL, 17U, ciaddr, server_id);
    } else {
        eth_hdr(f, kBcastMac, mac, 0x0800UL);
        ip_hdr(ip, 20UL + udplen, xid & 0xFFFFUL, 17U, kZeroIp, kBcastIp);
    }
    put16(udp, 68UL); put16(udp + 2, 67UL); put16(udp + 4, udplen); put16(udp + 6, 0UL);
    c = udp_sum(ip, udp, udplen);
    put16(udp + 6, c ? c : 0xFFFFUL);
    *flen = n;
    return 0;
}

/* Returns pointer to the IPv4 header or 0; checks version, header checksum, lengths. */
static const MT7922_FW_U8 *ipv4(const MT7922_FW_U8 *f, MT7922_FW_U32 n, MT7922_FW_U32 *ihl,
                                MT7922_FW_U32 *total)
{
    const MT7922_FW_U8 *ip;
    if (n < 34UL || get16(f + 12) != 0x0800UL) return 0;
    ip = f + 14;
    if ((ip[0] >> 4) != 4U) return 0;
    *ihl = (MT7922_FW_U32)(ip[0] & 0x0FU) * 4UL;
    *total = get16(ip + 2);
    if (*ihl < 20UL || *total < *ihl || 14UL + *total > n) return 0;
    if ((get16(ip + 6) & 0x3FFFUL) != 0UL) return 0;           /* fragments not handled */
    if (mt7922_ip_checksum(ip, *ihl, 0UL) != 0U) return 0;
    return ip;
}

int mt7922_dhcp_parse(const MT7922_FW_U8 *f, MT7922_FW_U32 n, MT7922_FW_U32 xid,
                      const MT7922_FW_U8 mac[6], MT7922_DHCP_INFO *info)
{
    const MT7922_FW_U8 *ip, *udp, *b, *o, *end;
    MT7922_FW_U32 ihl, total, udplen;
    if (!f || !mac || !info) return -1;
    ip = ipv4(f, n, &ihl, &total);
    if (!ip || ip[9] != 17U) return 1;
    udp = ip + ihl;
    if (total < ihl + 8UL) return 1;
    udplen = get16(udp + 4);
    if (get16(udp) != 67UL || get16(udp + 2) != 68UL) return 1;
    if (udplen < 8UL + 240UL || udplen > total - ihl) return -2;
    b = udp + 8;
    if (b[0] != 2U) return 1;
    if (((MT7922_FW_U32)b[4] << 24 | (MT7922_FW_U32)b[5] << 16 | (MT7922_FW_U32)b[6] << 8 | b[7]) != xid)
        return 1;
    if (!eq(b + 28, mac, 6UL)) return 1;
    if (b[236] != 99U || b[237] != 130U || b[238] != 83U || b[239] != 99U) return -3;
    zero((MT7922_FW_U8 *)info, sizeof(*info));
    cpy(info->yiaddr, b + 16, 4UL);
    cpy(info->server_mac, f + 6, 6UL);
    o = b + 240; end = udp + udplen;
    while (o < end && *o != 255U) {
        MT7922_FW_U8 code = o[0], len;
        if (code == 0U) { ++o; continue; }
        if (o + 2 > end) return -4;
        len = o[1];
        if (o + 2 + len > end) return -4;
        if (code == 53U && len >= 1U) info->msg_type = o[2];
        else if (code == 54U && len >= 4U) cpy(info->server_id, o + 2, 4UL);
        else if (code == 1U && len >= 4U) { cpy(info->mask, o + 2, 4UL); info->has_mask = 1; }
        else if (code == 3U && len >= 4U) { cpy(info->router, o + 2, 4UL); info->has_router = 1; }
        else if (code == 6U && len >= 4U) {
            cpy(info->dns1, o + 2, 4UL); info->has_dns1 = 1;
            if (len >= 8U) { cpy(info->dns2, o + 6, 4UL); info->has_dns2 = 1; }
        } else if (code == 51U && len >= 4U)
            info->lease_seconds = (MT7922_FW_U32)o[2] << 24 | (MT7922_FW_U32)o[3] << 16 |
                                  (MT7922_FW_U32)o[4] << 8 | o[5];
        o += 2 + len;
    }
    return info->msg_type ? 0 : -5;
}

int mt7922_arp_build(MT7922_FW_U8 *f, MT7922_FW_U32 cap, MT7922_FW_U8 op,
                     const MT7922_FW_U8 smac[6], const MT7922_FW_U8 sip[4],
                     const MT7922_FW_U8 tmac[6], const MT7922_FW_U8 tip[4], MT7922_FW_U32 *flen)
{
    static const MT7922_FW_U8 zmac[6] = {0,0,0,0,0,0};
    MT7922_FW_U8 *a;
    if (!f || !smac || !sip || !tip || !flen || cap < 60UL) return -1;
    if (op != MT7922_ARP_REQUEST && op != MT7922_ARP_REPLY) return -1;
    if (op == MT7922_ARP_REPLY && !tmac) return -1;
    zero(f, 60UL);
    eth_hdr(f, op == MT7922_ARP_REQUEST ? kBcastMac : tmac, smac, 0x0806UL);
    a = f + 14;
    put16(a, 1UL); put16(a + 2, 0x0800UL); a[4] = 6U; a[5] = 4U; put16(a + 6, op);
    cpy(a + 8, smac, 6UL); cpy(a + 14, sip, 4UL);
    cpy(a + 18, op == MT7922_ARP_REQUEST ? zmac : tmac, 6UL); cpy(a + 24, tip, 4UL);
    *flen = 60UL;                                             /* padded minimum frame */
    return 0;
}

int mt7922_arp_parse(const MT7922_FW_U8 *f, MT7922_FW_U32 n, MT7922_FW_U8 *op,
                     MT7922_FW_U8 smac[6], MT7922_FW_U8 sip[4], MT7922_FW_U8 tip[4])
{
    const MT7922_FW_U8 *a;
    if (!f || !op || !smac || !sip || !tip) return -1;
    if (n < 42UL || get16(f + 12) != 0x0806UL) return 1;
    a = f + 14;
    if (get16(a) != 1UL || get16(a + 2) != 0x0800UL || a[4] != 6U || a[5] != 4U) return 1;
    *op = (MT7922_FW_U8)get16(a + 6);
    cpy(smac, a + 8, 6UL); cpy(sip, a + 14, 4UL); cpy(tip, a + 24, 4UL);
    return 0;
}

int mt7922_icmp_echo_build(MT7922_FW_U8 *f, MT7922_FW_U32 cap, MT7922_FW_U8 type,
                           const MT7922_FW_U8 smac[6], const MT7922_FW_U8 dmac[6],
                           const MT7922_FW_U8 sip[4], const MT7922_FW_U8 dip[4],
                           MT7922_FW_U16 ident, MT7922_FW_U16 seq,
                           const MT7922_FW_U8 *data, MT7922_FW_U32 dlen,
                           MT7922_FW_U16 ip_id, MT7922_FW_U32 *flen)
{
    MT7922_FW_U8 *ip, *ic;
    MT7922_FW_U32 n, i;
    if (!f || !smac || !dmac || !sip || !dip || !flen || (dlen && !data)) return -1;
    if (type != MT7922_ICMP_ECHO_REQUEST && type != MT7922_ICMP_ECHO_REPLY) return -1;
    n = 14UL + 20UL + 8UL + dlen;
    if (n > cap || n > MT7922_IP_ETH_MAX) return -1;
    eth_hdr(f, dmac, smac, 0x0800UL);
    ip = f + 14; ic = ip + 20;
    ip_hdr(ip, 20UL + 8UL + dlen, ip_id, 1U, sip, dip);
    ic[0] = type; ic[1] = 0U; ic[2] = 0U; ic[3] = 0U;
    put16(ic + 4, ident); put16(ic + 6, seq);
    for (i = 0UL; i < dlen; ++i) ic[8 + i] = data[i];
    put16(ic + 2, mt7922_ip_checksum(ic, 8UL + dlen, 0UL));
    if (n < 60UL) { zero(f + n, 60UL - n); n = 60UL; }
    *flen = n;
    return 0;
}

int mt7922_icmp_echo_parse(const MT7922_FW_U8 *f, MT7922_FW_U32 n, const MT7922_FW_U8 dip[4],
                           MT7922_FW_U8 *type, MT7922_FW_U8 sip[4], MT7922_FW_U16 *ident,
                           MT7922_FW_U16 *seq, const MT7922_FW_U8 **data, MT7922_FW_U32 *dlen)
{
    const MT7922_FW_U8 *ip, *ic;
    MT7922_FW_U32 ihl, total, ilen;
    if (!f || !dip || !type || !sip || !ident || !seq || !data || !dlen) return -1;
    ip = ipv4(f, n, &ihl, &total);
    if (!ip || ip[9] != 1U || !eq(ip + 16, dip, 4UL)) return 1;
    ic = ip + ihl; ilen = total - ihl;
    if (ilen < 8UL) return 1;
    if (ic[0] != MT7922_ICMP_ECHO_REQUEST && ic[0] != MT7922_ICMP_ECHO_REPLY) return 1;
    if (mt7922_ip_checksum(ic, ilen, 0UL) != 0U) return -2;
    *type = ic[0]; cpy(sip, ip + 12, 4UL);
    *ident = (MT7922_FW_U16)get16(ic + 4); *seq = (MT7922_FW_U16)get16(ic + 6);
    *data = ic + 8; *dlen = ilen - 8UL;
    return 0;
}

static void app(char *o, MT7922_FW_U32 cap, MT7922_FW_U32 *k, const char *s)
{
    while (*s && *k + 1UL < cap) o[(*k)++] = *s++;
    o[*k] = 0;
}

static void appnum(char *o, MT7922_FW_U32 cap, MT7922_FW_U32 *k, MT7922_FW_U32 v)
{
    char t[12];
    int i = 0;
    do { t[i++] = (char)('0' + v % 10UL); v /= 10UL; } while (v && i < 11);
    while (i > 0 && *k + 1UL < cap) o[(*k)++] = t[--i];
    o[*k] = 0;
}

void mt7922_ip_describe(const MT7922_FW_U8 *f, MT7922_FW_U32 n, char *o, MT7922_FW_U32 cap)
{
    MT7922_FW_U32 k = 0UL, type, ihl, total;
    const MT7922_FW_U8 *ip;
    if (!o || cap == 0UL) return;
    o[0] = 0;
    if (!f || n < 14UL) { app(o, cap, &k, "zu kurz"); return; }
    type = get16(f + 12);
    if (type == 0x0806UL) {
        app(o, cap, &k, (n >= 22UL && f[21] == 2U) ? "ARP-Antwort" : "ARP-Anfrage");
    } else if (type == 0x0800UL) {
        ip = ipv4(f, n, &ihl, &total);
        if (!ip) { app(o, cap, &k, "IPv4 (ungueltig/Fragment)"); return; }
        app(o, cap, &k, "IPv4 von ");
        appnum(o, cap, &k, ip[12]); app(o, cap, &k, ".");
        appnum(o, cap, &k, ip[13]); app(o, cap, &k, ".");
        appnum(o, cap, &k, ip[14]); app(o, cap, &k, ".");
        appnum(o, cap, &k, ip[15]);
        if (ip[9] == 17U && total >= ihl + 8UL) {
            app(o, cap, &k, " UDP "); appnum(o, cap, &k, get16(ip + ihl));
            app(o, cap, &k, "->"); appnum(o, cap, &k, get16(ip + ihl + 2));
        } else if (ip[9] == 1U && total >= ihl + 1UL) {
            app(o, cap, &k, " ICMP Typ "); appnum(o, cap, &k, ip[ihl]);
        } else if (ip[9] == 6U) {
            app(o, cap, &k, " TCP");
        } else {
            app(o, cap, &k, " Protokoll "); appnum(o, cap, &k, ip[9]);
        }
    } else if (type == 0x86DDUL) {
        app(o, cap, &k, "IPv6");
    } else if (type == 0x888EUL) {
        app(o, cap, &k, "EAPOL");
    } else {
        app(o, cap, &k, "Ethertype 0x");
        {
            static const char hx[] = "0123456789ABCDEF";
            char t[5];
            t[0] = hx[(type >> 12) & 15UL]; t[1] = hx[(type >> 8) & 15UL];
            t[2] = hx[(type >> 4) & 15UL]; t[3] = hx[type & 15UL]; t[4] = 0;
            app(o, cap, &k, t);
        }
    }
}
