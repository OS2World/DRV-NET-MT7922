# (c) Sigurd Fastenrath - 2026
# Independent reference frames for tests/test_ip.c (Python struct, own checksum).
import struct
def csum(b):
    if len(b)%2: b+=b'\0'
    s=sum(struct.unpack('!%dH'%(len(b)//2),b))
    while s>>16: s=(s&0xffff)+(s>>16)
    return (~s)&0xffff
def ip(src,dst,proto,payload,ident):
    h=struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(payload),ident,0,64,proto,0,bytes(src),bytes(dst))
    h=h[:10]+struct.pack('!H',csum(h))+h[12:]
    return h+payload
def udp(src,dst,sp,dp,data):
    l=8+len(data)
    ph=bytes(src)+bytes(dst)+struct.pack('!BBH',0,17,l)
    u=struct.pack('!HHHH',sp,dp,l,0)+data
    c=csum(ph+u) or 0xffff
    return u[:6]+struct.pack('!H',c)+u[8:]
mac=bytes([0xE8,0x65,0x38,0x70,0x7A,0x6F]); srv=bytes([0x4A,0xCA,0x71,0x2F,0x4E,0xDF])
xid=0x12345678
def bootp(op,yi,opts,bflag=0,ci=b'\0'*4):
    b=struct.pack('!BBBBIHH4s4s4s4s',op,1,6,0,xid,0,0x8000 if bflag else 0,ci,yi,b'\0'*4,b'\0'*4)
    b+=mac+b'\0'*10+b'\0'*64+b'\0'*128+bytes([99,130,83,99])+opts
    return b
# client DISCOVER exactly as mt7922_dhcp_build should produce
host=b"ArcaOS-MT7922"
opts=bytes([53,1,1,61,7,1])+mac+bytes([57,2,5,0xDC,12,len(host)])+host+bytes([55,8,1,3,6,15,28,51,58,59,255])
b=bootp(1,b'\0'*4,opts)
b=b+b'\0'*(300-len(b)) if len(b)<300 else b
disc=b'\xff'*6+mac+b'\x08\x00'+ip([0]*4,[255]*4,17,udp([0]*4,[255]*4,68,67,b),xid&0xffff)
# server ACK (unicast to 192.168.43.17), options incl. pad and 2 DNS
yi=bytes([192,168,43,17]); sid=bytes([192,168,43,1])
o=bytes([53,1,5,0,54,4])+sid+bytes([51,4,0,0,0x0e,0x10,1,4,255,255,255,0,3,4])+sid+bytes([6,8,192,168,43,1,8,8,8,8,255])
b=bootp(2,yi,o)
ack=mac+srv+b'\x08\x00'+ip(sid,yi,17,udp(sid,yi,67,68,b),0x4242)
# ICMP echo reply from gateway to us, ident 0x4F32 seq 1, 32 bytes data
data=b"ArcaOS MT7922 R0.9.3.0 Ping-Test"
ic=struct.pack('!BBHHH',0,0,0,0x4F32,1)+data
ic=ic[:2]+struct.pack('!H',csum(ic))+ic[4:]
rep=mac+srv+b'\x08\x00'+ip(sid,yi,1,ic,0x0101)
# ARP request from gateway asking for our IP
arp=b'\xff'*6+srv+b'\x08\x06'+struct.pack('!HHBBH',1,0x0800,6,4,1)+srv+sid+b'\0'*6+yi+b'\0'*18
def arr(n,b): return "static const unsigned char %s[%d] = {%s};\n"%(n,len(b),",".join("0x%02X"%x for x in b))
open('tests/ip_vectors.h','w').write("/* (c) Sigurd Fastenrath - 2026 */\n/* Generated independently with Python struct (tests reference). */\n"+arr("kDiscover",disc)+arr("kAck",ack)+arr("kEchoReply",rep)+arr("kArpReq",arp))
