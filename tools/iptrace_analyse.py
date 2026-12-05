#!/usr/bin/env python3
"""Parser for OS/2 IPTRACE.DMP (record: u16 type, u16 len, u32 time, frame)."""
import struct, sys, collections

def records(d):
    p = 0
    while p + 8 <= len(d):
        typ, ln, ts = struct.unpack_from("<HHI", d, p)
        fr = d[p + 8:p + 8 + ln]
        if len(fr) < ln:
            break
        yield typ, ts, fr
        p += 8 + ln

def ip4(b): return ".".join(str(x) for x in b)

def main(path):
    d = open(path, "rb").read()
    recs = list(records(d))
    print("records", len(recs), "types", collections.Counter(r[0] for r in recs))
    t0 = recs[0][1]
    print("time span", recs[-1][1] - t0, "units")
    out = []
    for typ, ts, fr in recs:
        if len(fr) < 14: continue
        et = struct.unpack_from(">H", fr, 12)[0]
        info = dict(typ=typ, t=ts - t0, dst=fr[0:6].hex(":"), src=fr[6:12].hex(":"), et=et, len=len(fr))
        if et == 0x0800 and len(fr) >= 34:
            ihl = (fr[14] & 15) * 4
            tot = struct.unpack_from(">H", fr, 16)[0]
            proto = fr[23]
            info.update(sip=ip4(fr[26:30]), dip=ip4(fr[30:34]), proto=proto, iplen=tot)
            o = 14 + ihl
            if proto == 6 and len(fr) >= o + 20:
                sp, dp, seq, ack, offf, flags, win = struct.unpack_from(">HHIIBBH", fr, o)
                thl = (offf >> 4) * 4
                opts = fr[o + 20:o + thl]
                info.update(sp=sp, dp=dp, seq=seq, ack=ack, flags=flags, win=win,
                            plen=tot - ihl - thl, opts=opts.hex())
            elif proto == 1:
                info.update(icmp=fr[o], icmpseq=struct.unpack_from(">H", fr, o + 6)[0])
        out.append(info)
    return out

if __name__ == "__main__":
    pk = main(sys.argv[1])
    import pickle; pickle.dump(pk, open(sys.argv[2], "wb"))
