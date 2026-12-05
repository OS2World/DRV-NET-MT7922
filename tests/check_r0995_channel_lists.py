#!/usr/bin/env python3
# (c) Sigurd Fastenrath - 2026
"""R0.9.9.5: the channel lists of driver band map, channel domain, scan plan and
FWLOAD scan record validation must be identical. G14 21.11.2026: R0.9.9.4 scanned
149-165 in the driver, but FWLOAD rejected the hotspot record on channel 149+ as
'ungueltiger BSS-Datensatz' and aborted every connect."""
from pathlib import Path
import re, sys
root = Path(__file__).resolve().parents[1]
drv = (root / "os2/MT7922.c").read_text(encoding="latin1")
con = (root / "src/mt7922_connac.c").read_text(encoding="latin1")
fwl = (root / "tools/MT7922FWLOAD.C").read_text(encoding="latin1")
def body(src, start):
    i = src.index(start); return src[i:src.index("\n}", i)]
f = body(fwl, "static int IsValidRxProbeChannel(int channel)")
fw = set(range(1, 14)) | {int(x) for x in re.findall(r"case (\d+):", f)}
d = body(drv, "static int DmaRxProbeChannelBand(ULONG channel)\n{")
dv = {int(x) for x in re.findall(r"case (\d+)UL:", d)}
m = re.search(r"static const ULONG channels5\[\d+\] = \{([^}]*)\}", drv)
plan5 = {int(x) for x in re.findall(r"(\d+)UL", m.group(1))}
c = re.search(r"static const MT7922_FW_U8 ch5\[\d+\] = \{([^}]*)\}", con)
dom5 = {int(x) for x in re.findall(r"\d+", c.group(1).split("/*")[0] + " " + " ".join(re.findall(r"\b\d+\b", c.group(1).split("*/")[-1])))}
dom5 = {int(x) for x in re.findall(r"\b(\d{2,3})\b", c.group(1)) if int(x) >= 36}
fw5 = {x for x in fw if x > 14}
dv5 = {x for x in dv if x > 14}
checks = [
    ("FWLOAD accepts every 5 GHz channel the driver scans (incl. 149-165)", fw5 == plan5 == dv5),
    ("channel domain (SET_CHAN_DOMAIN) lists the same 5 GHz channels", dom5 == plan5),
    ("149-165 present everywhere", {149, 153, 157, 161, 165} <= fw5 & plan5 & dv5 & dom5),
]
fail = 0
for n, ok in checks:
    print(("PASS: " if ok else "FAIL: ") + n); fail += 0 if ok else 1
if fail: print("FWLOAD", sorted(fw5), "plan", sorted(plan5), "band", sorted(dv5), "domain", sorted(dom5))
sys.exit(1 if fail else 0)
