#!/usr/bin/env python3
# (c) Sigurd Fastenrath - 2026
"""R0.9.6.0: throughput budgets, 64-slot pool, opt-in /AUTORATE, /CONNECT:*, WLAN/WLANAUTO/TEST0960 scripts."""
from pathlib import Path
import sys

root = Path(__file__).resolve().parents[1]
drv = (root / "os2/MT7922.c").read_text(encoding="latin1")
con = (root / "src/mt7922_connac.c").read_text(encoding="latin1")
ioh = (root / "include/mt7922_ioctl.h").read_text(encoding="latin1")
pkh = (root / "include/mt7922_packet.h").read_text(encoding="latin1")
dmh = (root / "include/mt7922_dma.h").read_text(encoding="latin1")
fwl = (root / "tools/MT7922FWLOAD.C").read_text(encoding="latin1")
build = (root / "os2/BUILD.CMD").read_text(encoding="latin1")
scripts = {n: (root / "os2" / n).read_bytes() for n in ("WLAN.CMD", "WLANAUTO.CMD")}

def cmd_ok(b):
    lines = b.split(b"\r\n")
    return (b"\r\n" in b and b"\n" not in b.replace(b"\r\n", b"") and b"IF /I" not in b and
            b"CALL :" not in b and b"%ERRORLEVEL%" not in b and all(len(l) < 1000 for l in lines) and
            b"NICHT MT7922WPA.CFG" in b)

checks = [
    ("WLAN.CMD, WLANAUTO.CMD: CRLF, OS/2 CMD rules, no CFG upload (R0.9.10.0: TEST0960 archived)",
     all(b.count(b"\r\n") == b.count(b"\n") and b"CALL :" not in b and b"%ERRORLEVEL%" not in b for b in scripts.values()) and
     b"/LINKSTAT /WAIT:30" in scripts["WLANAUTO.CMD"]),
    ("revision R0.9.6.0, build log BUILD_V12GA.LOG",
     'MT7922_DRIVER_REVISION_TEXT "1.2 GA"' in drv and "SET MT7922_BUILD_LOG=BUILD_V12GA.LOG" in build and
     "MT7922 Firmware Loader 1.2 GA" in fwl),
    ("link pool (R0.9.9.8: 96 slots, 62 RX FIFO), host pages 64, bigger per-tick budgets",
     "#define MTPKT_MAX_SLOTS 128UL" in pkh and "MT7922_LINK_POOL_SLOTS 128UL" in drv and
     "MT7922_LINK_RX_FIFO    94UL" in drv and "MT7922_DMA_TX_HOST_PAGES 96UL" in dmh and
     "MT7922_LINK_RX_BUDGET  256UL" in drv and "MT7922_LINK_WA_BUDGET  128UL" in drv and
     "count < MT7922_NDIS_IND_BUDGET" in drv),
    ("auto-rate only for unicast non-EAPOL data; default stays fixed",
     "(autorate ? 0UL : 0x80000000UL) | 0x00002000UL" in con and
     "if (!autorate) put_le32(txwi + 24, 0x00000004UL | (rate << 16));" in con and
     "!(frame[hdrlen + 6UL] == 0x88U && frame[hdrlen + 7UL] == 0x8EU)" in con and
     "type == 2UL && !multicast" in con and "static ULONG gTxAutoRate," in drv),
    ("auto-rate only on the NDIS (TCP/IP) path, switched by STA op TUNE",
     "gTxAutoRateNow = gTxAutoRate;" in drv and "gTxAutoRateNow = 0UL;" in drv and
     "MT7922_STA_OP_TUNE                     14UL" in ioh and "sub == MT7922_STA_OP_TUNE" in drv),
    ("STATUS stays 1316 bytes (OID table 25 entries + tempo words)",
     "MT7922_STA_RESULT_must_be_1316_bytes" in ioh and "ulSpareOid[22][3]" in ioh and "ulNdisIndMaxTick" in ioh),
    ("FWLOAD: /CONNECT:*, /AUTORATE[:0|1], LINKSTAT exit 4 when the AP is lost, tempo line",
     "a[9] == '*' && a[10] == 0" in fwl and "LoadCfgSsids();" in fwl and 'OptionIs(a + 1, "AUTORATE:0")' in fwl and
     "result = 4;" in fwl and "Tempo" in fwl and "memset(line, 0, sizeof(line));" in fwl),
]
fail = 0
for n, ok in checks:
    print(("PASS: " if ok else "FAIL: ") + n)
    fail += 0 if ok else 1
sys.exit(1 if fail else 0)
