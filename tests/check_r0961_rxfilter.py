#!/usr/bin/env python3
# (c) Sigurd Fastenrath - 2026
"""R0.9.6.1: opt-in RX filter and unicast priority, own IP, byte counters, /SCHNELL, /TEMPO, TEST0961."""
from pathlib import Path
import sys

root = Path(__file__).resolve().parents[1]
drv = (root / "os2/MT7922.c").read_text(encoding="latin1")
ioh = (root / "include/mt7922_ioctl.h").read_text(encoding="latin1")
fwl = (root / "tools/MT7922FWLOAD.C").read_text(encoding="latin1")
build = (root / "os2/BUILD.CMD").read_text(encoding="latin1")
wlan = (root / "os2/WLAN.CMD").read_bytes()
checks = [
    ("revision R0.9.6.1, build log BUILD_V12GA.LOG",
     'MT7922_DRIVER_REVISION_TEXT "1.2 GA"' in drv and "SET MT7922_BUILD_LOG=BUILD_V12GA.LOG" in build and
     "MT7922 Firmware Loader 1.2 GA" in fwl),
    ("TUNE bits RXFILTER/UCPRIO, opt-in (default 0)",
     "MT7922_STA_TUNE_RXFILTER               0x00000002UL" in ioh and "MT7922_STA_TUNE_UCPRIO                 0x00000004UL" in ioh and
     "static ULONG gTuneFlags, gOwnIp, gOwnIpValid, gRxFiltered, gRxDropGroupPrio;" in drv),
    ("RX filter: only IPv4/ARP, no IPv4 multicast, ARP requests for other hosts dropped; EAPOL handled before",
     "if (type != 0x0800UL && type != 0x0806UL) return 1;" in drv and "e[2] == 0x5EU" in drv and
     "if (target != gOwnIp) return 1;" in drv and
     drv.index("e[12] == 0x88U") < drv.index("DmaRxFilterDrop(buf, len)") if "e[12] == 0x88U" in drv else
     drv.index("buf[12] == 0x88U && buf[13] == 0x8EU") < drv.index("DmaRxFilterDrop(buf, len)")),
    ("unicast priority keeps the last FIFO places for unicast",
     "#define MT7922_RX_UNICAST_RESERVE 12UL" in drv and
     "gSta.rxCount + MT7922_RX_UNICAST_RESERVE >= MT7922_LINK_RX_FIFO" in drv),
    ("own IP learned from TX; byte counters and filter counters in STATUS (still 1316 bytes)",
     "DmaLearnOwnIp(buf, total);" in drv and "ulSpareOid[22][3]" in ioh and "ulNdisRxBytes" in ioh and
     "MT7922_STA_RESULT_must_be_1316_bytes" in ioh),
    ("FWLOAD: /SCHNELL, /RXFILTER, /UCPRIO change only the given bits; /TEMPO:s measures KB/s",
     'OptionIs(a + 1, "SCHNELL")' in fwl and "(cur & ~gTuneSet) | (gTuneVal & gTuneSet)" in fwl and
     "ERGEBNIS TEMPO" in fwl and "OptionValue(a + 1 + 5, 20UL)" in fwl),
]
fail = 0
for n, ok in checks:
    print(("PASS: " if ok else "FAIL: ") + n)
    fail += 0 if ok else 1
sys.exit(1 if fail else 0)
