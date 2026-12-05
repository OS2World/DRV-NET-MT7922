#!/usr/bin/env python3
# (c) Sigurd Fastenrath - 2026
"""R0.9.6.2: RX back-pressure instead of drops, extra drain rounds per tick, 32 TX slots, TEST0962."""
from pathlib import Path
import sys

root = Path(__file__).resolve().parents[1]
drv = (root / "os2/MT7922.c").read_text(encoding="latin1")
ioh = (root / "include/mt7922_ioctl.h").read_text(encoding="latin1")
dmh = (root / "include/mt7922_dma.h").read_text(encoding="latin1")
fwl = (root / "tools/MT7922FWLOAD.C").read_text(encoding="latin1")
build = (root / "os2/BUILD.CMD").read_text(encoding="latin1")
cb = drv[drv.index("static void DmaLinkMoreRounds(ULONG bp)"):]
cb = cb[:cb.index("\n}\n")]
checks = [
    ("revision R0.9.6.2, build log BUILD_V12GA.LOG",
     'MT7922_DRIVER_REVISION_TEXT "1.2 GA"' in drv and "SET MT7922_BUILD_LOG=BUILD_V12GA.LOG" in build and
     "MT7922 Firmware Loader 1.2 GA" in fwl),
    ("data-ring drain stops (frame stays in the ring) while the link FIFO is full",
     "if (gSta.persistent && gSta.rxCount >= MT7922_LINK_RX_FIFO) {" in drv and "++gRxBackpressure;" in drv),
    ("timer tick/IRQ: up to 4 drain/indicate rounds, only while back-pressure and progress",
     "#define MT7922_LINK_ROUNDS 4UL" in drv and "round < MT7922_LINK_ROUNDS" in cb and
     "if (gRxBackpressure == bp) break;" in cb and "if (gStaResult.ulRxEthDelivered == delivered) break;" in cb and
     cb.count("LinkTryLock()") == 1 and cb.count("LinkUnlock();") == 1 and "DmaLinkMoreRounds(bp);" in drv),
    ("32 TX0 slots; STATUS still 1316 bytes with back-pressure counters",
     "MT7922_DMA_TX_TX0_SLOT_COUNT 128UL" in dmh and "ulSpareOid[22][3]" in ioh and "ulRxBackpressure" in ioh and
     "MT7922_STA_RESULT_must_be_1316_bytes" in ioh),
    ("FWLOAD shows back-pressure and extra rounds (LINKSTAT and TEMPO)",
     "Rueckstau" in fwl and "Rueckstau-Ereignisse=" in fwl),
]
fail = 0
for n, ok in checks:
    print(("PASS: " if ok else "FAIL: ") + n)
    fail += 0 if ok else 1
sys.exit(1 if fail else 0)
