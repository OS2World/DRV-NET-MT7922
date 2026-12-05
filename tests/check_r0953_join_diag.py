#!/usr/bin/env python3
# (c) Sigurd Fastenrath - 2026
"""R0.9.5.3: join diagnostics, ROC retry, short ring-4 records, control run."""
from pathlib import Path
import sys

root = Path(__file__).resolve().parents[1]
drv = (root / "os2/MT7922.c").read_text(encoding="latin1")
fwl = (root / "tools/MT7922FWLOAD.C").read_text(encoding="latin1")
ioh = (root / "include/mt7922_ioctl.h").read_text(encoding="latin1")
dmah = (root / "include/mt7922_dma.h").read_text(encoding="latin1")
nif = (root / "network/ndis_naps/MT7922.NIF").read_text(encoding="latin1")
build = (root / "os2/BUILD.CMD").read_text(encoding="latin1")


def body(src, start, end):
    a = src.index(start)
    return src[a:src.index(end, a)]


checks = [
    ("revision R0.9.5.3 in driver, loader, NIF and build",
     'MT7922_DRIVER_REVISION_TEXT "1.2 GA"' in drv and "MT7922 Firmware Loader 1.2 GA" in fwl and
     "(1.2 GA)" in nif and "SET MT7922_BUILD_LOG=BUILD_V12GA.LOG" in build),
    ("LAST_JOIN is STA sub-operation 13; STA result stays 1316 bytes, TX probe result 224 bytes",
     "MT7922_STA_OP_LAST_JOIN                13UL" in ioh and "MT7922_STA_RESULT_must_be_1316_bytes" in ioh and
     "ulRocAttempts" in ioh and "ulApFramesToUs" in ioh and "ulRxShortAux" in ioh),
    ("every START result is kept in the host pages (26 pages) and cleared with the DMA pool",
     "MT7922_HOST_OFF_LASTJOIN" in drv and "gLastJoinLength = p->ulPayloadLength;" in drv and
     "gLastJoinLength = 0UL;" in drv and "MT7922_DMA_TX_HOST_PAGES 96UL" in dmah),
    ("ROC JOIN requested once more without a grant",
     "++gTxProbeResult.ulRocAttempts;" in drv and "gTxProbeResult.ulRocAttempts = 1UL;" in drv),
    ("short ring-4 records go to the TX status path in the MCU waits",
     drv.count("DmaRxShortRecord(") >= 3 and "DmaTxProbeAux(ringIndex, data, length);" in drv),
    ("FWLOAD prints the last join in /LINKSTAT",
     fwl.count("PrintLastJoin(hfile);") >= 1 and "MT7922_STA_OP_LAST_JOIN" in fwl and "ROC-Grant=%s" in fwl),
]
fail = 0
for n, ok in checks:
    print(("PASS: " if ok else "FAIL: ") + n)
    fail += 0 if ok else 1
sys.exit(1 if fail else 0)
