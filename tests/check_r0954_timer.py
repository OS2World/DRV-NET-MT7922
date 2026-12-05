#!/usr/bin/env python3
# (c) Sigurd Fastenrath - 2026
"""R0.9.5.4: no extra persistent timer; timer refusals counted."""
from pathlib import Path
import sys

root = Path(__file__).resolve().parents[1]
drv = (root / "os2/MT7922.c").read_text(encoding="latin1")
fwl = (root / "tools/MT7922FWLOAD.C").read_text(encoding="latin1")
ioh = (root / "include/mt7922_ioctl.h").read_text(encoding="latin1")

checks = [
    ("revision R0.9.5.4+", 'MT7922_DRIVER_REVISION_TEXT "1.2 GA"' in drv and "MT7922 Firmware Loader 1.2 GA" in fwl),
    ("the only persistent timer left is the link service",
     drv.count("Dev32Help_TickCount((void *)DmaLinkTimerCallback, 1UL)") == 1),
    ("timer refusals counted (waits, MCU wait, RX sample, link service) and reported, STATUS still 1316 bytes",
     drv.count("++gTimerArmFails;") >= 4 and "ulTimerArmFailsStart" in ioh and "ulSpareOid[22][3]" in ioh and
     "MT7922_STA_RESULT_must_be_1316_bytes" in ioh and "Zeitgeber" in fwl),
]
fail = 0
for n, ok in checks:
    print(("PASS: " if ok else "FAIL: ") + n)
    fail += 0 if ok else 1
sys.exit(1 if fail else 0)
