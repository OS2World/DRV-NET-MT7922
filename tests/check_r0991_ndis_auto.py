#!/usr/bin/env python3
# (c) Sigurd Fastenrath - 2026
"""R0.9.9.1: NDIS without /NDIS (PROTOCOL.INI section), /AUTORATE default at /LINKUP, WLANAUTO sets the TCP window."""
from pathlib import Path
import sys
root = Path(__file__).resolve().parents[1]
drv = (root / "os2/MT7922.c").read_text(encoding="latin1")
fwl = (root / "tools/MT7922FWLOAD.C").read_text(encoding="latin1")
build = (root / "os2/BUILD.CMD").read_text(encoding="latin1")
wa = (root / "os2/WLANAUTO.CMD").read_bytes()
checks = [
    ("current revision and build log present",
     ('MT7922_DRIVER_REVISION_TEXT "R0.9.' in drv or 'MT7922_DRIVER_REVISION_TEXT "1.' in drv) and ("SET MT7922_BUILD_LOG=BUILD_R09" in build or "SET MT7922_BUILD_LOG=BUILD_V1" in build)),
    ("automatic NDIS: only without /NDIS and /NONDIS, registers only with a MT7922$ section",
     'gNdisAuto = (!gNdisEnabled && !HasDriverOption(flatArgs, "/NONDIS")) ? 1 : 0;' in drv and
     "gNdisModName[0] != 0 && (gNdisCfgFlags & 0x10UL) == 0UL" in drv and "} else if (gNdisEnabled) {" in drv),
    ("/LINKUP switches /AUTORATE on unless /AUTORATE:0 was given",
     "if ((gTuneSet & MT7922_STA_TUNE_AUTORATE) == 0UL) {   /* R0.9.9.1" in fwl),
    ("WLANAUTO.CMD: CRLF, sets winscale and tcprwinsize, R0991 folder, no CFG upload hint lost",
     b"\r\n" in wa and b"INETCFG -s tcprwinsize 246723" in wa and b"INETCFG -s winscale 1" in wa and
     b"CD \\MT7922_V10T2\\OS2" in wa and b"NICHT MT7922WPA.CFG" in wa and
     all(len(l) < 1000 for l in wa.split(b"\r\n"))),
]
fail = 0
for n, ok in checks:
    print(("PASS: " if ok else "FAIL: ") + n); fail += 0 if ok else 1
sys.exit(1 if fail else 0)
