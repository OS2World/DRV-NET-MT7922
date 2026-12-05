#!/usr/bin/env python3
# (c) Sigurd Fastenrath - 2026
"""R0.9.9.4: device name MT7922$, 5 GHz 149-165, reconnect after an MSI session, SAE-H2E."""
from pathlib import Path
import sys
root = Path(__file__).resolve().parents[1]
rd = lambda p: (root / p).read_text(encoding="latin1")
drv, con, fwl, sae, build = rd("os2/MT7922.c"), rd("src/mt7922_connac.c"), rd("tools/MT7922FWLOAD.C"), rd("src/mt7922_sae.c"), rd("os2/BUILD.CMD")
checks = [
    ("revision R0.9.9.4, build log BUILD_V12GA.LOG",
     'MT7922_DRIVER_REVISION_TEXT "1.2 GA"' in drv and "SET MT7922_BUILD_LOG=BUILD_V12GA.LOG" in build),
    ("channels 149-165 in channel domain, scan plan and band map",
     "149,153,157,161,165" in con and "payload[9] = 24U;" in con and
     "149UL, 153UL, 157UL, 161UL, 165UL" in drv and "case 149UL: case 153UL: case 157UL: case 161UL: case 165UL:" in drv),
    ("DMA restart accepts the invalid INTx route while the MSI vector stays registered",
     "!(gIrqRegistered && gIrqMsi))" in drv and "gIrqRegistered && gIrqMsi ? gIrqNum : p->ulInterruptLine" in drv),
    ("FWLOAD: H&P stays default, H2E on refusal or /H2E, RSNXE in Assoc and message 2/4",
     "saeH2e = gOptH2e;" in fwl and 'OptionIs(a + 1, "H2E")' in fwl and
     "static const unsigned char rsnxe[3] = { 0xF4, 0x01, 0x20 };" in fwl),
]
fail = 0
for n, ok in checks:
    print(("PASS: " if ok else "FAIL: ") + n); fail += 0 if ok else 1
sys.exit(1 if fail else 0)
