#!/usr/bin/env python3
# (c) Sigurd Fastenrath - 2026
"""R0.9.9.0: interrupts on by default at /LINKUP with convention B; tick relieved while interrupts run."""
from pathlib import Path
import sys

root = Path(__file__).resolve().parents[1]
drv = (root / "os2/MT7922.c").read_text(encoding="latin1")
fwl = (root / "tools/MT7922FWLOAD.C").read_text(encoding="latin1")
build = (root / "os2/BUILD.CMD").read_text(encoding="latin1")
svc = drv[drv.index("static void DmaLinkService(void)\n{"):]
svc = svc[:svc.index("\n}\n")]
checks = [
    ("current revision and build log present",
     ('MT7922_DRIVER_REVISION_TEXT "R0.9.' in drv or 'MT7922_DRIVER_REVISION_TEXT "1.' in drv) and ("SET MT7922_BUILD_LOG=BUILD_R09" in build or "SET MT7922_BUILD_LOG=BUILD_V1" in build)),
    ("/IRQ, /IRQ:MSI and /IRQ:B select convention B; /IRQ:A keeps the old one for diagnosis",
     'OptionIs(a + 1, "IRQ:B")) {   /* R0.9.9.0' in fwl and 'OptionIs(a + 1, "IRQ:A"))' in fwl and
     "gOptIrq = (int)(MT7922_STA_IRQ_ON | MT7922_STA_IRQ_INVERT);" in fwl),
    ("/LINKUP switches interrupts on automatically (short check), /IRQ:AUS still opts out",
     "if (gOptIrq < 0) {                          /* R0.9.9.0: interrupts on by default */" in fwl and
     "gIrqQuick = 1;" in fwl and "!gIrqQuick" in fwl and 'OptionIs(a + 1, "IRQ:AUS")' in fwl),
    ("tick leaves rings 5/4 to the interrupt handler while it runs, keeps AP-loss and ring 3",
     "irqLive = DmaIrqLive();" in svc and "if (!irqLive && DmaRingHasWork(5UL" in svc and
     "if (!irqLive && DmaRingHasWork(4UL" in svc and "DmaRingHasWork(3UL" in svc and "gSta.lossTick" in svc),
]
fail = 0
for n, ok in checks:
    print(("PASS: " if ok else "FAIL: ") + n)
    fail += 0 if ok else 1
sys.exit(1 if fail else 0)
