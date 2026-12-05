#!/usr/bin/env python3
# (c) Sigurd Fastenrath - 2026
"""R0.9.7.0: opt-in interrupt path (MSI or INTx) on top of the timer; TEST0970."""
from pathlib import Path
import sys

root = Path(__file__).resolve().parents[1]
drv = (root / "os2/MT7922.c").read_text(encoding="latin1")
ioh = (root / "include/mt7922_ioctl.h").read_text(encoding="latin1")
fwl = (root / "tools/MT7922FWLOAD.C").read_text(encoding="latin1")
build = (root / "os2/BUILD.CMD").read_text(encoding="latin1")
h = drv[drv.index("int MT7922IrqHandler(ULONG data)\n{"):]
h = h[:h.index("\n}\n")]
checks = [
    ("current revision, build log and loader identity",
     'MT7922_DRIVER_REVISION_TEXT "1.2 GA"' in drv and "SET MT7922_BUILD_LOG=BUILD_V12GA.LOG" in build and
     "MT7922 Firmware Loader 1.2 GA" in fwl),
    ("STA op 15 IRQ, opt-in flags; STATUS still 1316 bytes with IRQ counters",
     "MT7922_STA_OP_IRQ                      15UL" in ioh and "MT7922_STA_IRQ_INVERT" in ioh and
     "ulSpareOid[22][3]" in ioh and "ulIrqOurs" in ioh and "MT7922_STA_RESULT_must_be_1316_bytes" in ioh),
    ("handler: checks HOST_INT_STA, masks, acknowledges (W1C), EOI, services rings, unmasks",
     "MT7922_WFDMA0_HOST_INT_STA" in h and "MT7922_WFDMA0_HOST_INT_ENA, 0UL" in h and
     "Dev32Help_EOI(gIrqNum);" in h and "DmaLinkIrqService();" in h and
     h.index("Dev32Help_EOI(gIrqNum);") < h.index("DmaLinkIrqService();") and
     "#pragma aux MT7922IrqHandler parm [eax]" in drv),
    ("registration: MSI via PsdMsiAlloc, else INTx line (shared), Dev32Help_SetIRQ; timer stays",
     "PsdMsiAlloc(gDmaRuntime.bdf, &count, &irq)" in drv and "PCI_INTERRUPT_LINE" in drv and
     "Dev32Help_SetIRQ((void *)MT7922IrqHandler" in drv and "MT7922_PCIE_MAC_INT_ENABLE 0x00010188UL" in drv and
     "DmaIrqDisable();                     /* R0.9.7.0 */" in drv),
    ("FWLOAD: /IRQ[:MSI|INTX|B|INTXB|AUS], result line and LINKSTAT line",
     'OptionIs(a + 1, "IRQ:INTX")' in fwl and "ERGEBNIS IRQ" in fwl and "Interrupts" in fwl),
]
fail = 0
for n, ok in checks:
    print(("PASS: " if ok else "FAIL: ") + n)
    fail += 0 if ok else 1
sys.exit(1 if fail else 0)
