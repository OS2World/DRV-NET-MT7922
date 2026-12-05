#!/usr/bin/env python3
# (c) Sigurd Fastenrath - 2026
"""R0.9.8.0: interrupt re-arm watchdog, power save off (/WACH), /V without pause; TEST0980."""
from pathlib import Path
import sys

root = Path(__file__).resolve().parents[1]
drv = (root / "os2/MT7922.c").read_text(encoding="latin1")
ioh = (root / "include/mt7922_ioctl.h").read_text(encoding="latin1")
fwh = (root / "include/mt7922_fw.h").read_text(encoding="latin1")
con = (root / "src/mt7922_connac.c").read_text(encoding="latin1")
fwl = (root / "tools/MT7922FWLOAD.C").read_text(encoding="latin1")
build = (root / "os2/BUILD.CMD").read_text(encoding="latin1")
h = drv[drv.index("int MT7922IrqHandler(ULONG data)\n{"):]
h = h[:h.index("\n}\n")]
cb = drv[drv.index("static void DmaLinkTimerCallback(void)\n{"):]
cb = cb[:cb.index("\n}\n")]
checks = [
    ("revision R0.9.8.0, build log BUILD_V12GA.LOG",
     'MT7922_DRIVER_REVISION_TEXT "1.2 GA"' in drv and "SET MT7922_BUILD_LOG=BUILD_V12GA.LOG" in build),
    ("handler masks and unmasks the PCIe MAC interrupt around the service (fresh MSI edge)",
     "MT7922_PCIE_MAC_INT_ENABLE, 0UL" in h and "MT7922_PCIE_MAC_INT_ENABLE, 0xFFUL" in h and
     h.index("MT7922_PCIE_MAC_INT_ENABLE, 0UL") < h.index("DmaLinkIrqService();") < h.index("MT7922_PCIE_MAC_INT_ENABLE, 0xFFUL")),
    ("timer tick runs the re-arm watchdog; counter exported (STATUS still 1316 bytes)",
     "DmaIrqWatchdog();" in cb and "static void DmaIrqRearm(void)" in drv and "MT7922_IRQ_STALL_TICKS 2UL" in drv and
     "ulIrqRearm" in ioh and "ulPowerInfo" in ioh and "ulIrqReserved" not in ioh and
     "MT7922_STA_RESULT_must_be_1316_bytes" in ioh),
    ("STA op 16 POWER: KeepFullPwr + MCU_CE_CMD_SET_PS_PROFILE (0x05)",
     "MT7922_STA_OP_POWER                    16UL" in ioh and "MT7922_FW_CMD_SET_PS_PROFILE" in fwh and
     "case MT7922_FW_CMD_SET_PS_PROFILE: return 0x05;" in con and "DmaStaPowerControl(p, rq->ulFlags)" in drv and
     '"KeepFullPwr 1"' in drv),
    ("/V without pause, /V:n pauses n s (max 30)",
     "gBootPauseSec = (n > 30UL) ? 30UL : n;" in drv and "if (gBootPauseSec != 0UL)" in drv and
     "DmaWaitTimerTicksLimit(156UL" not in drv),
    ("FWLOAD: /WACH[:0|1], /SCHNELL includes it, IRQ duration check, new LINKSTAT line",
     'OptionIs(a + 1, "WACH")' in fwl and "gOptPower = 1;                             /* R0.9.8.0 */" in fwl and
     "ERGEBNIS IRQ-DAUER" in fwl and "INTERRUPTS KOMMEN DAUERHAFT AN" in fwl and
     "Interrupt-Waechter" in fwl and "Energiesparen" in fwl),
]
fail = 0
for n, ok in checks:
    print(("PASS: " if ok else "FAIL: ") + n)
    fail += 0 if ok else 1
sys.exit(1 if fail else 0)
