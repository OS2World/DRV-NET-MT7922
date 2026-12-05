#!/usr/bin/env python3
# (c) Sigurd Fastenrath - 2026
from pathlib import Path
root = Path(__file__).resolve().parents[1]
h = (root / "include/mt7922_ioctl.h").read_text()
d = (root / "os2/MT7922.c").read_text()
t = (root / "tools/MT7922FWLOAD.C").read_text()
checks = [
    ("firmware IOCTL ABI v17 uses the 7460-byte sequential test packet",
     "MT7922_FW_IOCTL_VERSION                17UL" in h and
     "sizeof(MT7922_FW_IOCTL_PACKET) == 7460" in h),
    ("packet carries 35 per-test status and measurement records",
     "MT7922_MAC_INIT_TEST_COUNT              35UL" in h and
     all(x in h for x in ("ulMacInitTestStatus[MT7922_MAC_INIT_TEST_COUNT]",
                          "ulMacInitTestStage[MT7922_MAC_INIT_TEST_COUNT]",
                          "ulMacInitTestAddress[MT7922_MAC_INIT_TEST_COUNT]",
                          "ulMacInitTestBefore[MT7922_MAC_INIT_TEST_COUNT]",
                          "ulMacInitTestAfter[MT7922_MAC_INIT_TEST_COUNT]"))),
    ("DCR1 and DCR0 follow Linux void-RMW semantics and remain independent tests",
     "DmaMacInitRmwWriteTest(bar0, diag, 0UL, 0x820CD004UL" in d and
     "DmaMacInitTwoRmwWriteTest(bar0, diag, 1UL, 0x820CD000UL" in d and
     "return -11;" not in d[d.index("static int DmaRunMacInitialization("):d.index("static int DmaSendFirmwareScatter(")]),
    ("all 20 WTBL entries are attempted independently",
     "for (index = 0UL; index < 20UL; ++index)" in d and
     "DmaMacInitWtblTest(bar0, diag, 2UL + index, index)" in d),
    ("each band attempts all six register tests without early return",
     "DmaMacInitBand(bar0, 0UL, diag, 22UL)" in d and
     "DmaMacInitBand(bar0, 1UL, diag, 28UL)" in d and
     d.count("DmaMacInitTwoRmwWriteTest(bar0Linear, diag, index++") == 2 and
     d.count("DmaMacInitRmwWriteTest(bar0Linear, diag, index++") == 2 and
     "DmaMacInitSetOnlyTest(bar0Linear, diag, index++" in d and
     "DmaMacInitMibScr1Test(bar0Linear, diag, index++" in d),
    ("RTS MCU command is attempted after earlier register failures",
     d.index("DmaSendMcuCommand(MT7922_FW_CMD_RTS_THRESHOLD") >
     d.index("DmaMacInitBand(bar0, 1UL, diag, 28UL)")),
    ("the 35-test run returns only after RTS and aggregates the first error",
     d.index("return firstError;") > d.index("DmaSendMcuCommand(MT7922_FW_CMD_RTS_THRESHOLD") and
     "diag->ulMacInitFirstFailedTest" in d),
    ("loader prints all per-test records before aggregate failure return",
     "PrintMacInitTestResults(&packet);" in t and
     "MAC_INIT TEST %02lu" in t and
     t.index("PrintMacInitTestResults(&packet);") < t.index("MAC_INIT GESAMTERGEBNIS: FEHLER")),
    ("driver and loader use R0.8.9.13 identity",
     'MT7922_DRIVER_REVISION_TEXT "1.2 GA"' in d and
     ('MT7922 Firmware Loader R0.9.' in t or 'MT7922 Firmware Loader 1.' in t)),
]
failed = 0
for name, ok in checks:
    print(("PASS: " if ok else "FAIL: ") + name)
    failed += not ok
raise SystemExit(1 if failed else 0)
