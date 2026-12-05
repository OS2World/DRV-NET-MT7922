#!/usr/bin/env python3
# (c) Sigurd Fastenrath - 2026
"""R0.8.9 regression checks for Linux MAC-init semantics and the R0.8.6 false-PASS fix."""
from pathlib import Path
root = Path(__file__).resolve().parents[1]
driver = (root / "os2/MT7922.c").read_text()
loader = (root / "tools/MT7922FWLOAD.C").read_text()
header = (root / "include/mt7922_ioctl.h").read_text()
regmap = (root / "src/mt7922_regmap.c").read_text()
build = (root / "os2/BUILD.CMD").read_text()
checks = [
    ("MDP DCR1 uses Linux RMW semantics without mandatory post-write readback",
     "DmaMacInitRmwWriteTest(bar0, diag, 0UL, 0x820CD004UL" in driver),
    ("MDP DCR0 preserves two separate Linux SET operations",
     "DmaMacInitTwoRmwWriteTest(bar0, diag, 1UL, 0x820CD000UL" in driver and
     "0UL, (1UL << 15)" in driver and "0UL, (1UL << 19)" in driver),
    ("Band-1 fixed mappings match Linux physical-to-BAR0 offsets",
     all(x in regmap for x in ("0x820F4000UL, 0xA1000UL", "0x820F5000UL, 0xA1400UL",
                                "0x820F7000UL, 0xA1E00UL", "0x820F9000UL, 0xA3400UL",
                                "0x820FD000UL, 0xA4800UL"))),
    ("Linux two-RMW sequence calculates a full combined final expectation",
     "firstMask = clearMask1 | setMask1;" in driver and
     "expectedFinal = (expected2 & ~firstMask) | (expected1 & firstMask);" in driver and
     "(after & verifyMask) == (expectedFinal & verifyMask)" in driver),
    ("The second RMW still writes the value from its own fresh read, as Linux does",
     "expected2 = (before2 & ~clearMask2) | setMask2;" in driver and
     "DmaWriteL1RegisterDiag(bar0Linear, address, expected2, diag)" in driver),
    ("A mismatch in optional readback is classified as WRITE_ONLY, not PASS or hard FAIL",
     "DmaMacInitRecordWriteIssued(diag, testIndex, address);" in driver and
     "MT7922_MAC_INIT_TEST_WRITE_ONLY" in header and
     "diag->ulMacInitTestStatus[testIndex] = MT7922_MAC_INIT_TEST_WRITE_ONLY;" in driver),
    ("WRITE_ONLY is distinct from hard FAIL and accurately described by the loader",
     '"WRITE_ONLY"' in loader and "WRITE_ONLY bedeutet:" in loader and
     "%lu PASS, %lu WRITE_ONLY, %lu FAIL" in loader),
    ("Legacy numeric value 3 remains ABI-compatible with R0.8.6",
     "MT7922_MAC_INIT_TEST_WRITE_ONLY          3UL" in header and
     "MT7922_MAC_INIT_TEST_WRITE_ISSUED        MT7922_MAC_INIT_TEST_WRITE_ONLY" in header),
    ("All 35 result slots and the RTS command remain in the same order",
     "MT7922_MAC_INIT_TEST_COUNT              35UL" in header and
     driver.index("DmaMacInitBand(bar0, 1UL, diag, 28UL)") <
     driver.index("DmaSendMcuCommand(MT7922_FW_CMD_RTS_THRESHOLD")),
    ("The Linux band setup keeps two distinct RMW calls for TMAC and DMA",
     driver.count("DmaMacInitTwoRmwWriteTest(bar0Linear, diag, index++") == 2 and
     "0x0000FFF8UL, (1536UL << 3)" in driver and "(1UL << 23), 0UL" in driver),
    ("MIB_SCR1 performs separate TX and RX duration SET operations",
     "DmaMacInitMibScr1Test" in driver and "firstBefore | (1UL << 8)" in driver and
     "secondBefore | (1UL << 9)" in driver),
    ("BAR0 covers the complete fixed-map region before MAC MMIO access",
     "MT7922_REGMAP_REQUIRED_BAR0_SIZE 0x000A5000UL" in (root / "include/mt7922_regmap.h").read_text() and
     "p->ulBar0SizeLow < MT7922_BAR0_MEASURED_SIZE" in driver),
    ("Build script identifies R0.8.9.4 and documents WRITE_ONLY semantics",
     "R0.8.9.4" in build and "WRITE_ONLY is not a register PASS" in build),
    ("No obsolete strict helper remains in the MAC-init implementation",
     "DmaUpdateL1RegisterDiag" not in driver and "DmaMacInitRegisterTest" not in driver),
]
failed = 0
for name, ok in checks:
    print(("PASS: " if ok else "FAIL: ") + name)
    failed += not ok
raise SystemExit(1 if failed else 0)
