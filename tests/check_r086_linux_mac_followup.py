#!/usr/bin/env python3
# (c) Sigurd Fastenrath - 2026
from pathlib import Path
root = Path(__file__).resolve().parents[1]
driver = (root / "os2/MT7922.c").read_text()
loader = (root / "tools/MT7922FWLOAD.C").read_text()
header = (root / "include/mt7922_ioctl.h").read_text()
regmap = (root / "include/mt7922_regmap.h").read_text()
checks = [
    ("post-read Linux mt7921_mcu_set_eeprom follows EFUSE_READ before MAC_INIT",
     loader.index("ReadEfuseImage(hfile)") < loader.index("InitializeEfuseBufferForMac(hfile)") < loader.index("RunMacInitialization(hfile)")),
    ("second EFUSE_BUFFER_MODE uses the Linux whole-EFUSE request helper",
     "InitializeEfuseBufferForMac" in loader and "EE_MODE_EFUSE" in loader and "EE_FORMAT_WHOLE" in loader),
    ("RMAC_MIB_TIME0 follows Linux mt76_set semantics and is not misreported as FAIL on readback mismatch",
     "DmaMacInitSetOnlyTest" in driver and "DmaMacInitRmwWriteTest" in driver and "MT7922_MAC_INIT_TEST_UNVERIFIED" in driver),
    ("TMAC CTCR0 performs the Linux RMW_FIELD then SET as two writes",
     "DmaMacInitTwoRmwWriteTest" in driver and "0x3FUL, 0x3FUL" in driver and "(1UL << 17) | (1UL << 18)" in driver),
    ("DMA DCR0 performs the Linux max-RX-length RMW then RXD_G5 clear as two writes",
     "0x0000FFF8UL, (1536UL << 3)" in driver and "(1UL << 23), 0UL" in driver),
    ("MDP DCR0 performs the Linux de-aggregation and header-translation SETs separately",
     "0UL, (1UL << 15)" in driver and "0UL, (1UL << 19)" in driver),
    ("MIB_SCR1 performs two separate Linux-equivalent bit updates",
     "DmaMacInitMibScr1Test" in driver and "(1UL << 8)" in driver and "(1UL << 9)" in driver),
    ("BAR0 resource must cover the full 1 MiB fixed-map aperture before MMIO",
     "p->ulBar0SizeLow < MT7922_BAR0_MEASURED_SIZE" in driver and "MT7922_REGMAP_REQUIRED_BAR0_SIZE" in driver),
    ("BAR0 requirement includes the complete B1 MIB fixed-map block",
     "MT7922_REGMAP_REQUIRED_BAR0_SIZE 0x000A5000UL" in regmap),
    ("loader logs actual probed BAR0 size",
     "size=0x%08lX%08lX" in loader and "barPacket.ulBar0SizeLow" in loader and "MT7922_IOCTL_COMMAND_PROBE_BAR0_SIZE" in loader),
    ("UNVERIFIED is displayed separately from PASS and FAIL",
     "MT7922_MAC_INIT_TEST_UNVERIFIED" in header and "UNVERIFIED" in loader and "%lu PASS, %lu UNVERIFIED, %lu FAIL" in loader and "keine Hardwaregarantie" in loader),
    ("the 35-test sequence remains intact",
     "MT7922_MAC_INIT_TEST_COUNT              35UL" in header),
]
failed = 0
for name, ok in checks:
    print(("PASS: " if ok else "FAIL: ") + name)
    failed += not ok
raise SystemExit(1 if failed else 0)
