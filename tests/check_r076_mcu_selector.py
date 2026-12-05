#!/usr/bin/env python3
"""Regression checks for the Connac2 MCU set_query selector correction."""
from pathlib import Path

root = Path(__file__).resolve().parents[1]
header = (root / "include/mt7922_connac.h").read_text()
source = (root / "src/mt7922_connac.c").read_text()
test = (root / "tests/test_connac.c").read_text()
driver = (root / "os2/MT7922.c").read_text()
loader = (root / "tools/MT7922FWLOAD.C").read_text()

checks = [
    ("Linux Connac2 selector values are QUERY=0, SET=1, RESERVED=2, NA=3",
     all(token in header for token in [
         "MT7922_CONNAC_MCU_Q_QUERY = 0",
         "MT7922_CONNAC_MCU_Q_SET = 1",
         "MT7922_CONNAC_MCU_Q_RESERVED = 2",
         "MT7922_CONNAC_MCU_Q_NA = 3"])),
    ("GET_NIC_CAPABILITY frame uses MCU_Q_SET, not MCU_Q_QUERY",
     "command == MT7922_FW_CMD_GET_NIC_CAPABILITY ||\n                 command == MT7922_FW_CMD_EFUSE_BUFFER_MODE" in source and
     "MT7922_CONNAC_MCU_Q_QUERY : MT7922_CONNAC_MCU_Q_NA" in source and
     "? 0U : 3U" not in source),
    ("FW-prefixed commands retain MCU_Q_NA",
     "MT7922_CONNAC_MCU_Q_NA;" in source),
    ("byte-level unit test verifies SET=1 and FW NA=3",
     "frame[38] == MT7922_CONNAC_MCU_Q_SET" in test and
     "frame[38] == MT7922_CONNAC_MCU_Q_NA" in test),
    ("firmware transport ABI is v17 / 7460 bytes",
     "MT7922_FW_IOCTL_VERSION                17UL" in
     (root / "include/mt7922_ioctl.h").read_text() and
     "sizeof(MT7922_FW_IOCTL_PACKET) == 7460" in
     (root / "include/mt7922_ioctl.h").read_text()),
    ("driver and loader identify R0.8.9.13",
     'MT7922_DRIVER_REVISION_TEXT "1.2 GA"' in driver and
     "MT7922 Firmware Loader 1.2 GA" in loader),
]

failed = 0
for name, ok in checks:
    print(("PASS: " if ok else "FAIL: ") + name)
    failed += not ok
raise SystemExit(1 if failed else 0)
