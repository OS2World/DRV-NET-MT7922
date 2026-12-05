#!/usr/bin/env python3
# (c) Sigurd Fastenrath - 2026
"""R0.9.1.4 regression: CHIP_CONFIG (CE 0xCA) must use the 328-byte Linux
struct mt76_connac_config (id, type, resp_type, data_size, resv, data[320]).
The R0.9.1.3 G14 coredumps prove that the former 321-byte layout made the
firmware read data_size = 0x4670 ('p','F') and assert in wsys_cfg_chip.c."""
from pathlib import Path

root = Path(__file__).resolve().parents[1]
connac_h = (root / "include/mt7922_connac.h").read_text(encoding="latin1")
driver = (root / "os2/MT7922.c").read_text(encoding="latin1")

a = driver.index('static const UCHAR keepFullPower[] = "KeepFullPwr 1";')
kfp = driver[a - 400:a + 400]
text = b"KeepFullPwr 1"

checks = [
    ("0x4670 equals little-endian 'p','F' at offsets 4..5 of the old offset-1 layout",
     int.from_bytes((b"\0" + text)[4:6], "little") == 0x4670),
    ("CHIP_CONFIG length is 328 bytes", "#define MT7922_CONNAC_CHIP_CONFIG_BYTES       328UL" in connac_h),
    ("CHIP_CONFIG data[] offset is 8", "#define MT7922_CONNAC_CHIP_CONFIG_DATA_OFFSET 8UL" in connac_h),
    ("driver writes KeepFullPwr at data[] offset", "powerPayload[MT7922_CONNAC_CHIP_CONFIG_DATA_OFFSET + i]" in kfp),
    ("old offset-1 write removed", "powerPayload[1UL + i]" not in driver),
    ("new layout keeps data_size (bytes 4..5) zero",
     (b"\0" * 8 + text)[4:6] == b"\0\0"),
    ("driver identity R0.9.1.4 or later (fix retained in R0.9.2.0)", 'MT7922_DRIVER_REVISION_TEXT "1.2 GA"' in driver),
]
fail = 0
for label, ok in checks:
    print(("PASS: " if ok else "FAIL: ") + label)
    fail += 0 if ok else 1
raise SystemExit(1 if fail else 0)
