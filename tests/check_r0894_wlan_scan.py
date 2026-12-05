#!/usr/bin/env python3
# (c) Sigurd Fastenrath - 2026
"""R0.8.9.13 dual-band passive Beacon scan and WPA2/WPA3 RSN parser checks."""
from pathlib import Path

root = Path(__file__).resolve().parents[1]
driver = (root / "os2/MT7922.c").read_text(encoding="latin1")
connac = (root / "src/mt7922_connac.c").read_text(encoding="latin1")
ioctl = (root / "include/mt7922_ioctl.h").read_text(encoding="latin1")
parser = (root / "src/mt7922_rx_parse.c").read_text(encoding="latin1")
parser_h = (root / "include/mt7922_rx_parse.h").read_text(encoding="latin1")
loader = (root / "tools/MT7922FWLOAD.C").read_text(encoding="latin1")
makefile = (root / "os2/makefile").read_text(encoding="latin1")
host_make = (root / "Makefile.host").read_text(encoding="latin1")

checks = [
    ("R0.8.9.13 retains beacon-scan operation and firmware ABI v17/7460 bytes",
     'MT7922_DRIVER_REVISION_TEXT "1.2 GA"' in driver and
     "MT7922_FW_IOCTL_OP_RX_BEACON_SCAN      7UL" in ioctl and
     "MT7922_FW_IOCTL_VERSION                17UL" in ioctl and
     "sizeof(MT7922_FW_IOCTL_PACKET) == 7460" in ioctl),
    ("legacy RX_PROBE remains separate from the Beacon/Probe-Response scanner",
     "MT7922_FW_IOCTL_OP_RX_PROBE            6UL" in ioctl and
     "MT7922_FW_IOCTL_OP_RX_PROBE ||" in driver and
     "p->ulOperation == MT7922_FW_IOCTL_OP_RX_BEACON_SCAN" in driver),
    ("beacon parser preserves Linux RXD group ordering and monitor Group 5 RCPI",
     "MT7922_RXD_GROUP4" in parser and "MT7922_RXD_GROUP1" in parser and
     "MT7922_RXD_GROUP2" in parser and "MT7922_RXD_GROUP3" in parser and
     "MT7922_RXD_GROUP5" in parser and "rcpiOffset = frameOffset + 24UL" in parser),
    ("RSN parser identifies WPA2 PSK and WPA2 Enterprise AKMs",
     "IsRsnSuite(suite, 2U)" in parser and
     "IsRsnSuite(suite, 1U)" in parser and
     "wpa2_enterprise" in parser_h),
    ("RSN parser identifies WPA3 SAE, FT-SAE and transition mode",
     "IsRsnSuite(suite, 8U)" in parser and
     "IsRsnSuite(suite, 9U)" in parser and
     "WPA2/WPA3-Personal (PSK+SAE)" in parser),
    ("RSN parser identifies WPA3 Enterprise Suite-B-192, OWE and PMF flags",
     "IsRsnSuite(suite, 12U)" in parser and
     "IsRsnSuite(suite, 18U)" in parser and
     "0x0080U" in parser and "0x0040U" in parser and
     "mt7922_rx_pmf_name" in parser_h),
    ("firmware-owned full scan carries the complete German 2.4/5-GHz passive channel list",
     "MT7922_FW_IOCTL_OP_RX_DUAL_BAND_SCAN" in driver and
     "static const MT7922_FW_U8 channels[32]" in connac and
     "request[158] = 4U" in connac and "request[159] = 32U" in connac),
    ("FWLOAD prints RSN security classification and PMF separately",
     "mt7922_rx_security_name(&beacon)" in loader and
     "mt7922_rx_cipher_name(&beacon)" in loader and
     "mt7922_rx_pmf_name(&beacon)" in loader),
    ("native SYS and FWLOAD both link the shared RXD parser",
     "mt7922_rx_parse.obj" in makefile and
     "MT7922FWLOAD_RX.obj" in makefile and
     "src/mt7922_rx_parse.c" in host_make),
    ("host C89 suite includes dedicated RXD/Beacon parser tests",
     "test_rx_parse" in host_make and
     "tests/check_r0894_wlan_scan.py" in host_make),
]
failed = 0
for label, ok in checks:
    print(("PASS: " if ok else "FAIL: ") + label)
    failed += not ok
raise SystemExit(1 if failed else 0)
