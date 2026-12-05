#!/usr/bin/env python3
"""R0.6.1 regression: preserve the upstream Linux MT7921/MT7922 default prefetch profile."""
from pathlib import Path
import re

root = Path(__file__).resolve().parents[1]
driver = (root / "os2/MT7922.c").read_text()
dma = (root / "src/mt7922_dma.c").read_text()
fwload = (root / "tools/MT7922FWLOAD.C").read_text()
test = (root / "tests/test_driver_probe_host.c").read_text()
makefile = (root / "Makefile.host").read_text()

profile = [
    ("MT7922_RX_RING0_EXT_CTRL", "0x00000004UL"),
    ("MT7922_RX_RING2_EXT_CTRL", "0x00400004UL"),
    ("MT7922_RX_RING3_EXT_CTRL", "0x00800004UL"),
    ("MT7922_RX_RING4_EXT_CTRL", "0x00C00004UL"),
    ("MT7922_RX_RING5_EXT_CTRL", "0x01000004UL"),
    ("MT7922_TX_RING0_EXT_CTRL", "0x01400004UL"),
    ("MT7922_TX_RING1_EXT_CTRL", "0x01800004UL"),
    ("MT7922_TX_RING2_EXT_CTRL", "0x01C00004UL"),
    ("MT7922_TX_RING3_EXT_CTRL", "0x02000004UL"),
    ("MT7922_TX_RING4_EXT_CTRL", "0x02400004UL"),
    ("MT7922_TX_RING5_EXT_CTRL", "0x02800004UL"),
    ("MT7922_TX_RING6_EXT_CTRL", "0x02C00004UL"),
    ("MT7922_TX_RING16_EXT_CTRL", "0x03400004UL"),
    ("MT7922_TX_RING17_EXT_CTRL", "0x03800004UL"),
]
assignments = dict((int(i), (name, value)) for i, name, value in re.findall(
    r"prefetchOffset\[(\d+)\]\s*=\s*(MT7922_[A-Z0-9_]+);\s*prefetchValue\[\1\]\s*=\s*(0x[0-9A-Fa-f]+UL);", driver))
expected_assignments = {i: pair for i, pair in enumerate(profile)}
checks = [
    ("driver documents Linux MT7921/MT7922 default prefetch dispatch", "falls through to its default profile" in driver and "MT7902, MT7925 and MT7927" in driver),
    ("all 14 Linux default RX/TX extension assignments match the exact ordered register/value pairs", assignments == expected_assignments and "for (i = 0; i < 14UL; ++i)" in driver and "DmaMmioWrite32(gDmaRuntime.bar0_linear, prefetchOffset[i], prefetchValue[i])" in driver and "actual != prefetchValue[i]" in driver),
    ("TX0 queue setup still performs the preliminary Linux 0x4 write", "write32(context, MT7922_TX_RING0_EXT_CTRL, 0x00000004UL)" in dma),
    ("host integration verifies all 14 MT792x prefetch assignments", "all 14 MT792x RX/TX prefetch assignments match Linux reference" in test),
    ("all 14 extension registers remain available to q17 forensic snapshots", "static const ULONG gRingExtOffsets[14]" in driver and "ulRingExtSnapshotValidMask" in driver),
    ("FWLOAD reports the default profile and compares q17 extension against 0x03800004", "Linux mt792x_dma_prefetch() default profile" in fwload and "expected=0x03800004" in fwload and "profile-match=%s" in fwload),
    ("R0.6.1 prefetch regression is part of the standard host test target", "tests/check_r061_mt792x_prefetch_policy.py" in makefile),
]
failed = 0
for label, ok in checks:
    print(("PASS: " if ok else "FAIL: ") + label)
    failed += not ok
raise SystemExit(1 if failed else 0)
