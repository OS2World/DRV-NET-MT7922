#!/usr/bin/env python3
# (c) Sigurd Fastenrath - 2026
"""R0.9.1.1 channel-scan transport diagnostics regression."""
from pathlib import Path
root = Path(__file__).resolve().parents[1]
loader = (root / "tools/MT7922FWLOAD.C").read_text(encoding="latin1")
driver = (root / "os2/MT7922.c").read_text(encoding="latin1")
scan_start = driver.index("static int DmaRunDualBandScan(")
scan_end = driver.index("#ifdef MT7922_HOST_TEST", scan_start)
scan = driver[scan_start:scan_end]
checks = [
    ("operation 9 no longer emits START_HW_SCAN or CANCEL_HW_SCAN", "DmaSendMcuCommand(MT7922_FW_CMD_START_HW_SCAN" not in scan and "DmaSendMcuCommand(MT7922_FW_CMD_CANCEL_HW_SCAN" not in scan),
    ("scan issues one bounded per-channel RX_BEACON_SCAN_BATCH operation", "MT7922_FW_IOCTL_OP_RX_BEACON_SCAN_BATCH" in scan and "dwellMs = 1000UL" in scan),
    ("driver copies the last channel's q5 diagnostics into the operation-9 result", "memcpy(diag, &gDualBandChannelPacket, sizeof(*diag))" in scan),
    ("FWLOAD reports actual last channel and MCU command", "CHANNEL-TRANSPORT: channel=%lu last-command=%s" in loader),
    ("FWLOAD reports q5 ring base, size, CPU/DMA indices and descriptor state", all(x in loader for x in ["Q5-DIAG: DESC_BASE=%08lX", "ulRxProbeRingSize", "ulRxProbeCpuIndexAfter", "ulRxProbeDmaIndexAfter", "ulRxProbeLastDescControl"])),
    ("FWLOAD preserves first raw received frame and structured BSS result", "MT7922_RX_FIRST_RAW.BIN" in loader and "MT7922_BSS_LIST.BIN" in loader),
]
failed=0
for label,ok in checks:
    print(("PASS: " if ok else "FAIL: ")+label)
    failed += not ok
print("R0.9.1.1 scan transport diagnostics: %s (%d checks)" % ("PASS" if not failed else "FAIL",len(checks)))
raise SystemExit(1 if failed else 0)
