#!/usr/bin/env python3
"""R0.8.9.14 functional passive dual-band multi-BSS scan regression."""
from pathlib import Path
root = Path(__file__).resolve().parents[1]
driver = (root / "os2/MT7922.c").read_text(encoding="latin1")
scan = driver[driver.index("static int DmaRunDualBandScan("):driver.index("\n#ifdef MT7922_HOST_TEST", driver.index("static int DmaRunDualBandScan("))]
loader = (root / "tools/MT7922FWLOAD.C").read_text(encoding="latin1")
makefile = (root / "Makefile.host").read_text(encoding="latin1")
ioctl = (root / "include/mt7922_ioctl.h").read_text(encoding="latin1")
build = (root / "os2/BUILD.CMD").read_text(encoding="latin1")
baseline = (root / "protected_baseline/R08912/MT7922_R08912.c").read_text(encoding="latin1")

def function_body(source, marker):
    start = source.index(marker)
    brace = source.index("{", start)
    depth = 0
    for pos in range(brace, len(source)):
        if source[pos] == "{": depth += 1
        elif source[pos] == "}":
            depth -= 1
            if depth == 0: return source[start:pos + 1]
    raise ValueError("unterminated function")

followup_marker = "static int DmaLinuxMacChannelFollowup(ULONG channelBand,\n                                      MT7922_FW_IOCTL_PACKET *diag)\n{"
checks = [
    ("release identity is R0.8.9.14", 'MT7922_DRIVER_REVISION_TEXT "R0.8.9.14"' in driver and
     'MT7922 Firmware Loader.14' in loader),
    ("firmware IOCTL ABI remains v17 / 7460 bytes", "#define MT7922_FW_IOCTL_VERSION" in ioctl and "17UL" in ioctl and
     "MT7922_FW_IOCTL_PACKET_must_be_7460_bytes" in ioctl),
    ("per-channel batch operation 8 and driver-owned full-scan operation 9 are additive",
     "MT7922_FW_IOCTL_OP_RX_BEACON_SCAN_BATCH 8UL" in ioctl and
     "MT7922_FW_IOCTL_OP_RX_DUAL_BAND_SCAN 9UL" in ioctl and
     "DmaRunDualBandScan" in driver and
     "MT7922_FW_IOCTL_OP_RX_DUAL_BAND_SCAN" in loader),
    ("driver bounds the per-channel length-prefixed raw-frame batch and returns structured BSS records",
     "batchBytes + 2UL + length" in driver and "diag->payload[batchBytes++]" in driver and
     "mt7922_rx_parse_beacon(frame, frameLength, &info)" in driver and
     "sizeof(MT7922_RX_BEACON_INFO)" in loader),
    ("batch scan drains/recycles each completed RX descriptor", "DmaRecycleRxRing(5UL, tail, bufferBus)" in driver and
     "++diag->ulRxProbeRecycleCount" in driver),
    ("monitor context is tracked separately from session", "rx_monitor_context_valid" in driver and
     "rx_monitor_context_band" in driver and "setupSnifferContext" in driver),
    ("host regression checks 2.4-to-5-GHz context reconfiguration and same-band reuse",
     "2.4-to-5-GHz transition creates a new Sniffer channel context" in
     (root / "tests/test_driver_probe_host.c").read_text() and
     "same-band 5-GHz retune reuses context" in
     (root / "tests/test_driver_probe_host.c").read_text()),
    ("Sniffer config is repeated only for band/context transition", "gDmaRuntime.rx_monitor_context_band != (ULONG)channelBand" in driver),
    ("driver scan plan completes both bands before upper DFS channels and tries q17 channel 124 last",
     driver.index("36UL, 40UL, 44UL, 48UL,") < driver.index("1UL, 2UL, 3UL, 4UL") <
     driver.index("52UL, 56UL, 60UL, 64UL") < driver.index("124UL /* known q17 stall: last")),
    ("results are merged by BSSID and channel into one common list", "memcmp(table[i].info.bssid, info->bssid, 6U)" in loader and
     "table[i].info.channel == info->channel" in loader and "PrintScanBssTable(bssTable, bssCount)" in loader),
    ("full-scan result payload preserves first raw RX frame and structured BSS records",
     "gDualBandFirstRaw" in driver and "DmaDualBandPackResults" in driver and
     "MT7922_RX_FIRST_RAW.BIN" in loader and "MT7922_BSS_LIST.BIN" in loader),
    ("partial scan results are packed before returning a channel transport error",
     "memcpy(diag, &gDualBandChannelPacket, sizeof(*diag))" in scan and
     "DmaDualBandPackResults(diag, resultCount)" in scan and
     scan.index("DmaDualBandPackResults(diag, resultCount)", scan.index("if (rc != 0)")) <
     scan.index("return rc;", scan.index("if (rc != 0)"))),
    ("FWLOAD validates and saves partial BSS results before reporting scan failure",
     loader.index("SaveScanResultFile(\"MT7922_BSS_LIST.BIN\"") <
     loader.index("if (rc != 0 || packet.ulStatus != MT7922_FW_IOCTL_STATUS_OK)",
                  loader.index("static int RunHotspotBeaconScan"))),
    ("historical Linux regression audit is executed by make check",
     "tests/check_r08913_linux_full_path.py" in makefile),
    ("q5/MAC timing follow-up is byte-identical to protected R0.8.9.12 hardware baseline",
     function_body(driver, followup_marker) == function_body(baseline, followup_marker)),
    ("legacy single-frame RX_PROBE and RX_BEACON_SCAN remain available", "MT7922_FW_IOCTL_OP_RX_PROBE" in driver and "MT7922_FW_IOCTL_OP_RX_BEACON_SCAN      7UL" in ioctl),
    ("q17 fail-closed ownership policy remains in source", "DMA_IDX" in driver and "remains fail-closed" in driver and "DmaRecycleRxRing" in driver),
    ("build instructions identify R0.8.9.14, driver-owned scan and pending G14 validation",
     "R0.8.9.14" in build and "RX_DUAL_BAND_SCAN" in build and
     "R0.8.9.14 G14 hardware run remain pending" in build),
]
failed = 0
for name, ok in checks:
    print(("PASS: " if ok else "FAIL: ") + name)
    failed += not ok
print("R0.8.9.14 dual-band batch scan checks: %s (%d checks)" %
      ("PASS" if not failed else "FAIL", len(checks)))
raise SystemExit(1 if failed else 0)
