#!/usr/bin/env python3
"""R0.9.1.2 host-orchestrated passive dual-band scan regression (Linux CNM retune)."""
from pathlib import Path
root = Path(__file__).resolve().parents[1]
driver = (root / "os2/MT7922.c").read_text(encoding="latin1")
loader = (root / "tools/MT7922FWLOAD.C").read_text(encoding="latin1")
fw = (root / "include/mt7922_fw.h").read_text(encoding="latin1")
connac = (root / "src/mt7922_connac.c").read_text(encoding="latin1")

def body(source, marker):
    start = source.index(marker)
    brace = source.index("{", start)
    depth = 0
    for pos in range(brace, len(source)):
        if source[pos] == "{": depth += 1
        elif source[pos] == "}":
            depth -= 1
            if depth == 0:
                return source[start:pos + 1]
    raise AssertionError("unterminated function: " + marker)

scan = body(driver, "static int DmaRunDualBandScan(")
probe = body(driver, "static int DmaRunRxProbe(")
checks = [
    ("active driver identity is R0.9.1.2", 'MT7922_DRIVER_REVISION_TEXT "1.2 GA"' in driver),
    ("operation 9 no longer submits firmware START_HW_SCAN", "DmaSendMcuCommand(MT7922_FW_CMD_START_HW_SCAN" not in scan and "DmaRunRxProbe(&gDualBandChannelPacket" in scan),
    ("scan runs per-channel passive monitor batches", "MT7922_FW_IOCTL_OP_RX_BEACON_SCAN_BATCH" in scan and "DmaRunRxProbe(&gDualBandChannelPacket" in scan),
    ("scan plan starts on 2.4 GHz and then switches once to 5 GHz", scan.index("1UL, 2UL, 3UL") < scan.index("36UL, 40UL, 44UL") and scan.count("UL,") >= 25),
    ("known q17 channel 124 remains last", scan.index("124UL") > scan.index("140UL")),
    ("each dwell is bounded to one second", "dwellMs = 1000UL" in scan),
    ("quiet channels do not abort the full scan", "rc = 0; /* R0.9.1.2: a completed dwell is success, even when quiet */" in driver and "ulChannelsCompleted" in scan),
    ("RX frames are parsed and BSS entries deduplicated by BSSID+channel", "mt7922_rx_parse_beacon(rxData, length, &sweepInfo)" in driver and "gDualBandScanResults[i].channel == info->channel" in driver),
    ("SNIFFER_CONFIG precedes the opt-in CHANNEL_SWITCH; initial context is configured after SNIFFER_ENABLE", probe.rindex("DmaRxProbeConfigureSnifferContext(diag, channel, channelBand") < probe.index("DmaRxProbeSendChannelSwitch(diag, channel, channelBand)") and probe.index("DmaRxProbeConfigureSnifferContext(diag, channel, channelBand") > probe.index("DmaRxProbeSnifferEnable(diag)")),
    ("SNIFFER_CONFIG uses a separate payload and cannot overwrite CHANNEL_SWITCH channel_band", "UCHAR payload[20]" in driver[driver.index("static int DmaRxProbeConfigureSnifferContext"):driver.index("static int DmaRunRxProbe")] and "payload[10] = snifferBand" in driver),
    ("band context is updated only after successful SNIFFER_CONFIG", "gDmaRuntime.rx_monitor_context_band = (ULONG)channelBand" in driver[driver.index("static int DmaRxProbeConfigureSnifferContext"):driver.index("static int DmaRunRxProbe")]),
    ("FWLOAD requests the 60-second scan parameter", "packet.ulTimeoutMs = 60000UL" in loader),
    ("FWLOAD prints per-channel transport and q5 descriptor/DMA diagnostics", "CHANNEL-TRANSPORT: channel=%lu" in loader and "Q5-DIAG: DESC_BASE=%08lX" in loader and "ulRxProbeDmaIndexAfter" in loader),
    ("Connac2 firmware scan command definitions remain available but are not the active operation-9 path", "MT7922_FW_CMD_START_HW_SCAN" in fw and "case MT7922_FW_CMD_START_HW_SCAN: return 0x03;" in connac),
]
failed = 0
for name, ok in checks:
    print(("PASS: " if ok else "FAIL: ") + name)
    failed += not ok
print("R0.9.1.2 scan checks: %s (%d checks)" % ("PASS" if not failed else "FAIL", len(checks)))
raise SystemExit(1 if failed else 0)
