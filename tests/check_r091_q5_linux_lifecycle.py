#!/usr/bin/env python3
# (c) Sigurd Fastenrath - 2026
"""R0.9.1.2 Q5 lifecycle and host-managed dual-band scan regression."""
from pathlib import Path
root = Path(__file__).resolve().parents[1]
driver = (root / "os2/MT7922.c").read_text(encoding="latin1")
dma = (root / "src/mt7922_dma.c").read_text(encoding="latin1")
loader = (root / "tools/MT7922FWLOAD.C").read_text(encoding="latin1")

def body(src, start, end):
    a = src.index(start)
    b = src.index(end, a)
    return src[a:b]

scan = body(driver, "static int DmaRunDualBandScan(", "#ifdef MT7922_HOST_TEST")
probe = body(driver, "static int DmaRunRxProbe(", "#ifdef MT7922_HOST_TEST")
poll = body(driver, "static int DmaPollRxDataEx(", "/* Return the Linux nl80211 band value")
recycle = body(driver, "static int DmaRecycleRxRing(", "static void DmaCaptureMcuRxSnapshot")
init = body(driver, "static ULONG DmaInitializeHardware(", "static USHORT HandlePciIoctl(")
operation = body(driver, "if (p->ulOperation == MT7922_FW_IOCTL_OP_RX_DUAL_BAND_SCAN)",
                  "if (p->ulOperation == MT7922_FW_IOCTL_OP_RX_PROBE")
checks = [
    ("operation 9 accepts the 5-60 second scan parameter range", "p->ulTimeoutMs < 5000UL" in operation and "p->ulTimeoutMs > 60000UL" in operation and "packet.ulTimeoutMs = 60000UL" in loader),
    ("operation 9 invokes the host-managed channel sweep", "rc = DmaRunDualBandScan(p, p->ulTimeoutMs);" in operation and "DmaRunRxProbe(&gDualBandChannelPacket" in scan),
    ("scan groups 2.4 GHz first and 5 GHz second, leaving channel 124 last", scan.index("1UL, 2UL, 3UL") < scan.index("36UL, 40UL, 44UL") < scan.index("124UL")),
    ("per-channel dwell is fixed and bounded to one second", "dwellMs = 1000UL" in scan),
    ("quiet channels are completed without aborting the full sweep", "rc = 0; /* R0.9.1.2: a completed dwell is success, even when quiet */" in poll and "++gDmaSweepSummary.ulChannelsCompleted;" in scan),
    ("Beacon frames are parsed and BSS entries are merged by BSSID+channel", "mt7922_rx_parse_beacon(rxData, length, &sweepInfo)" in poll and "gDualBandScanResults[i].channel == info->channel" in driver),
    ("every retune configures the band context; CHANNEL_SWITCH is opt-in afterwards", probe.count("DmaRxProbeConfigureSnifferContext(diag, channel, channelBand") == 2 and "MT7922_SCAN_FLAG_LEGACY_CHANNEL_SWITCH" in probe),
    ("initial monitor setup retains SNIFFER_ENABLE before initial SNIFFER_CONFIG", probe.index("DmaRxProbeSnifferEnable(diag)") < probe.index("DmaRxProbeConfigureSnifferContext")),
    ("DMA initialization allocates and validates descriptor/RX pools before exposing rings", "D32AllocMem(MT7922_DMA_DESC_POOL_BYTES" in init and "D32AllocMem(MT7922_DMA_RX_POOL_BYTES" in init and "mt7922_dma_init_descriptors" in init and "mt7922_dma_program_rings" in init and "MT7922_DMA_STAGE_BUS_MASTER_ENABLE" in init),
    ("Q5 ring 5 is populated with n-1 buffers and published by CPU_IDX", "ring->descriptor_count - 1UL" in dma and "rx_count != MT7922_DMA_RX_BUFFER_COUNT" in dma and "r->descriptor_count - 1UL" in dma),
    ("RX descriptors match Linux mt76 SD_LEN0-only posting", "mt76_dma_add_rx_buf()" in dma and "desc[idx].ctrl = (MT7922_DMA_RX_BUFFER_BYTES <<" in dma and "MT7922_DMA_DESC_LAST_SEC0;" not in dma),
    ("Q5 recycle returns consumed buffers and advances tail/head/CPU_IDX", "headDesc->buf0 = bufferBus;" in recycle and "tailDesc->buf0 = 0UL;" in recycle and "*headPtr = head;" in recycle and "*tailPtr = (tail + 1UL) % count;" in recycle and "MT7922_RING_REG_CPU_IDX, head" in recycle),
    ("Q5 validates DMA_DONE, length and buffer range before parsing/copying", "MT7922_DMA_DESC_DMA_DONE" in poll and "length > MT7922_DMA_RX_BUFFER_BYTES" in poll and "bufferBus < ringBus" in poll and "DmaSyncForCpu(rxData, length)" in poll),
    ("operation 9 no longer treats SCAN_DONE as proof of a successful scan", "DmaSendMcuCommand(MT7922_FW_CMD_START_HW_SCAN" not in scan and "DmaPollRxDataEx(diag, scanTimeoutMs, 1, 0UL, 1)" not in scan),
    ("q17 ownership remains fail-closed and DMA_IDX-gated", "if (!txDone) return -3;" in driver and "mt7922_mt76_txq_reclaim(queueState, dmaIndex, &reclaimed)" in driver),
    ("boot banner uses exact OS/2 wording and copyright is preserved", "MT7922 OS/2 WLAN Treiber" in driver and "(c) Sigurd Fastenrath - 2026" in driver),
]
failed=0
for label,ok in checks:
    print(("PASS: " if ok else "FAIL: ")+label)
    failed += not ok
print("R0.9.1.2 Q5/scan lifecycle checks: %s (%d checks)" % ("PASS" if not failed else "FAIL",len(checks)))
raise SystemExit(1 if failed else 0)
