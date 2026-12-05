#!/usr/bin/env python3
# (c) Sigurd Fastenrath - 2026
"""Q5/Q17 ownership and host-managed dual-band scan regression."""
from pathlib import Path
r=Path(__file__).resolve().parents[1]; d=(r/'os2/MT7922.c').read_text(encoding='latin1'); h=(r/'include/mt7922_ioctl.h').read_text(encoding='latin1'); t=(r/'tests/test_driver_probe_host.c').read_text(encoding='latin1'); scan=d[d.index('static int DmaRunDualBandScan'):d.index('#ifdef MT7922_HOST_TEST',d.index('static int DmaRunDualBandScan'))]
checks=[
('q17 timeout remains DMA_IDX-gated and fail-closed','if (!txDone) return -3;' in d and 'mt7922_mt76_txq_reclaim(queueState, dmaIndex' in d),
('q5 timeline captures timer-spaced ring and descriptor state',all(x in h for x in ['ulRxProbeTimelineDmaIndex[8]','ulRxProbeTimelineCpuIndex[8]','ulRxProbeTimelineDescControl[8]']) and 'DmaRxDataSampleTimerCallback' in d),
('q5 timer reset preserves a completed frame before cleanup failure','Preserve a descriptor that completed at this boundary' in d and 'if (rc == 0 || rc == -5) rc = -8;' in d),
('q17 diagnostic retains previous successful channel-switch frame','gDmaLastGoodChannelSwitchFrame' in d and 'ulTxPreviousChannelSwitchFrameWords' in h),
('Q5 recycle success/failure counters are exposed','ulRxProbeRecycleCount' in h and 'ulRxProbeRecycleFailCount' in h),
('active operation 9 runs per-channel Q5 monitor sweeps, not firmware START_HW_SCAN','DmaRunRxProbe(&gDualBandChannelPacket' in scan and 'DmaSendMcuCommand(MT7922_FW_CMD_START_HW_SCAN' not in scan),
('scan channel list covers both bands and keeps channel 124 last', scan.index('1UL, 2UL, 3UL') < scan.index('36UL, 40UL, 44UL') < scan.index('124UL')),
('host tests cover DMA_IDX ownership and monitor band context','Linux mt76 DMA_IDX advance reclaims q17 even without descriptor DMA_DONE writeback' in t and '2.4-to-5-GHz transition is a normal Sniffer context retune' in t)]
for label,ok in checks: print(('PASS: ' if ok else 'FAIL: ')+label)
raise SystemExit(1 if not all(ok for _,ok in checks) else 0)
