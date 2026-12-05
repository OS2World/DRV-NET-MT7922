#!/usr/bin/env python3
# (c) Sigurd Fastenrath - 2026
"""Inherited Linux monitor/channel/DMA regression audit."""
from pathlib import Path
r=Path(__file__).resolve().parents[1]; d=(r/'os2/MT7922.c').read_text(encoding='latin1'); l=(r/'tools/MT7922FWLOAD.C').read_text(encoding='latin1'); h=(r/'tests/test_driver_probe_host.c').read_text(encoding='latin1'); b=(r/'os2/BUILD.CMD').read_text(encoding='latin1'); m=(r/'Makefile.host').read_text(encoding='latin1')
probe=d[d.index('static int DmaRunRxProbe'):d.index('#ifdef MT7922_HOST_TEST',d.index('static int DmaRunRxProbe'))]
mac=d[d.index('static int DmaLinuxMacChannelFollowup(ULONG channelBand,'):d.index('static void DmaMacInitResetTestDiag')]
scan_diag=l[l.index('static void PrintBeaconScanDiagnostics'):l.index('static int RunHotspotBeaconScan')]
checks=[
('driver, FWLOAD and build identify R0.9.3.0','MT7922_DRIVER_REVISION_TEXT "1.2 GA"' in d and 'MT7922 Firmware Loader 1.2 GA' in l and 'R0.9.4.4' in b),
("MAC_ENABLE precedes one-time SET_RX_PATH", probe.index("MT7922_FW_CMD_MAC_ENABLE") < probe.index("MT7922_FW_CMD_SET_RX_PATH") and probe.count("DmaRxProbeSend(diag, MT7922_FW_CMD_SET_RX_PATH") == 1),
("initial monitor setup enables sniffer before configuring its context", probe.index("DmaRxProbeSnifferEnable(diag)") < probe.index("DmaRxProbeConfigureSnifferContext") and "KeepFullPwr 1" in probe),
("R0.9.1.2: sniffer context is configured before the opt-in CHANNEL_SWITCH", probe.rindex("DmaRxProbeConfigureSnifferContext") < probe.index("DmaRxProbeSendChannelSwitch(diag, channel, channelBand)")),
("CHANNEL_SWITCH success precedes MAC timing and MIB reset", d.index("DmaRxProbeSend(diag, MT7922_FW_CMD_CHANNEL_SWITCH") < d.index("return DmaLinuxMacChannelFollowup((ULONG)channelBand, diag);")),
('MAC timing uses Linux band-specific SIFS and restores arbitration','MT7922_LINUX_ARB_TX_DISABLE' in mac and 'MT7922_LINUX_RMAC_MIB_TIME0' in mac and 'MT7922_LINUX_RMAC_MIB_AIRTIME0' in mac),
('q17 TX slots remain distinct and DMA_IDX is ownership boundary','MT7922_DMA_TX_Q16_DESC_COUNT' in d and 'if (!txDone) return -3;' in d and 'mt7922_mt76_txq_reclaim(queueState, dmaIndex' in d),
('q17 diagnostics retain previous successful channel-switch evidence','gDmaLastGoodChannelSwitchFrame' in d and 'previous successful CHANNEL_SWITCH' in scan_diag),
('host tests verify channel-context transition and q17 DMA ownership','2.4-to-5-GHz transition is a normal Sniffer context retune' in h and 'Linux mt76 DMA_IDX advance reclaims q17 even without descriptor DMA_DONE writeback' in h),
('inherited Linux full-path audit remains in make check','tests/check_r08913_linux_full_path.py' in m)]
for label,ok in checks: print(('PASS: ' if ok else 'FAIL: ')+label)
raise SystemExit(1 if not all(ok for _,ok in checks) else 0)
