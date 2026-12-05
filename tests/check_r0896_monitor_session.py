#!/usr/bin/env python3
# (c) Sigurd Fastenrath - 2026
"""Monitor session and per-band context lifetime regression."""
from pathlib import Path
r=Path(__file__).resolve().parents[1]; d=(r/'os2/MT7922.c').read_text(encoding='latin1'); h=(r/'include/mt7922_ioctl.h').read_text(encoding='latin1'); t=(r/'tests/test_driver_probe_host.c').read_text(encoding='latin1'); l=(r/'tools/MT7922FWLOAD.C').read_text(encoding='latin1')
probe=d[d.index('static int DmaRunRxProbe'):d.index('#ifdef MT7922_HOST_TEST',d.index('static int DmaRunRxProbe'))]
checks=[
('monitor session and band context are separate runtime state', 'int rx_monitor_session_ready;' in d and 'int rx_monitor_context_valid;' in d and 'rx_monitor_context_band' in d),
('SET_RX_PATH is once per monitor session', probe.count('DmaRxProbeSend(diag, MT7922_FW_CMD_SET_RX_PATH')==1 and 'if (setupMonitor)' in probe),
('R0.9.1.2: SNIFFER context is refreshed on every retune (Linux CNM change_chanctx)', probe.count('DmaRxProbeConfigureSnifferContext(diag, channel, channelBand') == 2 and 'MT7922_SCAN_FLAG_NO_SNIFFER_REASSERT' in probe),
('R0.9.1.2: retunes use SNIFFER_ENABLE+SNIFFER_CONFIG; CHANNEL_SWITCH only with /CHSW', 'every retune sends SNIFFER_ENABLE + SNIFFER_CONFIG' in (r/'os2/BUILD.CMD').read_text(encoding='latin1')),
('DMA runtime reset clears monitor session/context', 'memset(&gDmaRuntime, 0, sizeof(gDmaRuntime));' in d),
('host tests verify per-channel context retune and re-entry', '2.4-to-5-GHz transition is a normal Sniffer context retune' in t and 'same-band 5-GHz retune also reconfigures the Sniffer context' in t and 'new DMA session re-enters monitor mode' in t),
('FWLOAD retains BSS and q17 diagnostics', 'q17 CPU=' in l and 'MT7922_BSS_LIST.BIN' in l),
('firmware IOCTL ABI remains v17/7460 bytes', 'MT7922_FW_IOCTL_VERSION                17UL' in h and 'sizeof(MT7922_FW_IOCTL_PACKET) == 7460' in h)]
for label,ok in checks: print(('PASS: ' if ok else 'FAIL: ')+label)
raise SystemExit(1 if not all(ok for _,ok in checks) else 0)
