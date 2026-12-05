#!/usr/bin/env python3
# (c) Sigurd Fastenrath - 2026
"""Linux SET_RX_PATH-on-start / CHANNEL_SWITCH-on-retune lifecycle."""
from pathlib import Path
r=Path(__file__).resolve().parents[1]; d=(r/'os2/MT7922.c').read_text(encoding='latin1'); b=(r/'os2/BUILD.CMD').read_text(encoding='latin1'); t=(r/'tests/test_driver_probe_host.c').read_text(encoding='latin1')
probe=d[d.index('static int DmaRunRxProbe'):d.index('#ifdef MT7922_HOST_TEST',d.index('static int DmaRunRxProbe'))]
checks=[
('SET_RX_PATH is issued once per monitor session',probe.count('DmaRxProbeSend(diag, MT7922_FW_CMD_SET_RX_PATH')==1 and 'if (setupMonitor)' in probe),
('R0.9.1.2: CHANNEL_SWITCH is opt-in (/CHSW); CNM retune is SNIFFER_CONFIG','MT7922_SCAN_FLAG_LEGACY_CHANNEL_SWITCH' in probe and 'DmaRxProbeSend(diag, MT7922_FW_CMD_CHANNEL_SWITCH' in d and 'payload[4] = 2U' in d),
('SNIFFER_CONFIG helper is invoked for initial setup and every retune',probe.count('DmaRxProbeConfigureSnifferContext(diag, channel, channelBand') == 2),
('SET_RX_PATH mask and CHANNEL_SWITCH stream count match Linux','payload[4] = 0x03U' in probe and 'payload[4] = 2U' in d),
('host test checks per-channel retune and band transition','2.4-to-5-GHz transition is a normal Sniffer context retune' in t and 'same-band 5-GHz retune also reconfigures the Sniffer context' in t),
('build notes describe the R0.9.1.2 retune order','SNIFFER_CONFIG is sent before CHANNEL_SWITCH' in b and 'every retune sends SNIFFER_ENABLE + SNIFFER_CONFIG' in b)]
for label,ok in checks: print(('PASS: ' if ok else 'FAIL: ')+label)
raise SystemExit(1 if not all(ok for _,ok in checks) else 0)
