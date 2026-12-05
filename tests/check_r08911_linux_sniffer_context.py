#!/usr/bin/env python3
# (c) Sigurd Fastenrath - 2026
"""Linux monitor-context SNIFFER_CONFIG lifetime."""
from pathlib import Path
r=Path(__file__).resolve().parents[1]; d=(r/'os2/MT7922.c').read_text(encoding='latin1'); t=(r/'tests/test_driver_probe_host.c').read_text(encoding='latin1'); b=(r/'os2/BUILD.CMD').read_text(encoding='latin1'); m=(r/'Makefile.host').read_text(encoding='latin1')
helper=d[d.index('static int DmaRxProbeConfigureSnifferContext'):d.index('static int DmaRunRxProbe')]
probe=d[d.index('static int DmaRunRxProbe'):d.index('#ifdef MT7922_HOST_TEST',d.index('static int DmaRunRxProbe'))]
checks=[
('SNIFFER_CONFIG helper builds a complete band-specific TLV','payload[10] = snifferBand' in helper and 'payload[12] = (UCHAR)channel' in helper and 'payload[16] = 1U' in helper),
('SET_RX_PATH is once per monitor session',probe.count('DmaRxProbeSend(diag, MT7922_FW_CMD_SET_RX_PATH')==1),
('R0.9.1.2: every retune reconfigures the sniffer context (Linux CNM change_chanctx)',probe.count('DmaRxProbeConfigureSnifferContext(diag, channel, channelBand') == 2 and 'MT7922_SCAN_FLAG_NO_SNIFFER_REASSERT' in probe),
('context state is updated only after command success','if (rc != 0) return rc;' in helper and helper.index('if (rc != 0) return rc;') < helper.index('rx_monitor_context_band = (ULONG)channelBand')),
('host tests verify one config per retune including the band transition','same-band 5-GHz retune also reconfigures the Sniffer context' in t and '2.4-to-5-GHz transition is a normal Sniffer context retune' in t and '37x SNIFFER_ENABLE+CONFIG' in t),
('build documents initial setup and band transition order','SNIFFER_ENABLE precedes initial SNIFFER_CONFIG' in b and 'SNIFFER_CONFIG is sent before CHANNEL_SWITCH' in b),
('audit remains part of standard host checks','tests/check_r08911_linux_sniffer_context.py' in m)]
for label,ok in checks: print(('PASS: ' if ok else 'FAIL: ')+label)
raise SystemExit(1 if not all(ok for _,ok in checks) else 0)
