#!/usr/bin/env python3
# (c) Sigurd Fastenrath - 2026
"""Linux-aligned monitor command layout and response semantics."""
from pathlib import Path
r=Path(__file__).resolve().parents[1]; d=(r/'os2/MT7922.c').read_text(encoding='latin1'); c=(r/'src/mt7922_connac.c').read_text(encoding='latin1'); h=(r/'include/mt7922_connac.h').read_text(encoding='latin1')
helper=d[d.index('static int DmaRxProbeConfigureSnifferContext'):d.index('static int DmaRunRxProbe')]
probe=d[d.index('static int DmaRunRxProbe'):d.index('#ifdef MT7922_HOST_TEST',d.index('static int DmaRunRxProbe'))]
checks=[
('UNI SNIFFER config uses ch_band 1/2 from nl80211 band', 'snifferBand = (UCHAR)(channelBand + 1)' in probe and 'payload[10] = snifferBand' in helper),
('RX_FILTER is fire-and-forget while SNIFFER commands await ACK', 'MT7922_FW_CMD_RX_FILTER, payload, 68UL, 0' in probe and 'MT7922_FW_CMD_SNIFFER_ENABLE, payload,' in d and 'DmaRxProbeSnifferEnable(diag)' in probe and 'MT7922_FW_CMD_SNIFFER_CONFIG, payload' in helper and 'sizeof(payload), 1' in helper),
('initial monitor order is enable, KeepFullPwr, then sniffer channel context', probe.index('DmaRxProbeSnifferEnable(diag)') < probe.index('KeepFullPwr 1') < probe.rindex('DmaRxProbeConfigureSnifferContext')),
('R0.9.1.2: every retune configures the sniffer context; legacy CHANNEL_SWITCH only after it', probe.count('DmaRxProbeConfigureSnifferContext(diag, channel, channelBand') == 2 and probe.rindex('DmaRxProbeConfigureSnifferContext') < probe.index('DmaRxProbeSendChannelSwitch(diag, channel, channelBand)')),
('RX filter enables monitor frames and clears DROP_OTHER_BEACON', 'payload[8] = 0x64U' in probe and 'MT7921_FIF_BIT_CLR' in probe),
('Connac builders retain UNI SNIFFER framing', 'MT7922_CONNAC_UNI_SNIFFER' in c and 'MT7922_CONNAC_MCU_UNI_TXD_BYTES   48UL' in h)]
for label,ok in checks: print(('PASS: ' if ok else 'FAIL: ')+label)
raise SystemExit(1 if not all(ok for _,ok in checks) else 0)
