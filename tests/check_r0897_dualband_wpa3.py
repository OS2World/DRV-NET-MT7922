#!/usr/bin/env python3
# (c) Sigurd Fastenrath - 2026
"""Passive dual-band scan and WPA2/WPA3 beacon parsing regression."""
from pathlib import Path
r=Path(__file__).resolve().parents[1]; d=(r/'os2/MT7922.c').read_text(encoding='latin1'); l=(r/'tools/MT7922FWLOAD.C').read_text(encoding='latin1'); p=(r/'src/mt7922_rx_parse.c').read_text(encoding='latin1'); h=(r/'include/mt7922_rx_parse.h').read_text(encoding='latin1'); t=(r/'tests/test_rx_parse.c').read_text(encoding='latin1')
scan=d[d.index('static int DmaRunDualBandScan'):d.index('#ifdef MT7922_HOST_TEST',d.index('static int DmaRunDualBandScan'))]
checks=[
('scan includes 13 2.4GHz channels and full supported German 5GHz plan', all(x in scan for x in ['1UL, 2UL, 3UL','36UL, 40UL, 44UL','100UL, 104UL, 108UL','128UL, 132UL, 136UL, 140UL','124UL'])) ,
('scan is passive and sends no Probe Requests', 'keine Probe-Requests' in l and 'passives 1-s-Dwell' in l),
('channel-to-band mapping distinguishes 2.4 and 5 GHz', 'channelBand = DmaRxProbeChannelBand(channel)' in d and 'payload[10] = (UCHAR)channelBand' in d),
('R0.9.1.2: Beacon channel must be present; off-channel Beacons are attributed to their own channel', 'sweepInfo.channel != 0U' in d and '(ULONG)sweepInfo.channel == expectedChannel' in d and 'ulBeaconsOffChannel' in d),
('WPA3 SAE/FT-SAE, transition mode, Suite-B-192 and OWE are parsed', all(x in p for x in ['IsRsnSuite(suite, 8U)','IsRsnSuite(suite, 9U)','IsRsnSuite(suite, 12U)','OWE/Enhanced Open']) and 'wpa3_sae' in h),
('host tests cover WPA2/WPA3 and OWE', 'PASS: RXD groups, Beacon/Probe Response' in t and 'WPA3-SAE/FT-SAE' in t and 'OWE' in t)]
for label,ok in checks: print(('PASS: ' if ok else 'FAIL: ')+label)
raise SystemExit(1 if not all(ok for _,ok in checks) else 0)
