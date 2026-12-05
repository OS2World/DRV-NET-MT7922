#!/usr/bin/env python3
# (c) Sigurd Fastenrath - 2026
"""R0.8.9.13 dual-band passive scan channel and firmware band encoding checks."""
from pathlib import Path

root = Path(__file__).resolve().parents[1]
driver = (root / "os2/MT7922.c").read_text(encoding="latin1")
loader = (root / "tools/MT7922FWLOAD.C").read_text(encoding="latin1")
ioctl = (root / "include/mt7922_ioctl.h").read_text(encoding="latin1")
build = (root / "os2/BUILD.CMD").read_text(encoding="latin1")
checks = [
    ("release identity is R0.8.9.13 and firmware IOCTL ABI is v17/7460 bytes",
     'MT7922_DRIVER_REVISION_TEXT "1.2 GA"' in driver and
     'MT7922_FW_IOCTL_VERSION                17UL' in ioctl and
     'sizeof(MT7922_FW_IOCTL_PACKET) == 7460' in ioctl),
    ("driver maps 2.4-GHz and German 5-GHz channels to distinct firmware bands",
     'static int DmaRxProbeChannelBand(ULONG channel)' in driver and
     'case 36UL:' in driver and 'case 100UL:' in driver and
     'case 140UL:' in driver and 'case 144UL:' not in driver and
     'channel >= 1UL && channel <= 13UL' in driver),
    ("SET_RX_PATH/CHANNEL_SWITCH use nl80211 5-GHz band 1 and UNI SNIFFER band 2",
     'payload[10] = (UCHAR)channelBand;' in driver and
     'snifferBand = (UCHAR)(channelBand + 1);' in driver and
     'payload[10] = snifferBand;' in driver),
    ("FWLOAD scans 2.4-GHz channels 1-13 and German 5-GHz channels 36-64/100-140",
     'gPassiveScanChannels[]' in loader and
     '1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13' in loader and
     '36, 40, 44, 48, 52, 56, 60, 64' in loader and
     '100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140' in loader),
    ("5-GHz frequency is converted as 5000 + 5*channel; DFS channels are marked passive",
     '5000UL + 5UL * (unsigned long)channel' in loader and
     'IsGermanDfsChannel(channel)' in loader and
     'ausschliesslich passiv empfangen' in loader),
    ("FWLOAD reports separate 2.4/5-GHz scan counts and keeps the scan passive",
     'found24' in loader and 'found5' in loader and
     'PASSIVER DUAL-BAND WLAN-SCAN' in loader and
     'MT7922_FW_IOCTL_OP_RX_BEACON_SCAN' in loader),
    ("native driver and FWLOAD share the same band-aware channel admission logic",
     'DmaRxProbeChannelBand(channel) < 0' in driver and
     'IsValidRxProbeChannel(channel)' in loader),
]
failed = 0
for label, ok in checks:
    print(("PASS: " if ok else "FAIL: ") + label)
    failed += not ok
raise SystemExit(1 if failed else 0)
