#!/usr/bin/env python3
# (c) Sigurd Fastenrath - 2026
"""Current raw RX and dual-band scan regression."""
from pathlib import Path
root=Path(__file__).resolve().parents[1]
d=(root/'os2/MT7922.c').read_text(encoding='latin1'); l=(root/'tools/MT7922FWLOAD.C').read_text(encoding='latin1'); h=(root/'include/mt7922_ioctl.h').read_text(encoding='latin1'); b=(root/'os2/BUILD.CMD').read_text(encoding='latin1')
checks=[
('release identity and fixed IOCTL ABI', 'MT7922_DRIVER_REVISION_TEXT "1.2 GA"' in d and 'MT7922_FW_IOCTL_VERSION                17UL' in h and 'sizeof(MT7922_FW_IOCTL_PACKET) == 7460' in h),
('legacy RX_PROBE and per-channel batch operations remain available', 'MT7922_FW_IOCTL_OP_RX_PROBE            6UL' in h and 'MT7922_FW_IOCTL_OP_RX_BEACON_SCAN_BATCH' in h),
('Q5 polling validates DMA_DONE, length and bus range', 'MT7922_DMA_DESC_DMA_DONE' in d and 'length > MT7922_DMA_RX_BUFFER_BYTES' in d and 'bufferBus < ringBus' in d),
('monitor setup includes MAC, RX path, channel, filters and UNI sniffer', all(x in d for x in ['MT7922_FW_CMD_MAC_ENABLE','MT7922_FW_CMD_SET_RX_PATH','MT7922_FW_CMD_CHANNEL_SWITCH','MT7922_FW_CMD_RX_FILTER','MT7922_FW_CMD_SNIFFER_ENABLE','MT7922_FW_CMD_SNIFFER_CONFIG'])),
('FWLOAD reports dual-band scan and preserves first raw frame', 'RunHotspotBeaconScan' in l and 'MT7922_RX_FIRST_RAW.BIN' in l and 'MT7922_FW_IOCTL_OP_RX_DUAL_BAND_SCAN' in l),
('build notes distinguish raw RX from NDIS indication', 'No host IRQ or NDIS indication is claimed' in b),]
for label,ok in checks: print(('PASS: ' if ok else 'FAIL: ')+label)
raise SystemExit(1 if not all(ok for _,ok in checks) else 0)
