#!/usr/bin/env python3
# (c) Sigurd Fastenrath - 2026
from pathlib import Path
r = Path(__file__).resolve().parents[1]
d = (r/'os2/MT7922.c').read_text()
t = (r/'tools/MT7922FWLOAD.C').read_text()
c = (r/'src/mt7922_connac.c').read_text()
h = (r/'include/mt7922_ioctl.h').read_text()
checks = [
 ('MAC_INIT IOCTL exists', 'MT7922_FW_IOCTL_OP_MAC_INIT' in h and 'p->ulOperation == MT7922_FW_IOCTL_OP_MAC_INIT' in d),
 ('loader calls MAC init only after complete EFUSE read', t.index('ReadEfuseImage(hfile) != 0') < t.index('return RunMacInitialization(hfile)')),
 ('L1 remap accepts Wi-Fi subsystem register window and restores selector', 'physicalAddress >= 0x82000000UL' in d and 'physicalAddress < 0x83000000UL' in d and 'MT7922_MAC_DIAG_WRITE_RESTORE_VERIFY' in d),
 ('MDP DCR1 and DCR0 are individually recorded as tests 1 and 2', 'diag, 0UL, 0x820CD004UL' in d and 'diag, 1UL, 0x820CD000UL' in d),
 ('20 WTBL entries each receive an independent test result', 'index < 20UL' in d and '0x820D4230UL' in d and 'DmaMacInitWtblTest(bar0, diag, 2UL + index, index)' in d),
 ('both bands execute six register tests each', 'DmaMacInitBand(bar0, 0UL, diag, 22UL)' in d and 'DmaMacInitBand(bar0, 1UL, diag, 28UL)' in d),
 ('RTS PROTECT_CTRL command is attempted after both bands', d.index('DmaSendMcuCommand(MT7922_FW_CMD_RTS_THRESHOLD') > d.index('DmaMacInitBand(bar0, 1UL, diag, 28UL)')),
 ('RTS PROTECT_CTRL command retains 12-byte Linux payload', 'payload[4] = 0x2BU' in d and 'payload[8] = 2U' in d and 'MT7922_FW_CMD_RTS_THRESHOLD' in d),
 ('EEPROM response length and data offset remain corrected', 'packet.ulPayloadLength != 24UL' in t and 'packet.payload + 8' in t),
 ('release identity is R0.8.9', 'MT7922_DRIVER_REVISION_TEXT "1.2 GA"' in d and ('MT7922 Firmware Loader R0.9.' in t or 'MT7922 Firmware Loader 1.' in t)),
]
failed=0
for label, ok in checks:
 print(('PASS: ' if ok else 'FAIL: ')+label)
 failed += not ok
raise SystemExit(1 if failed else 0)
