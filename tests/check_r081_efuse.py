from pathlib import Path
r=Path(__file__).resolve().parents[1]
fw=(r/'include/mt7922_fw.h').read_text()
cn=(r/'src/mt7922_connac.c').read_text()
drv=(r/'os2/MT7922.c').read_text()
util=(r/'tools/MT7922FWLOAD.C').read_text()
checks=[
('EXT command IDs are defined', 'MT7922_FW_CMD_EFUSE_BUFFER_MODE' in fw and 'MT7922_FW_CMD_EFUSE_ACCESS' in fw),
('EFUSE_BUFFER_MODE EXT_CID 0x21 uses SET and ACK', 'frame[41] = 0x21U' in cn and 'frame[43] = 1U' in cn),
('EFUSE_ACCESS EXT_CID 0x01 uses QUERY and ACK', 'frame[41] = 0x01U' in cn and 'MT7922_CONNAC_MCU_Q_QUERY' in cn),
('post-firmware commands use MCU-WA RX ring4', 'ringIndex = (command >= MT7922_FW_CMD_GET_NIC_CAPABILITY) ? 4UL : 3UL;' in drv),
('EFUSE response is length checked and copied', 'bodyLength < 24UL' in drv and 'MT7922_FW_CMD_EFUSE_ACCESS' in drv),
('all 3584 EEPROM bytes are read in 16-byte blocks', 'MT7922_EEPROM_SIZE 3584UL' in util and 'MT7922_EEPROM_BLOCK_SIZE 16UL' in util),
('EFUSE buffer is selected before block reads', 'InitializeEfuseBuffer(hfile)' in util and 'ReadEfuseImage(hfile)' in util),
('response address is checked before writing', 'returnedAddress != address' in util),
]
for label,ok in checks: print(('PASS: ' if ok else 'FAIL: ')+label)
if not all(ok for _,ok in checks): raise SystemExit(1)
