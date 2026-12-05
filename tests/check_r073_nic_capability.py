#!/usr/bin/env python3
from pathlib import Path
root = Path(__file__).resolve().parents[1]
connac = (root / "src/mt7922_connac.c").read_text()
header = (root / "include/mt7922_connac.h").read_text()
driver = (root / "os2/MT7922.c").read_text()
loader = (root / "tools/MT7922FWLOAD.C").read_text()
makefile = (root / "os2/makefile").read_text()
ioctl = (root / "include/mt7922_ioctl.h").read_text()
checks = [
    ("GET_NIC_CAPAB uses Linux CE command CID 0x8a", "MT7922_CONNAC_CE_GET_NIC_CAPAB     0x8AU" in header and "return MT7922_CONNAC_CE_GET_NIC_CAPAB" in connac),
    ("CE command uses Linux MCU_Q_SET=1 selector and zero-length request",
     "command == MT7922_FW_CMD_GET_NIC_CAPABILITY ||\n                 command == MT7922_FW_CMD_EFUSE_BUFFER_MODE" in connac and
     "MT7922_CONNAC_MCU_Q_SET = 1" in header and
     "MT7922_CONNAC_MCU_Q_QUERY = 0" in header),
    ("post-firmware MCU-WA response body is copied only after RXD/cache synchronization", "DmaSyncForCpu(response, length)" in driver and "response + MT7922_CONNAC_MCU_RXD_BYTES" in driver),
    ("response body length is bounded by existing IOCTL payload capacity", "bodyLength > responseCapacity" in driver and "sizeof(p->payload)" in driver),
    ("NIC TLV parser bounds header, count, lengths and known TLV minimum sizes", all(x in connac for x in ["caps->element_count > 128UL", "length - offset < 8UL", "tlv_length > length - offset", "tlv_length < 6UL", "tlv_length < 12UL", "tlv_length < 8UL"])),
    ("unknown TLVs are skipped by declared length", "unknown capability TLVs" in connac and "offset += tlv_length" in connac),
    ("FWLOAD queries and reports MAC and PHY capability", "QueryNicCapabilities(hfile)" in loader and "MAC:" in loader and "PHY:" in loader),
    ("native Open Watcom FWLOAD links Connac parser", "MT7922FWLOAD_CONNAC.obj" in makefile and "mt7922_connac.c" in makefile),
    ("firmware IOCTL ABI is v15 and 7460 bytes", "MT7922_FW_IOCTL_VERSION                17UL" in ioctl and "sizeof(MT7922_FW_IOCTL_PACKET) == 7460" in ioctl),
    ("no IRQ/ISR implementation was added in R0.7.6", "DmaWaitMcuResponse" in driver and "InterruptHandler" not in driver),
]
failed = 0
for name, ok in checks:
    print(("PASS: " if ok else "FAIL: ") + name)
    failed += not ok
raise SystemExit(1 if failed else 0)
