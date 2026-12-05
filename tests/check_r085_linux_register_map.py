#!/usr/bin/env python3
# (c) Sigurd Fastenrath - 2026
from pathlib import Path
root = Path(__file__).resolve().parents[1]
reg = (root / "src/mt7922_regmap.c").read_text()
hdr = (root / "include/mt7922_regmap.h").read_text()
driver = (root / "os2/MT7922.c").read_text()
ioctl = (root / "include/mt7922_ioctl.h").read_text()
loader = (root / "tools/MT7922FWLOAD.C").read_text()
checks = [
    ("Linux fixed-map entries for WTBL, MDP, both bands are present",
     all(x in reg for x in ("0x820D0000UL, 0x30000UL", "0x820CD000UL, 0x0F000UL",
                            "0x820E4000UL, 0x21000UL", "0x820F4000UL, 0xA1000UL",
                            "0x820FD000UL, 0xA4800UL"))),
    ("resolver implements direct, fixed and Linux L1-fallback regions",
     all(x in reg for x in ("physical < 0x00100000UL", "MT7922_REGMAP_ACCESS_FIXED",
                            "physical >= 0x18000000UL", "physical >= 0x70000000UL",
                            "physical >= 0x7C000000UL"))),
    ("MDP/WTBL/band diagnostic reads use the Linux resolver",
     "mt7922_regmap_resolve(physicalAddress, &mappedOffset, &accessType)" in driver and
     "if (accessType != MT7922_REGMAP_ACCESS_L1)" in driver),
    ("fixed-map writes target the translated BAR0 offset directly",
     "target = (volatile ULONG *)((char *)bar0Linear + mappedOffset);" in driver and
     "*target = value;" in driver),
    ("SWDEF MODE uses correct MT792x register and NORMAL value",
     "MT7922_SWDEF_MODE_REG                  0x0041F23CUL" in
       (root / "include/mt7922_regs_R005_reference.h").read_text() and
     "MT7922_SWDEF_NORMAL_MODE               0x00000000UL" in
       (root / "include/mt7922_regs_R005_reference.h").read_text()),
    ("SWDEF fixed-map write/readback occurs before TOP ownership",
     driver.index("DmaSetFirmwareNormalMode(gDmaRuntime.bar0_linear, diag)") <
       driver.index("gDmaRuntime.top_ownership_attempted = 1")),
    ("SWDEF failure has an explicit IOCTL result",
     "MT7922_FW_IOCTL_STATUS_SWDEF_FAIL" in ioctl and
     "if (packet.ulStatus == MT7922_FW_IOCTL_STATUS_SWDEF_FAIL)" in loader),
    ("ABI v17 carries SWDEF and per-test mapping diagnostics",
     "MT7922_FW_IOCTL_VERSION                17UL" in ioctl and
     "sizeof(MT7922_FW_IOCTL_PACKET) == 7460" in ioctl and
     "ulMacInitTestMappedOffset[MT7922_MAC_INIT_TEST_COUNT]" in ioctl and
     "ulMacInitTestAccessType[MT7922_MAC_INIT_TEST_COUNT]" in ioctl),
    ("loader prints mapped BAR0 offsets for each of the 35 results",
     "map=%s BAR0+0x%05lX" in loader and
     "RegAccessTypeName(packet->ulMacInitTestAccessType[i])" in loader),
    ("WTBL command retains Linux ADM_COUNT_CLEAR bit 12 and polling order",
     "| (1UL << 12)" in driver and
     driver.index("MT7922_MAC_DIAG_WTBL_WAIT_PRE") <
       driver.index("MT7922_MAC_DIAG_WTBL_WAIT_DONE")),
    ("35-result sequence and independent RTS attempt remain in place",
     "MT7922_MAC_INIT_TEST_COUNT              35UL" in ioctl and
     "DmaSendMcuCommand(MT7922_FW_CMD_RTS_THRESHOLD" in driver),
]
failed = 0
for name, ok in checks:
    print(("PASS: " if ok else "FAIL: ") + name)
    failed += not ok
raise SystemExit(1 if failed else 0)
