#!/usr/bin/env python3
from pathlib import Path

root = Path(__file__).resolve().parents[1]
regs = (root / "include/mt7922_regs_R005_reference.h").read_text()
header = (root / "include/mt7922_ioctl.h").read_text()
driver = (root / "os2/MT7922.c").read_text()
loader = (root / "tools/MT7922FWLOAD.C").read_text()
host = (root / "tests/test_driver_probe_host.c").read_text()
makefile = (root / "Makefile.host").read_text()

init_start = driver.index("static ULONG DmaInitializeHardware(")
init_end = driver.index("static USHORT HandlePciIoctl(", init_start)
init = driver[init_start:init_end]
helper_start = driver.index("static int DmaEnsureFirmwareOwnership(", driver.index("static int DmaAcquireOwnership("))
helper_end = driver.index("static void DmaReportState(", helper_start)
helper = driver[helper_start:helper_end]
handler_start = driver.index("static USHORT HandleFirmwareIoctl(")
handler_end = driver.index("static int DmaAcquireOwnership(", handler_start)
handler = driver[handler_start:handler_end]
probe = init.index("DmaPciePowerControl(gDmaRuntime.bar0_linear, p)")
chipid = init.index("DmaReadL1Register(gDmaRuntime.bar0_linear, MT7922_HW_CHIPID")
bound = init.index("if (hwChipId == MT7922_HW_CHIPID_MT7920_COMPAT)")
revision = init.index("DmaReadL1Register(gDmaRuntime.bar0_linear, MT7922_HW_REV")
wfsys = init.index("DmaResetWfsys(gDmaRuntime.bar0_linear)")
ring_program = init.index("mt7922_dma_program_rings(")
ownership_call = handler.index("DmaEnsureFirmwareOwnership(p)")
mcu_send = handler.index("DmaSendMcuCommand(command", ownership_call)
scatter_send = handler.index("DmaSendFirmwareScatter(p->payload", ownership_call)


checks = [
    ("ASIC register addresses match Linux L1 register definitions",
     all(x in regs for x in ["0x70010020UL", "0x70010200UL", "0x70010204UL"])),
    ("PCIe LPCTL, ASIC identity and WFSYS reset precede complete ring programming",
     probe < chipid < bound < revision < wfsys < ring_program and
     "DmaEnsureFirmwareOwnership(p)" not in init),
    ("TOP driver-own and PCIe L0s disable occur only at the first firmware boundary",
     helper.index("DmaAcquireOwnership(") < helper.index("MT7922_PCIE_MAC_PM_L0S_DIS") and
     "top_ownership_attempted" in helper and
     handler.count("rc = DmaEnsureFirmwareOwnership(p);") == 3 and
     ownership_call < mcu_send and ownership_call < scatter_send and
     "MT7922_FW_IOCTL_STATUS_OWNERSHIP_FAIL" in driver),
    ("ASIC CHIPID is interpreted as Linux u16 and no strict 0x7922 rejection remains",
     "hwChipId = hwChipIdRaw & 0xFFFFUL" in driver and
     "hwChipId != MT7922_EXPECTED_CHIP_ID" not in driver and
     "MT7922_IOCTL_STATUS_ASIC_ID_MISMATCH" not in driver),
    ("Linux 0x7961 plus HW_BOUND bit 7 compatibility mapping is implemented",
     "MT7922_HW_CHIPID_MT7920_COMPAT" in driver and
     "MT7922_HW_BOUND_MT7920_BIT" in driver and
     "hwChipId = MT7922_HW_CHIPID_MT7920" in driver),
    ("L1 ASIC register helper restores exact selector and verifies readback",
     "*remap = original" in driver and
     "if (readback != original)" in driver and
     "DmaReadL1Register" in driver),
    ("ASIC identity is visible in success and failure FWLOAD logs",
     "ASIC identity (failure snapshot):" in loader and
     "ASIC identity: CHIPID=" in loader and "ASIC_REV=0x%04lX%04lX" in loader),
    ("host integration covers normal ASIC ID, 0x7961 bound special case and cleanup",
     "Linux ASIC identification reads CHIPID then REV" in host and
     "Linux ASIC compatibility rule maps 0x7961 plus HW_BOUND[7] to 0x7920" in host and
     "ASIC compatibility test stops WFDMA" in host),
    ("diagnostic IOCTL ABI is 19/808 bytes while firmware protocol is v17/7460 bytes",
     "MT7922_IOCTL_VERSION                   19UL" in header and
     "sizeof(MT7922_PCI_DIAG_PACKET) == 808" in header and
     "MT7922_FW_IOCTL_VERSION                17UL" in header and
     "sizeof(MT7922_FW_IOCTL_PACKET) == 7460" in header),
]

failed = 0
for label, ok in checks:
    print(("PASS: " if ok else "FAIL: ") + label)
    failed += not ok
raise SystemExit(1 if failed else 0)
