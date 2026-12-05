#!/usr/bin/env python3
from pathlib import Path

root = Path(__file__).resolve().parents[1]
regs = (root / "include/mt7922_regs_R005_reference.h").read_text()
header = (root / "include/mt7922_ioctl.h").read_text()
driver = (root / "os2/MT7922.c").read_text()
loader = (root / "tools/MT7922FWLOAD.C").read_text()
test = (root / "tests/test_driver_probe_host.c").read_text()
init_start = driver.index("static ULONG DmaInitializeHardware(")
init_end = driver.index("static USHORT HandlePciIoctl(", init_start)
init = driver[init_start:init_end]
acquire_start = driver.index("static int DmaAcquireOwnership(")
helper_start = driver.index("static int DmaEnsureFirmwareOwnership(", acquire_start)
helper_end = driver.index("static void DmaReportState(", helper_start)
helper = driver[helper_start:helper_end]
handler_start = driver.index("static USHORT HandleFirmwareIoctl(")
handler_end = driver.index("static int DmaAcquireOwnership(", handler_start)
handler = driver[handler_start:handler_end]
checks = [
    ("LPCTL physical register uses the Linux PCI fixed-map BAR0+0xE0010",
     "MT7922_CONN_ON_LPCTL                 0x000E0010UL" in regs and
     "MT7922_PCIE_LPCR_HOST_OWN_SYNC       (1UL << 2)" in regs),
    ("PCI diagnostic IOCTL ABI is bumped to 19 and packet size is 808 bytes",
     "MT7922_IOCTL_VERSION                   19UL" in header and
     "sizeof(MT7922_PCI_DIAG_PACKET) == 808" in header),
    ("Firmware IOCTL protocol is v17 and packet size is 7460 bytes",
     "MT7922_FW_IOCTL_VERSION                17UL" in header and
     "sizeof(MT7922_FW_IOCTL_PACKET) == 7460" in header),
    ("LPCTL access uses direct BAR0 and does not switch the L1 remap selector",
     "DmaMmioRead32(bar0Linear, MT7922_CONN_ON_LPCTL)" in driver and
     "DmaMmioWrite32(bar0Linear, MT7922_CONN_ON_LPCTL" in driver and
     "MT7922_CONN_ON_LPCTL != MT7922_TOP_LPCR_WIN_OFFSET" not in driver),
    ("LPCTL firmware-own SET request waits for OWN_SYNC",
     "MT7922_PCIE_LPCR_HOST_SET_OWN" in driver and
     "(value & MT7922_PCIE_LPCR_HOST_OWN_SYNC) != 0UL" in driver),
    ("LPCTL driver-own CLR request waits for OWN_SYNC to clear",
     "MT7922_PCIE_LPCR_HOST_CLR_OWN" in driver and
     "(expectedSet != 0UL)" in driver and
     "DmaWaitPcieLpctl(bar0Linear, 0UL" in driver),
    ("LPCTL SET and CLR each use a bounded Linux-style OS/2 timer poll and three retries",
     "DmaWaitPcieLpctl(bar0Linear, 1UL" in driver and
     "DmaWaitPcieLpctl(bar0Linear, 0UL" in driver and
     "MT7922_PCIE_LPCTL_TIMEOUT_TICKS 2UL" in driver and
     "MT7922_PCIE_LPCTL_RETRY_COUNT 3UL" in driver),
    ("TOP_LPCR ownership is acquired after completed WFDMA setup and before first MCU/scatter submission",
     init.index("DmaPciePowerControl(gDmaRuntime.bar0_linear, p)") <
     init.index("DmaResetWfsys(gDmaRuntime.bar0_linear)") <
     init.index("mt7922_dma_program_rings(") and
     "DmaEnsureFirmwareOwnership(p)" not in init and
     helper.index("DmaAcquireOwnership(") < helper.index("MT7922_PCIE_MAC_PM_L0S_DIS") and
     handler.index("DmaEnsureFirmwareOwnership(p)") < handler.index("DmaSendMcuCommand(command") and
     handler.index("DmaEnsureFirmwareOwnership(p)", handler.index("DmaEnsureFirmwareOwnership(p)") + 1) <
     handler.index("DmaSendFirmwareScatter(p->payload")),
    ("LPCTL timeout has a dedicated status code and diagnostics",
     "MT7922_IOCTL_STATUS_PCIE_LPCTL_OWNERSHIP_FAIL 42UL" in header and
     all(x in header for x in ["ulPcieLpctlBefore", "ulPcieLpctlAfterSetOwn",
                              "ulPcieLpctlAfterClrOwn", "ulPcieLpctlSetPollCount",
                              "ulPcieLpctlClrPollCount", "ulPcieLpctlValidMask"])),
    ("early LPCTL/WFSYS failures do not run WFDMA stop writes before WFDMA setup",
     "int wfdma_touched;" in driver and
     "gDmaRuntime.wfdma_touched = 1;" in driver and
     "gDmaRuntime.wfdma_touched)" in driver),
    ("WFSYS reset has its own diagnostic stage",
     "MT7922_DMA_STAGE_WFSYS_RESET                  157UL" in header and
     "DmaSetDiagnosticStage(p, MT7922_DMA_STAGE_WFSYS_RESET" in driver),
    ("FWLOAD reports LPCTL state on success and failure",
     loader.count("PCIe-LPCTL:") >= 2 and
     "PCIE_LPCTL_FW_OWN" in loader and "PCIE_LPCTL_DRV_OWN" in loader),
    ("host integration covers successful handshake, both SYNC timeouts, transient retries and timer-arm failure",
     "PCIe LPCTL performs firmware-own then driver-own handshake" in test and
     "firmware-own LPCTL sync never arrives" in test and
     "driver-own LPCTL sync never clears" in test and
     "bounded PCIe LPCTL timer cannot be armed" in test and
     "firmware-own retries once" in test and
     "driver-own retries once" in test),
]
failed = 0
for label, ok in checks:
    print(("PASS: " if ok else "FAIL: ") + label)
    failed += not ok
raise SystemExit(1 if failed else 0)
