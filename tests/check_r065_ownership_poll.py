#!/usr/bin/env python3
"""R0.6.5 regression: Linux TOP ownership completion semantics."""
from pathlib import Path

root = Path(__file__).resolve().parents[1]
driver = (root / "os2/MT7922.c").read_text()
header = (root / "include/mt7922_ioctl.h").read_text()
loader = (root / "tools/MT7922FWLOAD.C").read_text()
host = (root / "tests/test_driver_probe_host.c").read_text()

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
    ("WFSYS reset and DMA ring programming complete before firmware ownership is attempted",
     init.index("DmaResetWfsys(gDmaRuntime.bar0_linear)") <
     init.index("DmaPrepareWfdma(gDmaRuntime.bar0_linear, p)") <
     init.index("mt7922_dma_program_rings(") and
     "DmaEnsureFirmwareOwnership(p)" not in init),
    ("TOP driver-own is a single cached attempt at firmware-start boundary",
     "if (!gDmaRuntime.top_ownership_attempted)" in helper and
     "gDmaRuntime.top_ownership_attempted = 1" in helper and
     "DmaAcquireOwnership(\n            gDmaRuntime.bar0_linear, &ownershipDiag)" in helper),
    ("ownership completion matches Linux: FW_OWN clear; DRV_OWN need not latch",
     "if ((lpcr & MT7922_TOP_LPCR_HOST_FW_OWN) != 0UL)" in driver and
     "HOST_DRV_OWN to remain set in readback" in driver and
     "MT7922_TOP_LPCR_HOST_DRV_OWN) == 0UL" not in driver),
    ("failed ownership snapshots are copied before the failure return",
     helper.index("diag->ulTxOwnershipLpcr =") <
     helper.index("if (!gDmaRuntime.top_driver_owned)")),
    ("PCIe L0s is disabled only after successful TOP driver-own and before q17",
     helper.index("if (!gDmaRuntime.top_driver_owned)") <
     helper.index("MT7922_PCIE_MAC_PM_L0S_DIS") and
     handler.index("DmaEnsureFirmwareOwnership(p)") <
     handler.index("DmaSendMcuCommand(command")),
    ("both MCU q17 and FWDL q16 require the ownership gate",
     handler.count("rc = DmaEnsureFirmwareOwnership(p);") == 3 and
     handler.index("DmaEnsureFirmwareOwnership(p)") <
     handler.index("DmaSendFirmwareScatter(p->payload")),
    ("ownership and PCIe PM have distinct firmware IOCTL failure codes",
     "MT7922_FW_IOCTL_STATUS_OWNERSHIP_FAIL  11UL" in header and
     "MT7922_FW_IOCTL_STATUS_PCIE_PM_FAIL    12UL" in header),
    ("loader identifies pre-submit ownership and PCIe PM failures explicitly",
     "TOP-OWN GATE FAILED: q17 was NOT submitted" in loader and
     "PCIe-PM GATE FAILED after TOP driver-own" in loader),
    ("host integration proves deferred ownership, q17 success and no-doorbell failure",
     "TOP driver ownership is deferred until firmware start" in host and
     "first MCU command follows Linux ownership poll even when DRV_OWN is not latched" in host and
     "TOP ownership timeout prevents q17 doorbell and reports the cause" in host and
     "GetMmio32(MT7922_TOP_LPCR_WIN_OFFSET) == 0UL" in host),
]

failed = 0
for label, ok in checks:
    print(("PASS: " if ok else "FAIL: ") + label)
    failed += not ok
raise SystemExit(1 if failed else 0)
