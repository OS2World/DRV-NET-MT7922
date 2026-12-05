from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
header = (ROOT / "include/mt7922_ioctl.h").read_text()
driver = (ROOT / "os2/MT7922.c").read_text()
loader = (ROOT / "tools/MT7922FWLOAD.C").read_text()
checks = [
    ("PCI IOCTL ABI is now 19", "#define MT7922_IOCTL_VERSION                   19UL" in header),
    ("PCI diagnostic packet is now 808 bytes", "sizeof(MT7922_PCI_DIAG_PACKET) == 808" in header),
    ("DMA stages use the existing stage field", "MT7922_DMA_STAGE_WFDMA_RESET" in header and "MT7922_DMA_STAGE_DUMMY_REINIT" in header),
    ("a new diagnostic stage clears stale expected-value data", "p->ulMmioValue2 = 0UL;" in driver),
    ("WFDMA preparation reports exact stages", "DmaSetDiagnosticStage(p, MT7922_DMA_STAGE_WFDMA_RESET" in driver and "DmaSetDiagnosticStage(p, MT7922_DMA_STAGE_WFDMA_BUSY_WAIT" in driver),
    ("driver-own L1 remap records original, programmed, readback and restore values", all(x in driver for x in ["ulL1RemapOriginal = original", "ulL1RemapProgrammed = programmed", "ulL1RemapFlushReadback = readback", "ulL1RemapRestoreReadback = *remap"])),
    ("ring verification records actual and expected register values", "MT7922_DMA_STAGE_RING_VERIFY_BASE + i" in driver and driver.count("p->ulMmioValue = actual") >= 4 and "MT7922_DMA_STAGE_RING_VERIFY_BASE + 10UL + i" in driver and "p->ulMmioValue2 = 0UL" in driver and all(x in driver for x in ["p->ulMmioValue2 = layout.ring[i].bus_address", "p->ulMmioValue2 = layout.ring[i].descriptor_count", "p->ulMmioValue2 = (i >= 3UL)"])),
    ("register snapshots are captured before resource cleanup", "p->ulWfdma0RstValue = DmaMmioRead32" in driver and "p->ulDmaGloCfg = DmaMmioRead32" in driver),
    ("loader prints stage name and register values on init failure", "PrintDmaInitFailure(&dmaPacket)" in loader and "DMA-Init-Detail" in loader and "Ist=0x%08lX Soll/Extra=0x%08lX" in loader),
    ("WFDMA enable readback preserves the actual value", "if (p != 0) p->ulMmioValue = glo;" in driver),
    ("no new IOMMU bypass was added", "IOMMU-DIRECT" not in loader and "DmaProbeAmdIommu(p)" in driver),
]
failed = 0
for label, ok in checks:
    print(("PASS" if ok else "FAIL") + ": " + label)
    failed += 0 if ok else 1
if failed:
    raise SystemExit(1)
print("R0.3.1 diagnostic instrumentation checks passed.")
