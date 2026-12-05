from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
regs = (ROOT / "include/mt7922_regs_R005_reference.h").read_text()
header = (ROOT / "include/mt7922_ioctl.h").read_text()
driver = (ROOT / "os2/MT7922.c").read_text()
loader = (ROOT / "tools/MT7922FWLOAD.C").read_text()
checks = [
    ("DMASHDL logical register remains 0x7c026004", "MT7922_DMASHDL_SW_CONTROL            0x7C026004UL" in regs),
    ("PCI fixed-map alias is BAR0+0xd6004", "MT7922_DMASHDL_SW_CONTROL_BAR0       0x000D6004UL" in regs),
    ("current PCI diagnostic ABI is 19 / 808 bytes", "MT7922_IOCTL_VERSION                   19UL" in header and "sizeof(MT7922_PCI_DIAG_PACKET) == 808" in header),
    ("DMASHDL initialization uses the direct BAR0 helper", "DmaSetDmashdlBypassDirect(bar0Linear, &dmashdlValue, p)" in driver),
    ("direct helper performs before / write / readback", all(x in driver for x in ["before = DmaMmioRead32(bar0Linear, offset)", "DmaMmioWrite32(bar0Linear, offset, desired)", "readback = DmaMmioRead32(bar0Linear, offset)"])),
    ("direct helper records before, readback, and bypass mask", all(x in driver for x in ["p->ulMmioValue = readback", "p->ulMmioValue2 = before", "p->ulMmioValue3 = MT7922_DMASHDL_DMASHDL_BYPASS"])),
    ("new stage names the fixed-map access", "MT7922_DMA_STAGE_DMASHDL_DIRECT_BAR0" in driver and 'return "DMASHDL_DIRECT_BAR0"' in loader),
    ("loader emits direct BAR0 values", "BAR0-Offset=0x%08lX Readback=" in loader and "Before=" in loader and "RequiredMask=" in loader),
    ("other L1 remap ownership path remains", "static int DmaAcquireOwnership" in driver and "MT7922_HIF_REMAP_L1_REG_MASK" in driver),
    ("DMA IOMMU guard remains and no bypass token is introduced", "DmaProbeAmdIommu(p) != MT7922_DMA_IOMMU_STATE_DISABLED" in driver and "IOMMU-DIRECT" not in loader),
]
failed = 0
for label, ok in checks:
    print(("PASS" if ok else "FAIL") + ": " + label)
    failed += 0 if ok else 1
if failed:
    raise SystemExit(1)
print("R0.3.2 DMASHDL fixed-map checks passed.")
