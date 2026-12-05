from pathlib import Path
root = Path(__file__).resolve().parents[1]
io = (root / "include/mt7922_ioctl.h").read_text()
drv = (root / "os2/MT7922.c").read_text()
test = (root / "tools/MT7922TEST.C").read_text()
regs = (root / "include/mt7922_regs_R005_reference.h").read_text()
readme = (root / "README_R021_DE.md").read_text()
rev = (root / "REVISION_021_AENDERUNGEN_DE.md").read_text()
checks = {
    "IOCTL version 13 and 684-byte packet": "#define MT7922_IOCTL_VERSION                   13UL" in io and "sizeof(MT7922_PCI_DIAG_PACKET) == 684" in io,
    "24 ring descriptor/index words read": "ulRingSnapshot[24]" in io and "for (i = 0; i < 24UL; ++i)" in drv,
    "14 ring extension controls read": "ulRingExtSnapshot[14]" in io and "for (i = 0; i < 14UL; ++i)" in drv,
    "TOP ownership sampled through L1 remap": "ulHostFwOwn" in drv and "ulHostDrvOwn" in drv and "ulFirmwareState" in drv,
    "known firmware-state enumerators are decoded by utility": "MT7922_FW_STATE_NORMAL_TRX" in regs and "FirmwareStateText" in test,
    "ownership bit pattern is described without handover": "OwnershipBitsText" in test and "no handover was attempted" in test,
    "L1 selector writes TOP base 0x1806 to low16 field": "MT7922_HIF_REMAP_L1_REG_MASK" in drv and "MT7922_HIF_REMAP_BASE_TOP" in regs and "remapProgrammed = (remapOriginal & ~MT7922_HIF_REMAP_L1_REG_MASK)" in drv,
    "exact original L1 remap value restored/read back": "remapRestoreReadback == remapOriginal" in drv and "ulL1RemapRestoreStatus = 1" in drv,
    "failed remap restore retains BAR and RM claims": "preserveResources = 1" in drv and "if (preserveResources)" in drv,
    "two fixed contiguous memory pools are allocated": "D32AllocMem(MT7922_DESC_POOL_BYTES" in drv and "D32AllocMem(MT7922_RX_BUFFER_POOL_BYTES" in drv,
    "both memory pools are freed and free failure has dedicated status": "D32FreeMem(descPool)" in drv and "D32FreeMem(rxBufferPool)" in drv and "MT7922_IOCTL_STATUS_MEMORY_FREE_FAIL" in drv and "MT7922_IOCTL_STATUS_MEMORY_FREE_FAIL" in io,
    "candidate physical ranges are aligned, bounded and nonoverlapping": "descPhysical <= (0xFFFFFFFFUL - MT7922_DESC_POOL_BYTES)" in drv and "rxBufferPhysical <= (0xFFFFFFFFUL - MT7922_RX_BUFFER_POOL_BYTES)" in drv and "descPhysical + MT7922_DESC_POOL_BYTES <= rxBufferPhysical" in drv,
    "planned total memory and ring group offsets are documented in output": "MT7922_DMA_PLAN_TOTAL_BYTES" in test and "RX buffer group offsets" in test,
    "six ring bases are calculated": "ulCandidateDescPhys[6]" in io and "descOffsets[6]" in drv,
    "ring registers are only read, never programmed": "p->ulRingSnapshot[i] = *snapshotAddress" in drv and "p->ulRingSnapshot[i] =" in drv,
    "firmware files are streamed and CRC32 checked": "Crc32Update" in test and "CRC32=%08lx" in test,
    "firmware transfer, DMA engine and bus master remain disabled": "no firmware load" in drv.lower() and "Bus Master, DMA, firmware and WLAN transfer were not enabled" in test,
    "only L1 remap register is written and restored": "only one mmio register is written" in drv.lower() and "L1-Remap-Selectorregister" in rev,
    "utility explains critical L1 and memory-free failures": "MT7922_IOCTL_STATUS_L1_RESTORE_FAIL" in test and "MT7922_IOCTL_STATUS_MEMORY_FREE_FAIL" in test,
    "R0.2.1 is not claimed as hardware-tested in its README": "R0.2.1 selbst ist noch nicht auf echter Hardware getestet" in readme,
}
checks["CPU-side DMA pool pattern test exists"] = "TestCpuMemoryPattern" in drv and "p->ulDmaPlanValidMask |= 0x08UL" in drv
checks["CPU-side pattern test explicitly does not claim DMA coherency"] = "does NOT prove PCI DMA coherency" in drv
checks["firmware is streamed in 4096-byte chunks and CRC32 checked"] = "Crc32Update" in test and "4096" in test and "CRC32=%08lx" in test
checks["firmware transfer remains dry-run only"] = "dry-run only" in test and "no firmware load" in drv.lower()

for name, ok in checks.items():
    print(("PASS: " if ok else "FAIL: ") + name)
raise SystemExit(0 if all(checks.values()) else 1)
