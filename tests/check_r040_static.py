#!/usr/bin/env python3
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
driver = (ROOT / "os2/MT7922.c").read_text()
dma = (ROOT / "src/mt7922_dma.c").read_text()
queue = (ROOT / "src/mt7922_mt76_queue.c").read_text()
queue_h = (ROOT / "include/mt7922_mt76_queue.h").read_text()
makefile = (ROOT / "os2/makefile").read_text()
hostmake = (ROOT / "Makefile.host").read_text()
ioctl = (ROOT / "include/mt7922_ioctl.h").read_text()
fwload = (ROOT / "tools/MT7922FWLOAD.C").read_text()
build = (ROOT / "os2/BUILD.CMD").read_text()
checks = [
    ("native SYS links the new Linux mt76 queue module", "mt7922_mt76_queue.obj" in makefile and "mt7922_mt76_queue.c" in hostmake),
    ("software queue state tracks head tail queued and ring size", all(x in queue_h for x in ["head;", "tail;", "queued;", "count;"])),
    ("initial software indices are synced from the hardware DMA_IDX", "DmaMmioRead32(gDmaRuntime.bar0_linear," in driver and "mt7922_mt76_txq_init" in driver),
    ("q16/q17 (+ R0.9.2.0 TX0) software queues are initialized once after ring readback and before DMA-enable configuration", driver.count("mt7922_mt76_txq_init(&gDmaRuntime.tx_") == 6 and driver.rindex("mt7922_mt76_txq_init(&gDmaRuntime.tx_fwdl_queue") > driver.index("MT7922_DMA_STAGE_RING_VERIFY_BASE + 10UL") and driver.rindex("mt7922_mt76_txq_init(&gDmaRuntime.tx_fwdl_queue") < driver.index("prefetchOffset[0] = MT7922_RX_RING0_EXT_CTRL")),
    ("TX queue reserves, commits and reclaims with Linux mt76 boundaries", all(x in driver for x in ["mt7922_mt76_txq_reserve", "mt7922_mt76_txq_commit", "mt7922_mt76_txq_reclaim"])),
    ("descriptor length uses SD_LEN0 bits 29:16 and LAST_SEC0", "(length << 16) | MT7922_MT76_DMA_LAST_SEC0" in queue),
    ("device DMA_IDX and descriptor DMA_DONE both gate descriptor reuse", "dmaIndex == queueState->head" in driver and "MT7922_DMA_DESC_DMA_DONE" in driver),
    ("hardware completion must move DMA_IDX in the host endpoint model", "dmaIndexOffset, queueState->head" in driver),
    ("Linux queue reset order is CPU_IDX, DMA_IDX, ring_size, desc_base", all(x in dma for x in ["REG_CPU_IDX, 0UL", "REG_DMA_IDX, 0UL", "REG_BASE,", "REG_SIZE,"]) and dma.index("REG_CPU_IDX, 0UL") < dma.index("REG_DMA_IDX, 0UL") < dma.index("REG_SIZE,") < dma.index("REG_BASE,")), 
    ("RX queue descriptors are published only after all ring setup", "Only now" in dma and "expose the RX descriptors" in dma and "r->descriptor_count - 1UL" in dma),
    ("all six hardware DMA_IDX reset values are checked before WFDMA enable", "MT7922_DMA_STAGE_RING_VERIFY_BASE + 10UL + i" in driver and "if (actual != 0UL)" in driver),
    ("all 14 Linux RX/TX prefetch controls are programmed", "ULONG prefetchOffset[14]" in driver and "ULONG prefetchValue[14]" in driver and "for (i = 0; i < 14UL; ++i)" in driver and all(x in driver for x in ["MT7922_TX_RING1_EXT_CTRL", "MT7922_TX_RING2_EXT_CTRL", "MT7922_TX_RING3_EXT_CTRL", "MT7922_TX_RING4_EXT_CTRL", "MT7922_TX_RING5_EXT_CTRL", "MT7922_TX_RING6_EXT_CTRL"])),
    ("firmware IOCTL ABI v17 exports the complete q17 forensic snapshot", "MT7922_FW_IOCTL_VERSION                17UL" in ioctl and "sizeof(MT7922_FW_IOCTL_PACKET) == 7460" in ioctl and "ulTxQueueQueued" in fwload and "ulTxRingDescriptorBase" in ioctl and "ulTxCpuIndexBefore" in fwload),
    ("firmware utility reports queue head/tail/queued on failure", "mt76-Queue: HEAD=%lu TAIL=%lu QUEUED=%lu" in fwload),
    ("DMA-IOMMU gate is retained before PCI bus mastering", "DmaProbeAmdIommu(p) != MT7922_DMA_IOMMU_STATE_DISABLED" in driver),
    ("no host interrupt enable was added without a verified DRV32 ISR path", "Host interrupts are not enabled" in driver),
    ("descriptor and payload CPU-linear plus bus addresses are captured", all(x in driver for x in ["ulTxDescriptorCpuLinear", "ulTxBufferCpuLinear", "ulTxBufferBusAddress"])),
    ("all four TX descriptor dwords are captured", all(x in driver for x in ["ulTxDescriptorWord0", "ulTxDescriptorWord1", "ulTxDescriptorWord2", "ulTxDescriptorWord3"])),
    ("ring register readbacks and post-doorbell DMA_IDX are captured", all(x in driver for x in ["ulTxRingDescriptorBaseReadback", "ulTxRingSizeReadback", "ulTxDmaIndexAfterDoorbell"])),
    ("WFDMA, interrupt and MCU state snapshots are captured read-only", all(x in driver for x in ["ulWfdmaBusyEnable", "ulWfdmaHostIntStatus", "ulWfdmaResetAfter", "ulMcuCommandState", "ulMcuInterruptEvent"])),
    ("FWLOAD prints all DMA progress samples, ring registers and RX event descriptors", all(x in fwload for x in ["Q17-SAMPLE[%u]", "RING-REG[%02u]", "RING-EXT[%02u]", "RX-MCU-WA-DESC[%u]", "FRAME-DW[%02u]"])),
    ("build identifies the Linux MT7921/MT7922 driver lineage and R0.8.9.4 revision", "Linux MT7921/MT7922" in build and "R0.8.9.4" in build),
]
failed = 0
for name, ok in checks:
    print(("PASS: " if ok else "FAIL: ") + name)
    failed += not ok
raise SystemExit(1 if failed else 0)
