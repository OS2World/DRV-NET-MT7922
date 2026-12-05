/* (c) Sigurd Fastenrath - 2026 */
/* MT7922 R0.5 user-mode hardware bring-up utility.
 * Commands 1-4 retain the diagnostic path. Commands 5/6 explicitly initialize
 * or stop the six WFDMA rings. This is not a firmware loader or WLAN driver.
 * DMA start is gated by page-by-page CPU physical checks and the live AMD-Vi
 * hardware status probe; active or unknown AMD-Vi state is rejected.
 */
#define INCL_NOPMAPI
#define INCL_DOSDEVIOCTL
#define INCL_DOSFILEMGR
#define INCL_BASE
#include <os2.h>
#include <stdio.h>
#include <string.h>
#include <stdarg.h>
#include "mt7922_ioctl.h"
#include "mt7922_regs_R005_reference.h"

#define MT7922_DEVICE_NAME "MT7922$ "
#define OPEN_FLAG OPEN_ACTION_OPEN_IF_EXISTS
#define OPEN_MODE (OPEN_FLAGS_FAIL_ON_ERROR | OPEN_SHARE_DENYNONE | OPEN_ACCESS_READWRITE)

static FILE *gLogFile = 0;

/* Keep the complete diagnostic output even when the OS/2 window scrolls. */
static void LogPrintf(const char *format, ...)
{
    char buffer[1024];
    va_list args;

    va_start(args, format);
    vsprintf(buffer, format, args);
    va_end(args);

    fputs(buffer, stdout);
    fflush(stdout);
    if (gLogFile != 0) {
        fputs(buffer, gLogFile);
        fflush(gLogFile);
    }
}

static int FinishProgram(int result)
{
    LogPrintf("\nR0.5 bring-up exit code = %d\n", result);
    if (gLogFile != 0) {
        LogPrintf("Full log saved as MT7922_R030.LOG in the current directory.\n");
        fclose(gLogFile);
        gLogFile = 0;
    } else {
        LogPrintf("No log file was created; retain the console output.\n");
    }
    return result;
}

static const char *StatusText(ULONG status)
{
    switch (status) {
        case MT7922_IOCTL_STATUS_OK: return "OK";
        case MT7922_IOCTL_STATUS_BAD_PACKET: return "bad packet/version";
        case MT7922_IOCTL_STATUS_BAD_COMMAND: return "bad command";
        case MT7922_IOCTL_STATUS_NO_DEVICE: return "PCI device not found";
        case MT7922_IOCTL_STATUS_PCI_READ_FAIL: return "PCI configuration read failed";
        case MT7922_IOCTL_STATUS_PCI_WRITE_FAIL: return "PCI configuration write failed";
        case MT7922_IOCTL_STATUS_DEVICE_ACTIVE: return "I/O, memory decode or bus mastering active";
        case MT7922_IOCTL_STATUS_NOT_64BIT_MEMORY: return "BAR0 is not a 64-bit memory BAR";
        case MT7922_IOCTL_STATUS_BAD_BAR_MASK: return "invalid BAR mask/size";
        case MT7922_IOCTL_STATUS_RESTORE_FAIL: return "BAR restore could not be verified";
        case MT7922_IOCTL_STATUS_ID_MISMATCH: return "PCI ID is not an MT7922 ID (or chip ID mismatch on a board other than the G14)";
        case MT7922_IOCTL_STATUS_BAD_HEADER_TYPE: return "unsupported PCI header type";
        case MT7922_IOCTL_STATUS_BAD_IRQ_ROUTE: return "no usable legacy PCI IRQ line/pin";
        case MT7922_IOCTL_STATUS_BAD_BAR0: return "BAR0 base/alignment/range invalid";
        case MT7922_IOCTL_STATUS_RM_DRIVER_FAIL: return "Resource Manager driver creation failed";
        case MT7922_IOCTL_STATUS_RM_MEM_FAIL: return "Resource Manager BAR0 memory claim failed";
        case MT7922_IOCTL_STATUS_RM_IRQ_FAIL: return "Resource Manager shared IRQ claim failed";
        case MT7922_IOCTL_STATUS_RM_ADAPTER_FAIL: return "Resource Manager adapter creation failed";
        case MT7922_IOCTL_STATUS_MAP_FAIL: return "MapPhysToLin failed";
        case MT7922_IOCTL_STATUS_UNMAP_FAIL: return "D32UnMap failed";
        case MT7922_IOCTL_STATUS_NO_PM_CAP: return "PCI Power Management capability not found";
        case MT7922_IOCTL_STATUS_PM_NOT_D0: return "device is not already in D0; no power transition attempted";
        case MT7922_IOCTL_STATUS_BAD_MMIO_RANGE: return "fixed MMIO register is outside/alignment-invalid in BAR0";
        case MT7922_IOCTL_STATUS_COMMAND_ENABLE_FAIL: return "PCI Memory Space enable/readback failed";
        case MT7922_IOCTL_STATUS_COMMAND_RESTORE_FAIL: return "PCI Command restore failed; reboot required";
        case MT7922_IOCTL_STATUS_MMIO_READ_FAIL: return "MMIO register read failed";
        case MT7922_IOCTL_STATUS_L1_REMAP_FAIL: return "L1 remap selector readback failed; original selector restoration was attempted";
        case MT7922_IOCTL_STATUS_L1_RESTORE_FAIL: return "CRITICAL: L1 remap selector could not be restored; reboot required";
        case MT7922_IOCTL_STATUS_MEMORY_FREE_FAIL: return "CRITICAL: temporary kernel memory could not be freed; reboot before further tests";
        case MT7922_IOCTL_STATUS_DMA_IOMMU_UNSAFE: return "AMD-Vi IOMMU active or unknown; DMA is blocked";
        case MT7922_IOCTL_STATUS_DMA_ALLOC_FAIL: return "DMA descriptor/RX pool allocation failed";
        case MT7922_IOCTL_STATUS_DMA_LAYOUT_FAIL: return "DMA addresses, alignment, overlap or descriptor layout invalid";
        case MT7922_IOCTL_STATUS_DMA_OWNERSHIP_FAIL: return "device ownership handover failed";
        case MT7922_IOCTL_STATUS_DMA_BUSY_TIMEOUT: return "WFDMA TX/RX busy timeout";
        case MT7922_IOCTL_STATUS_DMA_PROGRAM_FAIL: return "WFDMA register programming/readback failed";
        case MT7922_IOCTL_STATUS_DMA_START_FAIL: return "PCI Bus Master or WFDMA start/readback failed";
        case MT7922_IOCTL_STATUS_DMA_STOP_FAIL: return "WFDMA could not be safely stopped; resources retained";
        case MT7922_IOCTL_STATUS_PCIE_PM_SET_FAIL: return "PCIe L0s disable bit could not be set/read back";
        case MT7922_IOCTL_STATUS_PCIE_PM_RESTORE_FAIL: return "CRITICAL: original PCIe MAC PM value could not be restored; resources retained";
        case MT7922_IOCTL_STATUS_DMA_ADDRESS_FAIL: return "linear-to-physical DMA address verification failed";
        default: return "unknown status";
    }
}

static const char *FirmwareStateText(ULONG state)
{
    switch (state) {
        case MT7922_FW_STATE_INITIAL: return "INITIAL";
        case MT7922_FW_STATE_FW_DOWNLOAD: return "FW_DOWNLOAD";
        case MT7922_FW_STATE_NORMAL_OPERATION: return "NORMAL_OPERATION";
        case MT7922_FW_STATE_NORMAL_TRX: return "NORMAL_TRX";
        case MT7922_FW_STATE_WACPU_RDY: return "WACPU_RDY";
        default: return "unknown/reserved";
    }
}

static const char *OwnershipBitsText(ULONG fwOwn, ULONG drvOwn)
{
    if (fwOwn && !drvOwn) return "FW_OWN asserted; DRV_OWN clear";
    if (!fwOwn && drvOwn) return "DRV_OWN asserted; FW_OWN clear";
    if (fwOwn && drvOwn) return "FW_OWN and DRV_OWN both asserted";
    return "FW_OWN and DRV_OWN both clear";
}

static const char *StageText(ULONG stage)
{
    switch (stage) {
        case MT7922_PCI_STAGE_FIND_DEVICE: return "find PCI device";
        case MT7922_PCI_STAGE_VENDOR_DEVICE: return "vendor/device IDs";
        case MT7922_PCI_STAGE_SUBSYSTEM: return "ASUS subsystem IDs";
        case MT7922_PCI_STAGE_REVISION: return "revision";
        case MT7922_PCI_STAGE_COMMAND: return "PCI command";
        case MT7922_PCI_STAGE_BAR0: return "BAR0";
        case MT7922_PCI_STAGE_BAR0_HIGH: return "BAR0 upper dword";
        case MT7922_PCI_STAGE_IRQ_LINE: return "interrupt line";
        case MT7922_PCI_STAGE_IRQ_PIN: return "interrupt pin";
        case MT7922_PCI_STAGE_RM_CREATE_DRIVER: return "RM create driver";
        case MT7922_PCI_STAGE_RM_ADD_MEM: return "RM reserve BAR0 memory";
        case MT7922_PCI_STAGE_RM_ADD_IRQ: return "RM reserve shared IRQ";
        case MT7922_PCI_STAGE_RM_CREATE_ADAPTER: return "RM create adapter";
        case MT7922_PCI_STAGE_MAP_BAR0: return "map BAR0";
        case MT7922_PCI_STAGE_UNMAP_BAR0: return "unmap BAR0";
        case MT7922_PCI_STAGE_RM_DESTROY: return "RM cleanup";
        case MT7922_PCI_STAGE_PM_CAPABILITY: return "find PCI Power Management capability";
        case MT7922_PCI_STAGE_PMCSR: return "read PCI PMCSR";
        case MT7922_PCI_STAGE_ENABLE_MEMORY: return "enable PCI Memory Space";
        case MT7922_PCI_STAGE_VERIFY_MEMORY: return "verify PCI Memory Space";
        case MT7922_PCI_STAGE_MMIO_READ: return "read fixed WFDMA0 registers";
        case MT7922_PCI_STAGE_RESTORE_COMMAND: return "restore PCI Command";
        case MT7922_PCI_STAGE_VERIFY_COMMAND: return "verify PCI Command restoration";
        case MT7922_PCI_STAGE_CAPABILITY_INVENTORY: return "read PCI MSI/MSI-X/PCIe capabilities";
        default: return "none";
    }
}

static APIRET SendIoctl(HFILE hfile, MT7922_PCI_DIAG_PACKET *packet)
{
    ULONG dataLength;
    dataLength = sizeof(*packet);
    return DosDevIOCtl(hfile,
                       MT7922_IOCTL_CATEGORY,
                       MT7922_IOCTL_FUNCTION_PCI_DIAGNOSTIC,
                       NULL, 0, NULL,
                       (PVOID)packet, sizeof(*packet), &dataLength);
}

static void InitPacket(MT7922_PCI_DIAG_PACKET *packet, ULONG command)
{
    memset(packet, 0, sizeof(*packet));
    packet->ulMagic = MT7922_IOCTL_MAGIC;
    packet->ulVersion = MT7922_IOCTL_VERSION;
    packet->ulCommand = command;
    packet->ulStatus = MT7922_IOCTL_STATUS_BAD_PACKET;
}

static void PrintPciInfo(const MT7922_PCI_DIAG_PACKET *p)
{
    LogPrintf("Driver status: %lu (%s)\n", (unsigned long)p->ulStatus, StatusText(p->ulStatus));
    if (p->ulStatus != MT7922_IOCTL_STATUS_OK) {
        LogPrintf("Failure stage: %s (%lu)\n", StageText(p->ulStage), (unsigned long)p->ulStage);
        return;
    }
    LogPrintf("PCI BDF:       %02lx:%02lx.%lx\n",
           (unsigned long)((p->ulBdf >> 8) & 0xFF),
           (unsigned long)((p->ulBdf >> 3) & 0x1F),
           (unsigned long)(p->ulBdf & 0x07));
    LogPrintf("Vendor:Device = %04lx:%04lx\n",
           (unsigned long)(p->ulVendorDevice & 0xFFFF),
           (unsigned long)((p->ulVendorDevice >> 16) & 0xFFFF));
    LogPrintf("Subsystem     = %04lx:%04lx\n",
           (unsigned long)(p->ulSubsystem & 0xFFFF),
           (unsigned long)((p->ulSubsystem >> 16) & 0xFFFF));
    LogPrintf("Revision      = %02lx\n", (unsigned long)(p->ulRevision & 0xFF));
    LogPrintf("PCI command   = %04lx\n", (unsigned long)(p->ulPciCommand & 0xFFFF));
    LogPrintf("BAR0 raw      = %08lx\n", (unsigned long)p->ulBar0Raw);
    LogPrintf("BAR0 upper    = %08lx\n", (unsigned long)p->ulBar0High);
    LogPrintf("BAR0 flags    = %08lx\n", (unsigned long)p->ulBar0Flags);
    LogPrintf("IRQ line/pin  = %lu / %lu\n",
           (unsigned long)p->ulInterruptLine,
           (unsigned long)p->ulInterruptPin);
    LogPrintf("PCI standard capabilities found = %lu\n", (unsigned long)p->ulPciCapabilityCount);
    if (p->ulMsiCapabilityOffset != 0)
        LogPrintf("MSI cap/control   = 0x%02lx / 0x%04lx (enable=%lu, 64bit-capable=%lu)\n",
               (unsigned long)p->ulMsiCapabilityOffset,
               (unsigned long)(p->ulMsiControl & 0xFFFFUL),
               (unsigned long)(p->ulMsiControl & 1UL),
               (unsigned long)((p->ulMsiControl >> 7) & 1UL));
    else
        LogPrintf("MSI capability    = not present\n");
    if (p->ulMsiConfigValidMask != 0) {
        LogPrintf("MSI message address low = 0x%08lx\n", (unsigned long)p->ulMsiMessageAddressLow);
        if ((p->ulMsiConfigValidMask & 0x02UL) != 0)
            LogPrintf("MSI message address high= 0x%08lx\n", (unsigned long)p->ulMsiMessageAddressHigh);
        LogPrintf("MSI message data        = 0x%04lx (read only; MSI not enabled by this test)\n", (unsigned long)p->ulMsiMessageData);
    }
    if (p->ulMsixCapabilityOffset != 0)
        LogPrintf("MSI-X cap/control = 0x%02lx / 0x%04lx (enable=%lu, function-mask=%lu, table-size=%lu)\n",
               (unsigned long)p->ulMsixCapabilityOffset,
               (unsigned long)(p->ulMsixControl & 0xFFFFUL),
               (unsigned long)((p->ulMsixControl >> 15) & 1UL),
               (unsigned long)((p->ulMsixControl >> 14) & 1UL),
               (unsigned long)((p->ulMsixControl & 0x07FFUL) + 1UL));
    else
        LogPrintf("MSI-X capability  = not present\n");
    if (p->ulPcieCapabilityOffset != 0) {
        LogPrintf("PCIe cap         = 0x%02lx\n", (unsigned long)p->ulPcieCapabilityOffset);
        LogPrintf("PCIe Link Control= 0x%04lx (read only)\n", (unsigned long)(p->ulPcieLinkControl & 0xFFFFUL));
        LogPrintf("PCIe Device Ctrl = 0x%04lx (read only)\n", (unsigned long)(p->ulPcieDeviceControl & 0xFFFFUL));
        LogPrintf("PCIe Link Status = 0x%04lx (speed-code=%lu, width=%lu)\n",
               (unsigned long)(p->ulPcieLinkStatus & 0xFFFFUL),
               (unsigned long)(p->ulPcieLinkStatus & 0x000FUL),
               (unsigned long)((p->ulPcieLinkStatus >> 4) & 0x003FUL));
    } else {
        LogPrintf("PCIe capability   = not present\n");
    }
}

static void PrintMmioResult(const MT7922_PCI_DIAG_PACKET *p)
{
    ULONG value;
    value = p->ulMmioValue;
    LogPrintf("\nMMIO test result: %lu (%s)\n",
           (unsigned long)p->ulStatus, StatusText(p->ulStatus));
    if (p->ulStage != MT7922_PCI_STAGE_NONE)
        LogPrintf("Failure stage: %s (%lu)\n", StageText(p->ulStage), (unsigned long)p->ulStage);
    LogPrintf("PCI PM capability = %02lx\n", (unsigned long)p->ulPmCapabilityOffset);
    LogPrintf("PCI PMCSR         = %04lx (state %lu)\n",
           (unsigned long)(p->ulPmcsr & 0xFFFFUL),
           (unsigned long)(p->ulPmcsr & 0x3UL));
    LogPrintf("PCI command before= %04lx\n", (unsigned long)(p->ulPciCommand & 0xFFFFUL));
    LogPrintf("PCI command during= %04lx\n", (unsigned long)(p->ulPciCommandAfterEnable & 0xFFFFUL));
    LogPrintf("PCI command after = %04lx\n", (unsigned long)(p->ulPciCommandAfterRestore & 0xFFFFUL));
    LogPrintf("Memory enable rc  = %lu\n", (unsigned long)p->ulPciCommandEnableRc);
    LogPrintf("Restore write rc  = %lu\n", (unsigned long)p->ulPciCommandRestoreRc);
    LogPrintf("Restore status    = %lu\n", (unsigned long)p->ulPciCommandRestoreStatus);
    LogPrintf("RM CreateDriver rc= %lu\n", (unsigned long)p->ulRmCreateDriverRc);
    LogPrintf("RM AddMem rc      = %lu\n", (unsigned long)p->ulRmAddMemRc);
    LogPrintf("RM AddIrq rc      = %lu\n", (unsigned long)p->ulRmAddIrqRc);
    LogPrintf("RM CreateAdapter  = %lu\n", (unsigned long)p->ulRmCreateAdapterRc);
    LogPrintf("BAR0 map/unmap    = %lu / %lu\n",
           (unsigned long)p->ulMapStatus, (unsigned long)p->ulUnmapStatus);
    LogPrintf("MMIO offset       = 0x%08lx\n", (unsigned long)p->ulMmioOffset);
    if (p->ulMmioReadStatus == MT7922_MMIO_READ_OK) {
        LogPrintf("WFDMA0_GLO_CFG #1 = 0x%08lx\n", (unsigned long)value);
        LogPrintf("WFDMA0_GLO_CFG #2 = 0x%08lx\n", (unsigned long)p->ulMmioValue2);
        LogPrintf("WFDMA0_GLO_CFG #3 = 0x%08lx\n", (unsigned long)p->ulMmioValue3);
        LogPrintf("Samples completed = %lu\n", (unsigned long)p->ulMmioSamplesCompleted);
        LogPrintf("Samples identical = %s\n", p->ulMmioSamplesIdentical ? "YES" : "NO");
        LogPrintf("TX_EN=%lu TX_BUSY=%lu RX_EN=%lu RX_BUSY=%lu\n",
               (unsigned long)((value >> 0) & 1UL),
               (unsigned long)((value >> 1) & 1UL),
               (unsigned long)((value >> 2) & 1UL),
               (unsigned long)((value >> 3) & 1UL));
    } else {
        LogPrintf("MMIO read status  = %lu (not completed)\n", (unsigned long)p->ulMmioReadStatus);
    }
    if (p->ulMmioReadStatus2 == MT7922_MMIO_READ_OK) {
        LogPrintf("\nWFDMA0_HOST_INT_STA offset = 0x%08lx\n",
               (unsigned long)p->ulMmioOffset2);
        LogPrintf("WFDMA0_HOST_INT_STA #1 = 0x%08lx\n", (unsigned long)p->ulMmioValue4);
        LogPrintf("WFDMA0_HOST_INT_STA #2 = 0x%08lx\n", (unsigned long)p->ulMmioValue5);
        LogPrintf("WFDMA0_HOST_INT_STA #3 = 0x%08lx\n", (unsigned long)p->ulMmioValue6);
        LogPrintf("Host status samples   = %lu\n", (unsigned long)p->ulMmioSamples2Completed);
        LogPrintf("Host status identical = %s\n",
               p->ulMmioSamples2Identical ? "YES" : "NO");
        LogPrintf("Host interrupt status is read only; no acknowledgement/write-back was made.\n");
    } else {
        LogPrintf("Host interrupt status read status = %lu (not completed)\n",
               (unsigned long)p->ulMmioReadStatus2);
    }
    LogPrintf("\nEXTENDED WFDMA REGISTER SNAPSHOT (one read each)\n");
    LogPrintf("valid mask          = 0x%02lx (expected 0x3F)\n",
              (unsigned long)p->ulSnapshotValidMask);
    if ((p->ulSnapshotValidMask & 0x01UL) != 0)
        LogPrintf("WFDMA0_RST             [0x000D4100] = 0x%08lx\n", (unsigned long)p->ulWfdma0RstValue);
    if ((p->ulSnapshotValidMask & 0x02UL) != 0)
        LogPrintf("WFDMA0_BUSY_ENA        [0x000D413C] = 0x%08lx\n", (unsigned long)p->ulWfdma0BusyEnaValue);
    if ((p->ulSnapshotValidMask & 0x04UL) != 0)
        LogPrintf("MCU2HOST_SW_INT_ENA    [0x000D41F4] = 0x%08lx\n", (unsigned long)p->ulMcu2HostSwIntEnaValue);
    if ((p->ulSnapshotValidMask & 0x08UL) != 0)
        LogPrintf("WFDMA0_INT_RX_PRI      [0x000D4298] = 0x%08lx\n", (unsigned long)p->ulWfdma0IntRxPriValue);
    if ((p->ulSnapshotValidMask & 0x10UL) != 0)
        LogPrintf("WFDMA0_INT_TX_PRI      [0x000D429C] = 0x%08lx\n", (unsigned long)p->ulWfdma0IntTxPriValue);
    if ((p->ulSnapshotValidMask & 0x20UL) != 0) {
        LogPrintf("WFDMA_EXT_CSR_HIF_MISC [0x000D7044] = 0x%08lx\n", (unsigned long)p->ulWfdmaExtHifMiscValue);
        LogPrintf("HIF_MISC_BUSY          = %lu\n",
                  (unsigned long)(p->ulWfdmaExtHifMiscValue & 1UL));
    }
    LogPrintf("Snapshot values are raw; configuration bits are not changed.\n");

    if (p->ulMcuCmdReadStatus == MT7922_MMIO_READ_OK) {
        LogPrintf("\nMCU_CMD offset = 0x%08lx\n", (unsigned long)p->ulMcuCmdOffset);
        LogPrintf("MCU_CMD #1 = 0x%08lx\n", (unsigned long)p->ulMcuCmdValue1);
        LogPrintf("MCU_CMD #2 = 0x%08lx\n", (unsigned long)p->ulMcuCmdValue2);
        LogPrintf("MCU_CMD #3 = 0x%08lx\n", (unsigned long)p->ulMcuCmdValue3);
        LogPrintf("MCU_CMD samples = %lu identical=%s\n",
                  (unsigned long)p->ulMcuCmdSamplesCompleted,
                  p->ulMcuCmdSamplesIdentical ? "YES" : "NO");
        LogPrintf("MCU_CMD bits: WAKE_RX_PCIE=%lu STOP_DMA_FW_RELOAD=%lu STOP_DMA=%lu RESET_DONE=%lu RECOVERY_DONE=%lu NORMAL_STATE=%lu\n",
                  (unsigned long)((p->ulMcuCmdValue1 >> 0) & 1UL),
                  (unsigned long)((p->ulMcuCmdValue1 >> 1) & 1UL),
                  (unsigned long)((p->ulMcuCmdValue1 >> 2) & 1UL),
                  (unsigned long)((p->ulMcuCmdValue1 >> 3) & 1UL),
                  (unsigned long)((p->ulMcuCmdValue1 >> 4) & 1UL),
                  (unsigned long)((p->ulMcuCmdValue1 >> 5) & 1UL));
    } else {
        LogPrintf("MCU_CMD read status = %lu (not completed)\n", (unsigned long)p->ulMcuCmdReadStatus);
    }
    if (p->ulMcuIntEventReadStatus == MT7922_MMIO_READ_OK) {
        LogPrintf("\nMCU_INT_EVENT offset = 0x%08lx\n", (unsigned long)p->ulMcuIntEventOffset);
        LogPrintf("MCU_INT_EVENT #1 = 0x%08lx\n", (unsigned long)p->ulMcuIntEventValue1);
        LogPrintf("MCU_INT_EVENT #2 = 0x%08lx\n", (unsigned long)p->ulMcuIntEventValue2);
        LogPrintf("MCU_INT_EVENT #3 = 0x%08lx\n", (unsigned long)p->ulMcuIntEventValue3);
        LogPrintf("MCU_INT_EVENT samples = %lu identical=%s\n",
                  (unsigned long)p->ulMcuIntEventSamplesCompleted,
                  p->ulMcuIntEventSamplesIdentical ? "YES" : "NO");
        LogPrintf("MCU_INT_EVENT bits: DMA_STOPPED=%lu DMA_INIT=%lu SER_TRIGGER=%lu RESET_DONE=%lu\n",
                  (unsigned long)((p->ulMcuIntEventValue1 >> 0) & 1UL),
                  (unsigned long)((p->ulMcuIntEventValue1 >> 1) & 1UL),
                  (unsigned long)((p->ulMcuIntEventValue1 >> 2) & 1UL),
                  (unsigned long)((p->ulMcuIntEventValue1 >> 3) & 1UL));
        LogPrintf("No MCU event acknowledgement/write-back was made.\n");
    } else {
        LogPrintf("MCU_INT_EVENT read status = %lu (not completed)\n", (unsigned long)p->ulMcuIntEventReadStatus);
    }

    LogPrintf("\nADDITIONAL WFDMA / PREFETCH CONFIG SNAPSHOT\n");
    LogPrintf("valid mask = 0x%03lx (expected 0xFFF)\n", (unsigned long)p->ulExtendedSnapshotValidMask);
#define PRINT_EXT(bit, name, off, value) \
    do { if ((p->ulExtendedSnapshotValidMask & (1UL << (bit))) != 0) \
        LogPrintf(name " [0x%08lx] = 0x%08lx\n", (unsigned long)(off), (unsigned long)(value)); } while (0)
    PRINT_EXT(0, "WPDMA_PAUSE_RXQ_TH10", MT7922_WFDMA0_WPDMA_PAUSE_RXQ_TH10, p->ulWfdma0WpdmaPauseRxqTh10);
    PRINT_EXT(1, "WPDMA_PAUSE_RXQ_TH32", MT7922_WFDMA0_WPDMA_PAUSE_RXQ_TH32, p->ulWfdma0WpdmaPauseRxqTh32);
    PRINT_EXT(2, "WPDMA_PAUSE_RXQ_TH54", MT7922_WFDMA0_WPDMA_PAUSE_RXQ_TH54, p->ulWfdma0WpdmaPauseRxqTh54);
    PRINT_EXT(3, "WPDMA_PAUSE_RXQ_TH76", MT7922_WFDMA0_WPDMA_PAUSE_RXQ_TH76, p->ulWfdma0WpdmaPauseRxqTh76);
    PRINT_EXT(4, "WFDMA0_GLO_CFG_EXT0", MT7922_WFDMA0_GLO_CFG_EXT0, p->ulWfdma0GloCfgExt0);
    PRINT_EXT(5, "WFDMA0_GLO_CFG_EXT1", MT7922_WFDMA0_GLO_CFG_EXT1, p->ulWfdma0GloCfgExt1);
    PRINT_EXT(6, "WFDMA0_PRI_DLY_INT_CFG0", MT7922_WFDMA0_PRI_DLY_INT_CFG0, p->ulWfdma0PriDlyIntCfg0);
    PRINT_EXT(7, "WFDMA_PREFETCH_CTRL", MT7922_WFDMA_PREFETCH_CTRL, p->ulWfdmaPrefetchCtrl);
    PRINT_EXT(8, "WFDMA_PREFETCH_CFG0", MT7922_WFDMA_PREFETCH_CFG0, p->ulWfdmaPrefetchCfg0);
    PRINT_EXT(9, "WFDMA_PREFETCH_CFG1", MT7922_WFDMA_PREFETCH_CFG1, p->ulWfdmaPrefetchCfg1);
    PRINT_EXT(10, "WFDMA_PREFETCH_CFG2", MT7922_WFDMA_PREFETCH_CFG2, p->ulWfdmaPrefetchCfg2);
    PRINT_EXT(11, "WFDMA_PREFETCH_CFG3", MT7922_WFDMA_PREFETCH_CFG3, p->ulWfdmaPrefetchCfg3);
#undef PRINT_EXT
    LogPrintf("RXQ thresholds (low/high, 12-bit fields):\n");
    LogPrintf(" TH10 low=%lu high=%lu\n", (unsigned long)(p->ulWfdma0WpdmaPauseRxqTh10 & 0xFFFUL), (unsigned long)((p->ulWfdma0WpdmaPauseRxqTh10 >> 16) & 0xFFFUL));
    LogPrintf(" TH32 low=%lu high=%lu\n", (unsigned long)(p->ulWfdma0WpdmaPauseRxqTh32 & 0xFFFUL), (unsigned long)((p->ulWfdma0WpdmaPauseRxqTh32 >> 16) & 0xFFFUL));
    LogPrintf(" TH54 low=%lu high=%lu\n", (unsigned long)(p->ulWfdma0WpdmaPauseRxqTh54 & 0xFFFUL), (unsigned long)((p->ulWfdma0WpdmaPauseRxqTh54 >> 16) & 0xFFFUL));
    LogPrintf(" TH76 low=%lu high=%lu\n", (unsigned long)(p->ulWfdma0WpdmaPauseRxqTh76 & 0xFFFUL), (unsigned long)((p->ulWfdma0WpdmaPauseRxqTh76 >> 16) & 0xFFFUL));
    LogPrintf("\nWFDMA HOST INTERRUPT ENABLE (read only): 0x%08lx\n", (unsigned long)p->ulWfdma0HostIntEnaValue);

    LogPrintf("\nTX/RX DESCRIPTOR RING REGISTER SNAPSHOT\n");
    LogPrintf("ring valid mask = 0x%06lx (expected 0xFFFFFF)\n", (unsigned long)p->ulRingSnapshotValidMask);
    LogPrintf("TX data q0    [D4300..D430C] base/size/cpu/dma = %08lx %08lx %08lx %08lx\n",
        (unsigned long)p->ulRingSnapshot[0], (unsigned long)p->ulRingSnapshot[1],
        (unsigned long)p->ulRingSnapshot[2], (unsigned long)p->ulRingSnapshot[3]);
    LogPrintf("TX FWDL q16   [D4400..D440C] base/size/cpu/dma = %08lx %08lx %08lx %08lx\n",
        (unsigned long)p->ulRingSnapshot[4], (unsigned long)p->ulRingSnapshot[5],
        (unsigned long)p->ulRingSnapshot[6], (unsigned long)p->ulRingSnapshot[7]);
    LogPrintf("TX MCU-WM q17 [D4410..D441C] base/size/cpu/dma = %08lx %08lx %08lx %08lx\n",
        (unsigned long)p->ulRingSnapshot[8], (unsigned long)p->ulRingSnapshot[9],
        (unsigned long)p->ulRingSnapshot[10], (unsigned long)p->ulRingSnapshot[11]);
    LogPrintf("RX event q0   [D4500..D450C] base/size/cpu/dma = %08lx %08lx %08lx %08lx\n",
        (unsigned long)p->ulRingSnapshot[12], (unsigned long)p->ulRingSnapshot[13],
        (unsigned long)p->ulRingSnapshot[14], (unsigned long)p->ulRingSnapshot[15]);
    LogPrintf("RX MCU-WA q0  [D4540..D454C] base/size/cpu/dma = %08lx %08lx %08lx %08lx\n",
        (unsigned long)p->ulRingSnapshot[16], (unsigned long)p->ulRingSnapshot[17],
        (unsigned long)p->ulRingSnapshot[18], (unsigned long)p->ulRingSnapshot[19]);
    LogPrintf("RX data q0    [D4520..D452C] base/size/cpu/dma = %08lx %08lx %08lx %08lx\n",
        (unsigned long)p->ulRingSnapshot[20], (unsigned long)p->ulRingSnapshot[21],
        (unsigned long)p->ulRingSnapshot[22], (unsigned long)p->ulRingSnapshot[23]);
    LogPrintf("Reference queue sizes: TX data=2048, TX MCU-WM=256, TX FWDL=128, RX event=8, RX MCU-WA=512, RX data=1536.\n");
    LogPrintf("Observed size registers (array order TX0, TX16, TX17, RX-event, RX-WA, RX-data):\n");
    LogPrintf(" actual=%lu,%lu,%lu,%lu,%lu,%lu expected=2048,128,256,8,512,1536\n",
        (unsigned long)p->ulRingSnapshot[1], (unsigned long)p->ulRingSnapshot[5],
        (unsigned long)p->ulRingSnapshot[9], (unsigned long)p->ulRingSnapshot[13],
        (unsigned long)p->ulRingSnapshot[17], (unsigned long)p->ulRingSnapshot[21]);
    LogPrintf("Base/size checks (expected sizes in descriptors):\n");
    LogPrintf(" TX-data q0: %s / %s\n", p->ulRingSnapshot[0] ? "base-present" : "base-zero", p->ulRingSnapshot[1] == 2048UL ? "size-match" : "size-differs");
    LogPrintf(" TX-FWDL q16: %s / %s\n", p->ulRingSnapshot[4] ? "base-present" : "base-zero", p->ulRingSnapshot[5] == 128UL ? "size-match" : "size-differs");
    LogPrintf(" TX-MCU-WM q17: %s / %s\n", p->ulRingSnapshot[8] ? "base-present" : "base-zero", p->ulRingSnapshot[9] == 256UL ? "size-match" : "size-differs");
    LogPrintf(" RX-event q0: %s / %s\n", p->ulRingSnapshot[12] ? "base-present" : "base-zero", p->ulRingSnapshot[13] == 8UL ? "size-match" : "size-differs");
    LogPrintf(" RX-MCU-WA q0: %s / %s\n", p->ulRingSnapshot[16] ? "base-present" : "base-zero", p->ulRingSnapshot[17] == 512UL ? "size-match" : "size-differs");
    LogPrintf(" RX-data q0: %s / %s\n", p->ulRingSnapshot[20] ? "base-present" : "base-zero", p->ulRingSnapshot[21] == 1536UL ? "size-match" : "size-differs");
    LogPrintf("Each mt76 descriptor is 16 bytes: buf0, ctrl, buf1, info (4 little-endian DWords).\n");
    LogPrintf("Descriptor bases and index values are logged only; no DMA address is dereferenced.\n");
    LogPrintf("ring extension valid mask = 0x%04lx (expected 0x3FFF)\n", (unsigned long)p->ulRingExtSnapshotValidMask);
    { static const char *names[14] = { "TX0", "TX1", "TX2", "TX3", "TX4", "TX5", "TX6", "TX16", "TX17", "RX0", "RX2", "RX3", "RX4", "RX5" };
      static const ULONG offsets[14] = { MT7922_TX_RING0_EXT_CTRL, MT7922_TX_RING1_EXT_CTRL, MT7922_TX_RING2_EXT_CTRL, MT7922_TX_RING3_EXT_CTRL, MT7922_TX_RING4_EXT_CTRL, MT7922_TX_RING5_EXT_CTRL, MT7922_TX_RING6_EXT_CTRL, MT7922_TX_RING16_EXT_CTRL, MT7922_TX_RING17_EXT_CTRL, MT7922_RX_RING0_EXT_CTRL, MT7922_RX_RING2_EXT_CTRL, MT7922_RX_RING3_EXT_CTRL, MT7922_RX_RING4_EXT_CTRL, MT7922_RX_RING5_EXT_CTRL };
      unsigned int n;
      for (n = 0; n < 14; ++n)
          if ((p->ulRingExtSnapshotValidMask & (1UL << n)) != 0)
              LogPrintf("ring ext %-4s [0x%08lx] = 0x%08lx\n", names[n], (unsigned long)offsets[n], (unsigned long)p->ulRingExtSnapshot[n]);
    }

    LogPrintf("\nL1 REMAP / HOST-FIRMWARE OWNERSHIP\n");
    LogPrintf("L1 remap BAR0 offset = 0x%08lx; aperture = 0x%08lx\n", (unsigned long)p->ulL1RemapOffset, (unsigned long)p->ulL1RemapWindow);
    LogPrintf("remap original = 0x%08lx programmed = 0x%08lx flush readback = 0x%08lx\n", (unsigned long)p->ulL1RemapOriginal, (unsigned long)p->ulL1RemapProgrammed, (unsigned long)p->ulL1RemapFlushReadback);
    LogPrintf("TOP LPCR_HOST_BAND0 = 0x%08lx; FW_OWN=%lu DRV_OWN=%lu\n", (unsigned long)p->ulTopLpcrValue, (unsigned long)p->ulHostFwOwn, (unsigned long)p->ulHostDrvOwn);
    LogPrintf("TOP MISC = 0x%08lx; FW_STATE raw = %lu (%s)\n", (unsigned long)p->ulTopMiscValue, (unsigned long)p->ulFirmwareState, FirmwareStateText(p->ulFirmwareState));
    LogPrintf("Ownership bit pattern: %s\n", OwnershipBitsText(p->ulHostFwOwn, p->ulHostDrvOwn));
    LogPrintf("remap restore readback = 0x%08lx status=%lu (1=verified)\n", (unsigned long)p->ulL1RemapRestoreReadback, (unsigned long)p->ulL1RemapRestoreStatus);
    LogPrintf("Ownership is observational only: no HOST_OWN/FW_OWN bit was written and no handover was attempted.\n");

    LogPrintf("\nCONTIGUOUS PHYSICAL MEMORY PROBE (candidate addresses only)\n");
    LogPrintf("descriptor pool alloc rc=%lu phys=0x%08lx bytes=%lu free rc=%lu\n", (unsigned long)p->ulDescAllocRc, (unsigned long)p->ulDescPoolPhysical, (unsigned long)p->ulDescPoolBytes, (unsigned long)p->ulDescFreeRc);
    LogPrintf("RX buffer pool alloc rc=%lu phys=0x%08lx bytes=%lu free rc=%lu\n", (unsigned long)p->ulRxBufferAllocRc, (unsigned long)p->ulRxBufferPoolPhysical, (unsigned long)p->ulRxBufferPoolBytes, (unsigned long)p->ulRxBufferFreeRc);
    LogPrintf("planned pool total = %lu bytes (descriptor + RX buffers; excludes TX payload and software metadata)\n", (unsigned long)MT7922_DMA_PLAN_TOTAL_BYTES);
    LogPrintf("candidate descriptor ring bases (six queues):\n");
    LogPrintf(" TX data q0=0x%08lx TX FWDL q16=0x%08lx TX MCU-WM q17=0x%08lx\n", (unsigned long)p->ulCandidateDescPhys[0], (unsigned long)p->ulCandidateDescPhys[1], (unsigned long)p->ulCandidateDescPhys[2]);
    LogPrintf(" RX event q0=0x%08lx RX MCU-WA q0=0x%08lx RX data q0=0x%08lx\n", (unsigned long)p->ulCandidateDescPhys[3], (unsigned long)p->ulCandidateDescPhys[4], (unsigned long)p->ulCandidateDescPhys[5]);
    LogPrintf("candidate RX buffer starts: event=0x%08lx WA=0x%08lx data=0x%08lx\n", (unsigned long)p->ulCandidateRxBufferPhys[0], (unsigned long)p->ulCandidateRxBufferPhys[1], (unsigned long)p->ulCandidateRxBufferPhys[2]);
    LogPrintf("descriptor pool segment offsets: TX0=00000000 FWDL=00008000 WM=00008800 RX-event=00009800 RX-WA=00009880 RX-data=0000B880\n");
    LogPrintf("RX buffer group offsets: event=00000000 WA=00004000 data=00104000 (each buffer 2048 bytes)\n");
    LogPrintf("DMA plan valid mask=0x%02lx status=%lu (4=disjoint pools + CPU pattern tests passed; 3=free failure; memory freed after probe)\n", (unsigned long)p->ulDmaPlanValidMask, (unsigned long)p->ulDmaPlanStatus);
    LogPrintf("CPU memory test: %s\n", ((p->ulDmaPlanValidMask & 0x08UL) != 0) ? "PASS (CPU read/write only)" : "FAIL / NOT COMPLETE");
    LogPrintf("WARNING: physical addresses are temporary candidates, not a DMA mapping guarantee; they were never programmed into the card.\n");

    LogPrintf("\nFIRMWARE FILE STREAM VALIDATION (user-mode only; not loaded)\n");
    LogPrintf("Expected files: ..\\firmware\\mediatek\\WIFI_MT7922_patch_mcu_1_1_hdr.bin and WIFI_RAM_CODE_MT7922_1.bin\n");
    LogPrintf("Both files are read completely in 4096-byte chunks; CRC32 and dry-run transfer geometry are reported above.\n");
    LogPrintf("\nFull WLAN operation still requires MCU command/event transport, interrupt handling, RX refill and calibration/NIC-capability setup. WFDMA ring initialization is a separate explicit command.\n");
    LogPrintf("\nIn this read-only inventory, the L1 remap selector is the only MMIO register written (temporary select + exact restore/readback). No TOP ownership bit, DMA ring register or interrupt register is written by this command.\n");
    LogPrintf("Resource flags    = 0x%08lx\n", (unsigned long)p->ulResourceFlags);
    LogPrintf("Resource result   = %lu\n", (unsigned long)p->ulResourceResult);
    LogPrintf("This read-only inventory does not enable Bus Master/DMA and does not transfer firmware or WLAN data.\n");
    if (p->ulPciCommandRestoreStatus == MT7922_COMMAND_RESTORE_FAILED)
        LogPrintf("CRITICAL: PCI Command could not be restored. Power off/reboot; do not rerun.\n");
    if (p->ulL1RemapRestoreStatus == 2UL)
        LogPrintf("CRITICAL: L1 remap selector restore failed. BAR/RM claims were retained; reboot; do not rerun.\n");
    if (p->ulDmaPlanStatus == 3UL)
        LogPrintf("CRITICAL: D32FreeMem reported failure; temporary kernel memory may remain allocated. Reboot before further tests.\n");
}

static void PrintDmaResult(const MT7922_PCI_DIAG_PACKET *p)
{
    LogPrintf("\nR0.5 WFDMA result: %lu (%s)\n",
              (unsigned long)p->ulStatus, StatusText(p->ulStatus));
    LogPrintf("DMA state=%lu ring-mask=0x%02lx last-error=%lu\n",
              (unsigned long)p->ulDmaState,
              (unsigned long)p->ulDmaRingMask,
              (unsigned long)p->ulDmaLastError);
    LogPrintf("descriptor pool phys=0x%08lx bytes=%lu\n",
              (unsigned long)p->ulDescPoolPhysical,
              (unsigned long)p->ulDescPoolBytes);
    LogPrintf("RX buffer pool phys=0x%08lx bytes=%lu\n",
              (unsigned long)p->ulRxBufferPoolPhysical,
              (unsigned long)p->ulRxBufferPoolBytes);
    LogPrintf("PCI Command after operation=0x%04lx, WFDMA0_GLO_CFG=0x%08lx\n",
              (unsigned long)p->ulDmaPciCommandAfter,
              (unsigned long)p->ulDmaGloCfg);
    if (p->ulPcieLpctlOffset != 0UL)
        LogPrintf("PCIe LPCTL fixed BAR0+0x%05lx: before=0x%08lx SET_OWN=0x%08lx CLR_OWN=0x%08lx after=0x%08lx polls=%lu/%lu valid=0x%02lx\n",
                  (unsigned long)p->ulPcieLpctlOffset,
                  (unsigned long)p->ulPcieLpctlBefore,
                  (unsigned long)p->ulPcieLpctlAfterSetOwn,
                  (unsigned long)p->ulPcieLpctlAfterClrOwn,
                  (unsigned long)p->ulPcieLpctlAfter,
                  (unsigned long)p->ulPcieLpctlSetPollCount,
                  (unsigned long)p->ulPcieLpctlClrPollCount,
                  (unsigned long)p->ulPcieLpctlValidMask);
    if (p->ulStatus == MT7922_IOCTL_STATUS_OK &&
        p->ulDmaState == MT7922_DMA_STATE_RUNNING) {
        LogPrintf("Six WFDMA rings are running. No firmware was loaded; no IRQ handler, RX refill,\n");
        LogPrintf("MCU command transport, WLAN scan, association or network interface exists yet.\n");
    }
    if (p->ulDmaState == MT7922_DMA_STATE_RESOURCES_HELD)
        LogPrintf("WARNING: resources are retained. Use DMA_STOP; do not unload the driver or reboot by warm reset.\n");
}

static ULONG Crc32Update(ULONG crc, const unsigned char *data, size_t length)
{
    size_t i;
    unsigned int bit;
    crc = ~crc;
    for (i = 0; i < length; ++i) {
        crc ^= (ULONG)data[i];
        for (bit = 0; bit < 8; ++bit)
            crc = (crc >> 1) ^ ((crc & 1UL) ? 0xEDB88320UL : 0UL);
    }
    return ~crc;
}

static void CheckFirmwareFile(const char *path, const char *label)
{
    FILE *f;
    long size;
    unsigned char buffer[4096];
    size_t got;
    unsigned int i;
    ULONG crc;
    ULONG chunks;
    ULONG lastChunk;
    unsigned char head[16];
    size_t headBytes;

    f = fopen(path, "rb");
    if (f == 0) {
        LogPrintf("%s: NOT FOUND (%s)\n", label, path);
        return;
    }
    if (fseek(f, 0L, SEEK_END) != 0) {
        LogPrintf("%s: found, size query failed\n", label);
        fclose(f);
        return;
    }
    size = ftell(f);
    if (size <= 0 || fseek(f, 0L, SEEK_SET) != 0) {
        LogPrintf("%s: found, empty/invalid size\n", label);
        fclose(f);
        return;
    }
    headBytes = fread(head, 1, sizeof(head), f);
    if (fseek(f, 0L, SEEK_SET) != 0) {
        LogPrintf("%s: rewind failed\n", label);
        fclose(f);
        return;
    }
    crc = 0;
    chunks = 0;
    lastChunk = 0;
    while ((got = fread(buffer, 1, sizeof(buffer), f)) != 0) {
        crc = Crc32Update(crc, buffer, got);
        ++chunks;
        lastChunk = (ULONG)got;
    }
    if (ferror(f)) {
        LogPrintf("%s: read error during streaming validation\n", label);
        fclose(f);
        return;
    }
    LogPrintf("%s: READ-OK, %ld bytes, CRC32=%08lx\n", label, size, (unsigned long)crc);
    LogPrintf("  transfer plan: %lu chunks x 4096 bytes, final chunk=%lu bytes (dry-run only)\n",
              (unsigned long)chunks, (unsigned long)lastChunk);
    LogPrintf("  first %u bytes:", (unsigned int)headBytes);
    for (i = 0; i < (unsigned int)headBytes; ++i)
        LogPrintf(" %02x", (unsigned int)head[i]);
    LogPrintf("\n  NOTE: CRC32 detects accidental corruption; it is not a signature/authenticity check.\n");
    fclose(f);
}

int main(void)
{
    HFILE hfile;
    ULONG action;
    APIRET rc;
    MT7922_PCI_DIAG_PACKET packet;
    char answer[32];

    gLogFile = fopen("MT7922_R030.LOG", "w");
    LogPrintf("MT7922 ArcaOS WFDMA ring test R0.5\n");
    LogPrintf("Full output is duplicated to MT7922_R030.LOG.\n");
    LogPrintf("Scope: six WFDMA rings only; no firmware load and no WLAN operation.\n");
    LogPrintf("\nFIRMWARE FILE INTEGRITY CHECK (read only; firmware is NOT loaded):\n");
    CheckFirmwareFile("..\\firmware\\mediatek\\WIFI_MT7922_patch_mcu_1_1_hdr.bin", "ROM patch");
    CheckFirmwareFile("..\\firmware\\mediatek\\WIFI_RAM_CODE_MT7922_1.bin", "WM image");
    LogPrintf("\n");

    rc = DosOpen((PSZ)MT7922_DEVICE_NAME, &hfile, &action, 0, FILE_NORMAL,
                 OPEN_FLAG, OPEN_MODE, NULL);
    if (rc != 0) {
        LogPrintf("DosOpen(%s) failed: rc=%lu (0x%lx)\n",
                  MT7922_DEVICE_NAME, (unsigned long)rc, (unsigned long)rc);
        return FinishProgram(1);
    }

    InitPacket(&packet, MT7922_IOCTL_COMMAND_READ_PCI_INFO);
    rc = SendIoctl(hfile, &packet);
    if (rc != 0) {
        LogPrintf("PCI read IOCTL failed: rc=%lu (0x%lx)\n", (unsigned long)rc, (unsigned long)rc);
        PrintPciInfo(&packet);
        DosClose(hfile);
        return FinishProgram(2);
    }
    PrintPciInfo(&packet);
    if (packet.ulStatus != MT7922_IOCTL_STATUS_OK) {
        DosClose(hfile);
        return FinishProgram(3);
    }

    /* A second invocation can stop a still-running kernel-owned DMA setup. */
    if ((packet.ulPciCommand & (MT7922_PCI_COMMAND_MEMORY | MT7922_PCI_COMMAND_MASTER)) != 0) {
        LogPrintf("\nPCI Memory Space/Bus Master is currently enabled.\n");
        LogPrintf("This can be the R0.5 WFDMA instance left running by an earlier invocation.\n");
        LogPrintf("Type STOP to issue DMA_STOP; anything else leaves hardware untouched: ");
        if (fgets(answer, sizeof(answer), stdin) != NULL &&
            (strcmp(answer, "STOP\n") == 0 || strcmp(answer, "stop\n") == 0)) {
            InitPacket(&packet, MT7922_IOCTL_COMMAND_DMA_STOP);
            rc = SendIoctl(hfile, &packet);
            if (rc != 0)
                LogPrintf("DMA_STOP IOCTL transport rc=%lu (0x%lx)\n", (unsigned long)rc, (unsigned long)rc);
            PrintDmaResult(&packet);
            InitPacket(&packet, MT7922_IOCTL_COMMAND_READ_PCI_INFO);
            rc = SendIoctl(hfile, &packet);
            if (rc == 0 && packet.ulStatus == MT7922_IOCTL_STATUS_OK)
                LogPrintf("PCI Command after stop=0x%04lx\n", (unsigned long)packet.ulPciCommand);
            if (rc != 0 || packet.ulStatus != MT7922_IOCTL_STATUS_OK ||
                (packet.ulPciCommand & (MT7922_PCI_COMMAND_MEMORY | MT7922_PCI_COMMAND_MASTER)) != 0) {
                LogPrintf("CRITICAL: PCI decode/master bits remain active. Do not start another test; save this log and reboot.\n");
                DosClose(hfile);
                return FinishProgram(4);
            }
        } else {
            LogPrintf("Stop cancelled; no additional hardware access was made.\n");
            DosClose(hfile);
            return FinishProgram(0);
        }
        DosClose(hfile);
        return FinishProgram(0);
    }

    if ((packet.ulPciCommand & MT7922_PCI_COMMAND_IO) != 0) {
        LogPrintf("PCI I/O decode is already enabled. R0.5 refuses to initialize DMA.\n");
        DosClose(hfile);
        return FinishProgram(4);
    }

    LogPrintf("\nPCI identification complete. Press ENTER for the read-only WFDMA/MCU inventory, or Ctrl-C to exit.\n");
    (void)fgets(answer, sizeof(answer), stdin);
    InitPacket(&packet, MT7922_IOCTL_COMMAND_TEST_MMIO_READ);
    rc = SendIoctl(hfile, &packet);
    if (rc != 0)
        LogPrintf("Read-only MMIO inventory IOCTL rc=%lu (0x%lx)\n", (unsigned long)rc, (unsigned long)rc);
    PrintMmioResult(&packet);
    if (rc != 0 || packet.ulStatus != MT7922_IOCTL_STATUS_OK) {
        DosClose(hfile);
        return FinishProgram(5);
    }

    LogPrintf("\nR0.5 DMA preflight: allocate the exact descriptor/RX/TX pools and verify\n");
    LogPrintf("the CPU-linear to CPU-physical mapping on every 4 KiB page. No BAR, PCI\n");
    LogPrintf("command, Bus Master or WFDMA register is touched by this preflight.\n");
    InitPacket(&packet, MT7922_IOCTL_COMMAND_DMA_VERIFY);
    rc = SendIoctl(hfile, &packet);
    if (rc != 0 || packet.ulStatus != MT7922_IOCTL_STATUS_OK ||
        packet.ulDmaAddressCheckStatus != MT7922_DMA_ADDR_CHECK_CPU_PHYS_MATCH) {
        LogPrintf("DMA address preflight failed: IOCTL rc=%lu status=%lu pool=%lu offset=0x%08lx\n",
                  (unsigned long)rc, (unsigned long)packet.ulStatus,
                  (unsigned long)packet.ulDmaAddressCheckBadPool,
                  (unsigned long)packet.ulDmaAddressCheckBadOffset);
        LogPrintf("expected=0x%08lx actual=0x%08lx; no Bus Master was enabled.\n",
                  (unsigned long)packet.ulDmaAddressCheckExpected,
                  (unsigned long)packet.ulDmaAddressCheckActual);
        if (packet.ulStatus == MT7922_IOCTL_STATUS_MEMORY_FREE_FAIL) {
            LogPrintf("A preflight pool remained allocated; trying DMA_STOP cleanup.\n");
            InitPacket(&packet, MT7922_IOCTL_COMMAND_DMA_STOP);
            rc = SendIoctl(hfile, &packet);
            if (rc != 0 || packet.ulStatus != MT7922_IOCTL_STATUS_OK)
                LogPrintf("DMA_STOP cleanup also failed: IOCTL=%lu status=%lu\n",
                          (unsigned long)rc, (unsigned long)packet.ulStatus);
        }
        DosClose(hfile);
        return FinishProgram(6);
    }
    LogPrintf("CPU linear/physical mapping: PASS (%lu page checks).\n",
              (unsigned long)packet.ulDmaAddressCheckCount);
    LogPrintf("Descriptor=0x%08lx RX=0x%08lx TX=0x%08lx\n",
              (unsigned long)packet.ulDescPoolPhysical,
              (unsigned long)packet.ulRxBufferPoolPhysical,
              (unsigned long)packet.ulTxBufferPoolPhysical);
    if (packet.ulDmaIommuState != MT7922_DMA_IOMMU_STATE_DISABLED) {
        LogPrintf("AMD-Vi/IOMMU status is %s (state=%lu, units=%lu).\n",
                  packet.ulDmaIommuState == MT7922_DMA_IOMMU_STATE_ACTIVE ? "ACTIVE" : "UNKNOWN",
                  (unsigned long)packet.ulDmaIommuState,
                  (unsigned long)packet.ulDmaIommuUnitCount);
        LogPrintf("No manual override exists. WFDMA and Bus Master remain disabled.\n");
        DosClose(hfile);
        return FinishProgram(6);
    }
    if (packet.ulDmaIommuControl == 0xFFFFFFFFUL)
        LogPrintf("AMD-Vi MMIO base window is not enabled (Capability Enable=0, reset-0/RW1S); its control register is inaccessible.\n");
    else
        LogPrintf("AMD-Vi Control.IommuEn was read and is zero.\n");
    LogPrintf("Function=0x%04lx cap=0x%02lx base=0x%08lx control=0x%08lx\n",
              (unsigned long)packet.ulDmaIommuBdf,
              (unsigned long)packet.ulDmaIommuCapOffset,
              (unsigned long)packet.ulDmaIommuBase,
              (unsigned long)packet.ulDmaIommuControl);

    LogPrintf("No firmware is transferred by this ring test. No interrupt handler or RX refill exists.\n");
    LogPrintf("Type RINGTEST to initialize rings after the address and IOMMU checks: ");
    if (fgets(answer, sizeof(answer), stdin) == NULL || strcmp(answer, "RINGTEST\n") != 0) {
        LogPrintf("Ring test cancelled.\n");
        DosClose(hfile);
        return FinishProgram(0);
    }

    InitPacket(&packet, MT7922_IOCTL_COMMAND_DMA_INITIALIZE);
    packet.ulDmaConfirm = 0UL; /* Driver performs its own AMD-Vi check. */
    rc = SendIoctl(hfile, &packet);
    if (rc != 0)
        LogPrintf("DMA_INITIALIZE IOCTL transport rc=%lu (0x%lx)\n", (unsigned long)rc, (unsigned long)rc);
    PrintDmaResult(&packet);
    if (rc != 0 || packet.ulStatus != MT7922_IOCTL_STATUS_OK ||
        packet.ulDmaState != MT7922_DMA_STATE_RUNNING) {
        DosClose(hfile);
        return FinishProgram(6);
    }

    LogPrintf("\nWFDMA is now running with the RX rings posted.\n");
    LogPrintf("Type STOP to stop WFDMA, clear the ring registers and free the retained memory.\n");
    LogPrintf("Type KEEP to leave the kernel driver instance running; a later MT7922TEST run can stop it.\n");
    LogPrintf("STOP / KEEP: ");
    if (fgets(answer, sizeof(answer), stdin) != NULL &&
        (strcmp(answer, "STOP\n") == 0 || strcmp(answer, "stop\n") == 0)) {
        InitPacket(&packet, MT7922_IOCTL_COMMAND_DMA_STOP);
        rc = SendIoctl(hfile, &packet);
        if (rc != 0)
            LogPrintf("DMA_STOP IOCTL transport rc=%lu (0x%lx)\n", (unsigned long)rc, (unsigned long)rc);
        PrintDmaResult(&packet);
        DosClose(hfile);
        return FinishProgram((rc == 0 && packet.ulStatus == MT7922_IOCTL_STATUS_OK) ? 0 : 7);
    }
    LogPrintf("WFDMA remains active in the loaded kernel driver. Run MT7922TEST again and type STOP to clean up.\n");
    DosClose(hfile);
    return FinishProgram(0);
}
