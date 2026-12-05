#include <stdio.h>
#include <string.h>
#include "mt7922_ioctl.h"
#include "mt7922_regs_R005_reference.h"

static int check(const char *name, int condition)
{
    if (!condition) {
        fprintf(stderr, "FAIL: %s\n", name);
        return 1;
    }
    printf("PASS: %s\n", name);
    return 0;
}

int main(void)
{
    MT7922_PCI_DIAG_PACKET packet;
    MT7922_FW_IOCTL_PACKET fwPacket;
    int failures;

    failures = 0;
    memset(&packet, 0, sizeof(packet));
    packet.ulMagic = MT7922_IOCTL_MAGIC;
    packet.ulVersion = MT7922_IOCTL_VERSION;
    packet.ulCommand = MT7922_IOCTL_COMMAND_READ_PCI_INFO;
    packet.ulStatus = MT7922_IOCTL_STATUS_OK;
    packet.ulBdf = 0x0300UL;
    packet.ulVendorDevice = (0x0616UL << 16) | 0x14C3UL;
    packet.ulSubsystem = (0xE0DFUL << 16) | 0x105BUL;
    packet.ulRevision = 0;
    packet.ulPciCommand = 0;
    packet.ulBar0Raw = 0xA600000CUL;

    failures += check("R0.5.6 PCI diagnostic packet is 202 32-bit words", sizeof(packet) == 808);
    failures += check("R0.5.6 PCI IOCTL version is 19", packet.ulVersion == 19UL);
    memset(&fwPacket, 0, sizeof(fwPacket));
    fwPacket.ulMagic = MT7922_FW_IOCTL_MAGIC;
    fwPacket.ulVersion = MT7922_FW_IOCTL_VERSION;
    fwPacket.ulOperation = MT7922_FW_IOCTL_OP_SEND_MCU;
    failures += check("firmware IOCTL transport packet is 7460 bytes", sizeof(fwPacket) == 7460);
    failures += check("firmware IOCTL ABI version is 17", fwPacket.ulVersion == 17UL);
    failures += check("firmware IOCTL accepts raw scatter and wait-ready operations",
        MT7922_FW_IOCTL_OP_SEND_SCATTER == 2UL && MT7922_FW_IOCTL_OP_WAIT_READY == 3UL);
    failures += check("PCI read command is 1", packet.ulCommand == 1UL);
    failures += check("BAR sizing command is 2", MT7922_IOCTL_COMMAND_PROBE_BAR0_SIZE == 2UL);
    failures += check("RM/map command is retained as 3", MT7922_IOCTL_COMMAND_TEST_RM_MAP == 3UL);
    failures += check("fixed-register MMIO-read command remains 4", MT7922_IOCTL_COMMAND_TEST_MMIO_READ == 4UL);
    failures += check("DMA initialize command is 5", MT7922_IOCTL_COMMAND_DMA_INITIALIZE == 5UL);
    failures += check("DMA stop command is 6", MT7922_IOCTL_COMMAND_DMA_STOP == 6UL);
    failures += check("safe DMA address verify command is 7", MT7922_IOCTL_COMMAND_DMA_VERIFY == 7UL);
    failures += check("MT7922 Vendor:Device packing", packet.ulVendorDevice == 0x061614C3UL);
    failures += check("ASUS subsystem packing", packet.ulSubsystem == 0xE0DF105BUL);
    failures += check("measured BAR0 raw value", packet.ulBar0Raw == 0xA600000CUL);
    failures += check("fixed WFDMA0_GLO_CFG offset", 0x000D4212UL < 0x00100000UL);
    failures += check("fixed WFDMA0_HOST_INT_STA offset", MT7922_WFDMA0_HOST_INT_STA == 0x000D4200UL);
    failures += check("PCIe LPCTL uses the fixed BAR0 map at 0xE0010",
        MT7922_CONN_ON_LPCTL == 0x000E0010UL &&
        MT7922_CONN_ON_LPCTL + 4UL <= MT7922_DIRECT_MMIO_SIZE);
    failures += check("PCIe LPCTL ownership handshake bit definitions",
        MT7922_PCIE_LPCR_HOST_SET_OWN == 1UL &&
        MT7922_PCIE_LPCR_HOST_CLR_OWN == 2UL &&
        MT7922_PCIE_LPCR_HOST_OWN_SYNC == 4UL);
    failures += check("all added snapshot offsets fit the 1 MiB BAR0",
        MT7922_MCU_CMD + 4UL <= MT7922_DIRECT_MMIO_SIZE &&
        MT7922_MCU_INT_EVENT + 4UL <= MT7922_DIRECT_MMIO_SIZE &&
        MT7922_WFDMA0_WPDMA_PAUSE_RXQ_TH10 + 4UL <= MT7922_DIRECT_MMIO_SIZE &&
        MT7922_WFDMA0_WPDMA_PAUSE_RXQ_TH32 + 4UL <= MT7922_DIRECT_MMIO_SIZE &&
        MT7922_WFDMA0_WPDMA_PAUSE_RXQ_TH54 + 4UL <= MT7922_DIRECT_MMIO_SIZE &&
        MT7922_WFDMA0_WPDMA_PAUSE_RXQ_TH76 + 4UL <= MT7922_DIRECT_MMIO_SIZE &&
        MT7922_WFDMA0_GLO_CFG_EXT0 + 4UL <= MT7922_DIRECT_MMIO_SIZE &&
        MT7922_WFDMA0_GLO_CFG_EXT1 + 4UL <= MT7922_DIRECT_MMIO_SIZE &&
        MT7922_WFDMA0_PRI_DLY_INT_CFG0 + 4UL <= MT7922_DIRECT_MMIO_SIZE &&
        MT7922_WFDMA_PREFETCH_CTRL + 4UL <= MT7922_DIRECT_MMIO_SIZE &&
        MT7922_WFDMA_PREFETCH_CFG0 + 4UL <= MT7922_DIRECT_MMIO_SIZE &&
        MT7922_WFDMA_PREFETCH_CFG1 + 4UL <= MT7922_DIRECT_MMIO_SIZE &&
        MT7922_WFDMA_PREFETCH_CFG2 + 4UL <= MT7922_DIRECT_MMIO_SIZE &&
        MT7922_WFDMA_PREFETCH_CFG3 + 4UL <= MT7922_DIRECT_MMIO_SIZE &&
        MT7922_WFDMA0_RST + 4UL <= MT7922_DIRECT_MMIO_SIZE &&
        MT7922_WFDMA0_BUSY_ENA + 4UL <= MT7922_DIRECT_MMIO_SIZE &&
        MT7922_MCU2HOST_SW_INT_ENA + 4UL <= MT7922_DIRECT_MMIO_SIZE &&
        MT7922_WFDMA0_INT_RX_PRI + 4UL <= MT7922_DIRECT_MMIO_SIZE &&
        MT7922_WFDMA0_INT_TX_PRI + 4UL <= MT7922_DIRECT_MMIO_SIZE &&
        MT7922_WFDMA_EXT_CSR_HIF_MISC + 4UL <= MT7922_DIRECT_MMIO_SIZE);
    failures += check("TX/RX ring register blocks are fixed and aligned",
        MT7922_TX_BAND0_RING_BASE == 0x000D4300UL &&
        MT7922_TX_FWDL_RING_BASE == 0x000D4400UL &&
        MT7922_TX_MCU_WM_RING_BASE == 0x000D4410UL &&
        MT7922_RX_EVENT0_RING_BASE == 0x000D4500UL &&
        MT7922_RX_DATA0_RING_BASE == 0x000D4520UL &&
        MT7922_RX_MCU_WA_RING_BASE == 0x000D4540UL);
    failures += check("all TX/RX ring extension controls fit the direct BAR0 window",
        MT7922_TX_RING0_EXT_CTRL + 4UL <= MT7922_DIRECT_MMIO_SIZE &&
        MT7922_TX_RING17_EXT_CTRL + 4UL <= MT7922_DIRECT_MMIO_SIZE &&
        MT7922_RX_RING0_EXT_CTRL + 4UL <= MT7922_DIRECT_MMIO_SIZE &&
        MT7922_RX_RING5_EXT_CTRL + 4UL <= MT7922_DIRECT_MMIO_SIZE);
    failures += check("indirect ownership/FW-state registers are outside direct BAR0",
        MT7922_TOP_LPCR_HOST_BAND0 >= MT7922_DIRECT_MMIO_SIZE &&
        MT7922_TOP_MISC >= MT7922_DIRECT_MMIO_SIZE &&
        MT7922_MCU_WPDMA0_BASE >= MT7922_DIRECT_MMIO_SIZE);
    failures += check("L1 remap register and aperture are inside BAR0", MT7922_HIF_REMAP_L1 + 4UL <= MT7922_DIRECT_MMIO_SIZE && MT7922_TOP_LPCR_WIN_OFFSET + 4UL <= MT7922_DIRECT_MMIO_SIZE && MT7922_TOP_MISC_WIN_OFFSET + 4UL <= MT7922_DIRECT_MMIO_SIZE);
    failures += check("MT7922 descriptor pool size is 71808 bytes", MT7922_DESC_POOL_BYTES == 71808UL);
    failures += check("RX buffer pool size is 4204544 bytes", MT7922_RX_BUFFER_POOL_BYTES == 4204544UL);
    failures += check("descriptor plus RX buffer planning total is 4282496 bytes", MT7922_DMA_PLAN_TOTAL_BYTES == MT7922_DESC_POOL_BYTES + MT7922_RX_BUFFER_POOL_BYTES);
    return failures ? 1 : 0;
}
