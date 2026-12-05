#include <stdio.h>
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
    unsigned long sample;
    int failures = 0;

    failures += check("WFDMA0 global config BAR offset is 0xD4208",
        MT7922_WFDMA0_GLO_CFG == 0x000D4208UL);
    failures += check("WFDMA0 host interrupt status BAR offset is 0xD4200",
        MT7922_WFDMA0_HOST_INT_STA == 0x000D4200UL);
    failures += check("HOST_INT_STA read is aligned and fits 1 MiB BAR",
        (MT7922_WFDMA0_HOST_INT_STA & 3UL) == 0 &&
        MT7922_WFDMA0_HOST_INT_STA + MT7922_WFDMA0_HOST_INT_STA_SIZE <= MT7922_DIRECT_MMIO_SIZE);
    failures += check("added fixed WFDMA snapshot offsets match upstream map",
        MT7922_WFDMA0_RST == 0x000D4100UL &&
        MT7922_WFDMA0_BUSY_ENA == 0x000D413CUL &&
        MT7922_MCU2HOST_SW_INT_ENA == 0x000D41F4UL &&
        MT7922_WFDMA0_INT_RX_PRI == 0x000D4298UL &&
        MT7922_WFDMA0_INT_TX_PRI == 0x000D429CUL &&
        MT7922_WFDMA_EXT_CSR_HIF_MISC == 0x000D7044UL);
    failures += check("all six snapshot registers are 32-bit aligned and in BAR0",
        (MT7922_WFDMA0_RST & 3UL) == 0 && MT7922_WFDMA0_RST + 4UL <= MT7922_DIRECT_MMIO_SIZE &&
        (MT7922_WFDMA0_BUSY_ENA & 3UL) == 0 && MT7922_WFDMA0_BUSY_ENA + 4UL <= MT7922_DIRECT_MMIO_SIZE &&
        (MT7922_MCU2HOST_SW_INT_ENA & 3UL) == 0 && MT7922_MCU2HOST_SW_INT_ENA + 4UL <= MT7922_DIRECT_MMIO_SIZE &&
        (MT7922_WFDMA0_INT_RX_PRI & 3UL) == 0 && MT7922_WFDMA0_INT_RX_PRI + 4UL <= MT7922_DIRECT_MMIO_SIZE &&
        (MT7922_WFDMA0_INT_TX_PRI & 3UL) == 0 && MT7922_WFDMA0_INT_TX_PRI + 4UL <= MT7922_DIRECT_MMIO_SIZE &&
        (MT7922_WFDMA_EXT_CSR_HIF_MISC & 3UL) == 0 && MT7922_WFDMA_EXT_CSR_HIF_MISC + 4UL <= MT7922_DIRECT_MMIO_SIZE);
    failures += check("register is 32-bit aligned",
        (MT7922_WFDMA0_GLO_CFG & 3UL) == 0);
    failures += check("register fits first 1 MiB BAR window",
        MT7922_WFDMA0_GLO_CFG + 4UL <= MT7922_DIRECT_MMIO_SIZE);
    failures += check("MCU status registers use documented offsets",
        MT7922_MCU_CMD == 0x000D41F0UL && MT7922_MCU_INT_EVENT == 0x00003108UL);
    failures += check("all R016 additional offsets are aligned and within BAR0",
        (MT7922_MCU_CMD & 3UL) == 0 && MT7922_MCU_CMD + 4UL <= MT7922_DIRECT_MMIO_SIZE &&
        (MT7922_MCU_INT_EVENT & 3UL) == 0 && MT7922_MCU_INT_EVENT + 4UL <= MT7922_DIRECT_MMIO_SIZE &&
        (MT7922_WFDMA0_WPDMA_PAUSE_RXQ_TH10 & 3UL) == 0 && MT7922_WFDMA0_WPDMA_PAUSE_RXQ_TH10 + 4UL <= MT7922_DIRECT_MMIO_SIZE &&
        (MT7922_WFDMA0_WPDMA_PAUSE_RXQ_TH32 & 3UL) == 0 && MT7922_WFDMA0_WPDMA_PAUSE_RXQ_TH32 + 4UL <= MT7922_DIRECT_MMIO_SIZE &&
        (MT7922_WFDMA0_WPDMA_PAUSE_RXQ_TH54 & 3UL) == 0 && MT7922_WFDMA0_WPDMA_PAUSE_RXQ_TH54 + 4UL <= MT7922_DIRECT_MMIO_SIZE &&
        (MT7922_WFDMA0_WPDMA_PAUSE_RXQ_TH76 & 3UL) == 0 && MT7922_WFDMA0_WPDMA_PAUSE_RXQ_TH76 + 4UL <= MT7922_DIRECT_MMIO_SIZE &&
        (MT7922_WFDMA0_GLO_CFG_EXT0 & 3UL) == 0 && MT7922_WFDMA0_GLO_CFG_EXT0 + 4UL <= MT7922_DIRECT_MMIO_SIZE &&
        (MT7922_WFDMA0_GLO_CFG_EXT1 & 3UL) == 0 && MT7922_WFDMA0_GLO_CFG_EXT1 + 4UL <= MT7922_DIRECT_MMIO_SIZE &&
        (MT7922_WFDMA0_PRI_DLY_INT_CFG0 & 3UL) == 0 && MT7922_WFDMA0_PRI_DLY_INT_CFG0 + 4UL <= MT7922_DIRECT_MMIO_SIZE &&
        (MT7922_WFDMA_PREFETCH_CTRL & 3UL) == 0 && MT7922_WFDMA_PREFETCH_CTRL + 4UL <= MT7922_DIRECT_MMIO_SIZE &&
        (MT7922_WFDMA_PREFETCH_CFG0 & 3UL) == 0 && MT7922_WFDMA_PREFETCH_CFG0 + 4UL <= MT7922_DIRECT_MMIO_SIZE &&
        (MT7922_WFDMA_PREFETCH_CFG1 & 3UL) == 0 && MT7922_WFDMA_PREFETCH_CFG1 + 4UL <= MT7922_DIRECT_MMIO_SIZE &&
        (MT7922_WFDMA_PREFETCH_CFG2 & 3UL) == 0 && MT7922_WFDMA_PREFETCH_CFG2 + 4UL <= MT7922_DIRECT_MMIO_SIZE &&
        (MT7922_WFDMA_PREFETCH_CFG3 & 3UL) == 0 && MT7922_WFDMA_PREFETCH_CFG3 + 4UL <= MT7922_DIRECT_MMIO_SIZE);

    sample = MT7922_WFDMA0_GLO_CFG_TX_DMA_EN |
             MT7922_WFDMA0_GLO_CFG_RX_DMA_BUSY;
    failures += check("TX enable bit decoding",
        (sample & MT7922_WFDMA0_GLO_CFG_TX_DMA_EN) != 0);
    failures += check("TX busy bit remains clear in sample",
        (sample & MT7922_WFDMA0_GLO_CFG_TX_DMA_BUSY) == 0);
    failures += check("RX enable bit remains clear in sample",
        (sample & MT7922_WFDMA0_GLO_CFG_RX_DMA_EN) == 0);
    failures += check("RX busy bit decoding",
        (sample & MT7922_WFDMA0_GLO_CFG_RX_DMA_BUSY) != 0);
    failures += check("TX/RX status masks occupy low nibble only",
        (MT7922_WFDMA0_GLO_CFG_TX_DMA_EN |
         MT7922_WFDMA0_GLO_CFG_TX_DMA_BUSY |
         MT7922_WFDMA0_GLO_CFG_RX_DMA_EN |
         MT7922_WFDMA0_GLO_CFG_RX_DMA_BUSY) == 0x0FUL);

    failures += check("ring queue register blocks have 16-byte stride",
        MT7922_TX_BAND0_RING_BASE == 0xD4300UL &&
        MT7922_TX_FWDL_RING_BASE == 0xD4400UL &&
        MT7922_TX_MCU_WM_RING_BASE == 0xD4410UL &&
        MT7922_RX_EVENT0_RING_BASE == 0xD4500UL &&
        MT7922_RX_DATA0_RING_BASE == 0xD4520UL);
    failures += check("TX/RX per-ring extension controls match documented offsets",
        MT7922_TX_RING0_EXT_CTRL == 0xD4600UL && MT7922_TX_RING17_EXT_CTRL == 0xD4644UL &&
        MT7922_RX_RING0_EXT_CTRL == 0xD4680UL && MT7922_RX_RING5_EXT_CTRL == 0xD4694UL);
    return failures ? 1 : 0;
}
