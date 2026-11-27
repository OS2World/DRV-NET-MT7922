/* SPDX-License-Identifier: BSD-2-Clause */
/* (c) Sigurd Fastenrath - 2026 */
#ifndef MT7922_REGS_H
#define MT7922_REGS_H

/* MT792x register addresses based on the upstream Linux mt76 register map.
 * R0.1.7 performs fixed-address read-only register/ring inventory diagnostics after explicit
 * user-mode confirmation and only when PCI PMCSR already reports D0. PCI Memory
 * Space is enabled temporarily and the original PCI Command word is restored
 * and verified. No MMIO writes, bus mastering, DMA, firmware, or power changes.
 */
/* The PCIe frontend uses direct BAR offsets for this first 1 MiB aperture.
 * WFDMA0 registers begin at 0xD4000, so BAR0 must cover at least 1 MiB.
 */
#define MT7922_DIRECT_MMIO_SIZE             0x00100000UL
#define MT7922_WFDMA0_BASE                  0x000D4000u
#define MT7922_WFDMA0_INT_RX_PRI            (MT7922_WFDMA0_BASE + 0x0298u)
#define MT7922_WFDMA0_INT_TX_PRI            (MT7922_WFDMA0_BASE + 0x029Cu)
#define MT7922_WFDMA0_GLO_CFG_EXT0          (MT7922_WFDMA0_BASE + 0x02B0u)
#define MT7922_WFDMA0_GLO_CFG_EXT1          (MT7922_WFDMA0_BASE + 0x02B4u)
#define MT7922_WFDMA0_PRI_DLY_INT_CFG0      (MT7922_WFDMA0_BASE + 0x02F0u)
#define MT7922_WFDMA0_WPDMA_PAUSE_RXQ_TH10  (MT7922_WFDMA0_BASE + 0x0260u)
#define MT7922_WFDMA0_WPDMA_PAUSE_RXQ_TH32  (MT7922_WFDMA0_BASE + 0x0264u)
#define MT7922_WFDMA0_WPDMA_PAUSE_RXQ_TH54  (MT7922_WFDMA0_BASE + 0x0268u)
#define MT7922_WFDMA0_WPDMA_PAUSE_RXQ_TH76  (MT7922_WFDMA0_BASE + 0x026Cu)
#define MT7922_WPDMA_PAUSE_RXQ_L_TH_MASK    0x00000FFFUL
#define MT7922_WPDMA_PAUSE_RXQ_H_TH_MASK    0x0FFF0000UL
#define MT7922_WFDMA_EXT_CSR_BASE           0x000D7000u
#define MT7922_WFDMA_EXT_CSR_HIF_MISC       (MT7922_WFDMA_EXT_CSR_BASE + 0x0044u)
#define MT7922_WFDMA_EXT_CSR_HIF_MISC_BUSY  (1UL << 0)
#define MT7922_WFDMA_PREFETCH_CTRL          (MT7922_WFDMA_EXT_CSR_BASE + 0x0030u)
#define MT7922_WFDMA_PREFETCH_CFG0          (MT7922_WFDMA_EXT_CSR_BASE + 0x00F0u)
#define MT7922_WFDMA_PREFETCH_CFG1          (MT7922_WFDMA_EXT_CSR_BASE + 0x00F4u)
#define MT7922_WFDMA_PREFETCH_CFG2          (MT7922_WFDMA_EXT_CSR_BASE + 0x00F8u)
#define MT7922_WFDMA_PREFETCH_CFG3          (MT7922_WFDMA_EXT_CSR_BASE + 0x00FCu)
#define MT7922_WFDMA0_RST                   (MT7922_WFDMA0_BASE + 0x0100u)
#define MT7922_WFDMA0_BUSY_ENA              (MT7922_WFDMA0_BASE + 0x013Cu)
#define MT7922_MCU_CMD                      (MT7922_WFDMA0_BASE + 0x01F0u)
#define MT7922_MCU_CMD_WAKE_RX_PCIE         (1UL << 0)
#define MT7922_MCU_CMD_STOP_DMA_FW_RELOAD   (1UL << 1)
#define MT7922_MCU_CMD_STOP_DMA             (1UL << 2)
#define MT7922_MCU_CMD_RESET_DONE           (1UL << 3)
#define MT7922_MCU_CMD_RECOVERY_DONE        (1UL << 4)
#define MT7922_MCU_CMD_NORMAL_STATE         (1UL << 5)
#define MT7922_MCU_INT_EVENT                (0x00003000u + 0x0108u)
#define MT7922_MCU_INT_EVENT_DMA_STOPPED    (1UL << 0)
#define MT7922_MCU_INT_EVENT_DMA_INIT       (1UL << 1)
#define MT7922_MCU_INT_EVENT_SER_TRIGGER    (1UL << 2)
#define MT7922_MCU_INT_EVENT_RESET_DONE     (1UL << 3)
#define MT7922_MCU2HOST_SW_INT_ENA          (MT7922_WFDMA0_BASE + 0x01F4u)
#define MT7922_WFDMA0_HOST_INT_STA          (MT7922_WFDMA0_BASE + 0x0200u)
#define MT7922_WFDMA0_HOST_INT_STA_SIZE     4UL
#define MT7922_WFDMA0_GLO_CFG               (MT7922_WFDMA0_BASE + 0x0208u)
#define MT7922_WFDMA0_HOST_INT_ENA          (MT7922_WFDMA0_BASE + 0x0204u)
#define MT7922_WFDMA0_RST_DTX_PTR           (MT7922_WFDMA0_BASE + 0x020Cu)

/* WFDMA descriptor ring register blocks. Each block contains four DWords:
 * descriptor base, ring size, CPU index and DMA index. Reading these values
 * does not dereference DMA addresses or allocate/enable a ring.
 */
#define MT7922_TX_RING_BASE                 (MT7922_WFDMA0_BASE + 0x0300u)
#define MT7922_RX_EVENT_RING_BASE           (MT7922_WFDMA0_BASE + 0x0500u)
#define MT7922_RX_DATA_RING_BASE            (MT7922_WFDMA0_BASE + 0x0520u)
#define MT7922_RING_REG_STRIDE              0x0010u
#define MT7922_RING_REG_DESC_BASE           0x0000u
#define MT7922_RING_REG_SIZE                0x0004u
#define MT7922_RING_REG_CPU_IDX             0x0008u
#define MT7922_RING_REG_DMA_IDX             0x000Cu

#define MT7922_TX_BAND0_RING_BASE           (MT7922_TX_RING_BASE + 0u * MT7922_RING_REG_STRIDE)
#define MT7922_TX_FWDL_RING_BASE            (MT7922_TX_RING_BASE + 16u * MT7922_RING_REG_STRIDE)
#define MT7922_TX_MCU_WM_RING_BASE          (MT7922_TX_RING_BASE + 17u * MT7922_RING_REG_STRIDE)
#define MT7922_RX_EVENT0_RING_BASE          (MT7922_RX_EVENT_RING_BASE + 0u * MT7922_RING_REG_STRIDE)
#define MT7922_RX_DATA0_RING_BASE           (MT7922_RX_DATA_RING_BASE + 0u * MT7922_RING_REG_STRIDE)

/* Per-ring prefetch/extension controls: TX rings 0..6, 16, 17 and RX 0,2..5. */
#define MT7922_TX_RING0_EXT_CTRL            (MT7922_WFDMA0_BASE + 0x0600u)
#define MT7922_TX_RING1_EXT_CTRL            (MT7922_WFDMA0_BASE + 0x0604u)
#define MT7922_TX_RING2_EXT_CTRL            (MT7922_WFDMA0_BASE + 0x0608u)
#define MT7922_TX_RING3_EXT_CTRL            (MT7922_WFDMA0_BASE + 0x060Cu)
#define MT7922_TX_RING4_EXT_CTRL            (MT7922_WFDMA0_BASE + 0x0610u)
#define MT7922_TX_RING5_EXT_CTRL            (MT7922_WFDMA0_BASE + 0x0614u)
#define MT7922_TX_RING6_EXT_CTRL            (MT7922_WFDMA0_BASE + 0x0618u)
#define MT7922_TX_RING16_EXT_CTRL           (MT7922_WFDMA0_BASE + 0x0640u)
#define MT7922_TX_RING17_EXT_CTRL           (MT7922_WFDMA0_BASE + 0x0644u)
#define MT7922_RX_RING0_EXT_CTRL            (MT7922_WFDMA0_BASE + 0x0680u)
#define MT7922_RX_RING2_EXT_CTRL            (MT7922_WFDMA0_BASE + 0x0688u)
#define MT7922_RX_RING3_EXT_CTRL            (MT7922_WFDMA0_BASE + 0x068Cu)
#define MT7922_RX_RING4_EXT_CTRL            (MT7922_WFDMA0_BASE + 0x0690u)
#define MT7922_RX_RING5_EXT_CTRL            (MT7922_WFDMA0_BASE + 0x0694u)

/* TOP ownership/firmware-state registers are outside the direct BAR0
 * aperture. R0.2.0 maps the 0x1806xxxx window through the reversible L1 remap
 * register at BAR0+0xFE24C, reads LPCR/MISC, then restores the exact old value.
 */
#define MT7922_HIF_REMAP_L1                   0x000FE24CUL
#define MT7922_HIF_REMAP_L1_BASE_MASK         0xFFFF0000UL /* address encoding */
#define MT7922_HIF_REMAP_L1_OFFSET_MASK       0x0000FFFFUL /* address encoding */
#define MT7922_HIF_REMAP_L1_REG_MASK          0x0000FFFFUL /* selector register field */
#define MT7922_HIF_REMAP_BASE_TOP             0x00001806UL

/* MT7921/MT7922 Linux mt792x register definitions. */
#define MT7922_SWDEF_MODE_REG                  0x0041F23CUL
#define MT7922_SWDEF_NORMAL_MODE               0x00000000UL
#define MT7922_HIF_REMAP_BASE_L1              0x00040000UL
#define MT7922_TOP_LPCR_WIN_OFFSET            (MT7922_HIF_REMAP_BASE_L1 + 0x0010UL)
#define MT7922_TOP_MISC_WIN_OFFSET             (MT7922_HIF_REMAP_BASE_L1 + 0x00F0UL)

/* Ring descriptor sizes and MT7921/MT7922 queue layout from upstream mt76. */
#define MT7922_MT76_DESC_SIZE                 16UL
#define MT7922_RX_BUF_SIZE                    2048UL
#define MT7922_TX_DATA_DESC_COUNT             2048UL
#define MT7922_TX_FWDL_DESC_COUNT             128UL
#define MT7922_TX_MCU_WM_DESC_COUNT           256UL
#define MT7922_RX_EVENT_DESC_COUNT            8UL
#define MT7922_RX_MCU_WA_DESC_COUNT           512UL
#define MT7922_RX_DATA_DESC_COUNT             1536UL
#define MT7922_DESC_POOL_BYTES                71808UL
#define MT7922_RX_BUFFER_COUNT                2053UL /* one unused descriptor per RX ring */
#define MT7922_RX_BUFFER_POOL_BYTES           4204544UL
#define MT7922_DMA_PLAN_TOTAL_BYTES           4276352UL
#define MT7922_RX_MCU_WA_RING_BASE            (MT7922_WFDMA0_BASE + 0x0540u)

/* Connac2 PCIe power/ownership handshake. The PCI fixed map routes
 * physical 0x7c060000 to BAR0+0xe0000; LPCTL is therefore BAR0+0xe0010.
 * This is distinct from the TOP_LPCR register reached via the L1 remapper.
 */
#define MT7922_CONN_ON_LPCTL                 0x000E0010UL
/* ASIC identity registers used by Linux mt7921_l1_rr() during PCI probe. */
#define MT7922_HW_BOUND                      0x70010020UL
#define MT7922_HW_CHIPID                     0x70010200UL
#define MT7922_HW_REV                        0x70010204UL
#define MT7922_HW_CHIPID_MT7920_COMPAT       0x7961UL
#define MT7922_HW_CHIPID_MT7920              0x7920UL
#define MT7922_HW_BOUND_MT7920_BIT           (1UL << 7)
#define MT7922_PCIE_LPCR_HOST_SET_OWN        (1UL << 0)
#define MT7922_PCIE_LPCR_HOST_CLR_OWN        (1UL << 1)
#define MT7922_PCIE_LPCR_HOST_OWN_SYNC       (1UL << 2)
#define MT7922_TOP_LPCR_HOST_BAND0           0x18060010UL
#define MT7922_TOP_MISC                      0x180600F0UL
#define MT7922_MCU_WPDMA0_BASE               0x54000000UL
/* MT7921/MT7922 PCI fixed map: 0x54000000 -> BAR0+0x2000. */
#define MT7922_WFDMA_DUMMY_CR                0x00002120UL /* MCU WPDMA0 + 0x120 */
#define MT7922_WFDMA_NEED_REINIT             (1UL << 1)
#define MT7922_TOP_LPCR_HOST_FW_OWN          (1UL << 0)
#define MT7922_TOP_LPCR_HOST_DRV_OWN         (1UL << 1)
#define MT7922_TOP_MISC_FW_STATE_MASK        0x00000007UL
#define MT7922_FW_STATE_INITIAL              0UL
#define MT7922_FW_STATE_FW_DOWNLOAD          1UL
#define MT7922_FW_STATE_NORMAL_OPERATION     2UL
#define MT7922_FW_STATE_NORMAL_TRX           3UL
#define MT7922_FW_STATE_WACPU_RDY            7UL

#define MT7922_WFDMA0_RST_LOGIC_RST         (1u << 4)
#define MT7922_WFDMA0_RST_DMASHDL_ALL_RST   (1u << 5)
#define MT7922_WFDMA0_RST_DMA_PREP_MASK      (MT7922_WFDMA0_RST_LOGIC_RST | MT7922_WFDMA0_RST_DMASHDL_ALL_RST)
#define MT7922_WFDMA0_CSR_TX_DMASHDL_ENABLE  (1UL << 6)
#define MT7922_DMASHDL_SW_CONTROL            0x7C026004UL
/* PCI fixed-map alias from mt7921 PCI mapping: 0x7c020000 -> BAR0+0xd0000. */
#define MT7922_DMASHDL_SW_CONTROL_BAR0       0x000D6004UL
#define MT7922_DMASHDL_DMASHDL_BYPASS        (1UL << 28)
#define MT7922_WFDMA0_GLO_CFG_TX_DMA_EN     (1UL << 0)
#define MT7922_WFDMA0_GLO_CFG_TX_DMA_BUSY   (1UL << 1)
#define MT7922_WFDMA0_GLO_CFG_RX_DMA_EN     (1UL << 2)
#define MT7922_WFDMA0_GLO_CFG_RX_DMA_BUSY   (1UL << 3)
#define MT7922_WFDMA0_GLO_CFG_DMA_SIZE_MASK  (3UL << 4)
#define MT7922_WFDMA0_GLO_CFG_TX_WB_DDONE    (1UL << 6)
#define MT7922_WFDMA0_GLO_CFG_FIFO_DIS_CHECK (1UL << 11)
#define MT7922_WFDMA0_GLO_CFG_FIFO_LITTLE_ENDIAN (1UL << 12)
#define MT7922_WFDMA0_GLO_CFG_RX_WB_DDONE    (1UL << 13)
#define MT7922_WFDMA0_GLO_CFG_CSR_DISP_BASE_PTR_CHAIN_EN (1UL << 15)
#define MT7922_WFDMA0_GLO_CFG_OMIT_RX_INFO_PFET2 (1UL << 21)
#define MT7922_WFDMA0_GLO_CFG_OMIT_RX_INFO   (1UL << 27)
#define MT7922_WFDMA0_GLO_CFG_OMIT_TX_INFO   (1UL << 28)
#define MT7922_WFDMA0_GLO_CFG_CLK_GAT_DIS    (1UL << 30)
#define MT7922_WFDMA0_GLO_CFG_INIT_MASK (MT7922_WFDMA0_GLO_CFG_TX_WB_DDONE | \
    MT7922_WFDMA0_GLO_CFG_FIFO_LITTLE_ENDIAN | MT7922_WFDMA0_GLO_CFG_CLK_GAT_DIS | \
    MT7922_WFDMA0_GLO_CFG_OMIT_TX_INFO | MT7922_WFDMA0_GLO_CFG_DMA_SIZE_MASK | \
    MT7922_WFDMA0_GLO_CFG_FIFO_DIS_CHECK | MT7922_WFDMA0_GLO_CFG_RX_WB_DDONE | \
    MT7922_WFDMA0_GLO_CFG_CSR_DISP_BASE_PTR_CHAIN_EN | \
    MT7922_WFDMA0_GLO_CFG_OMIT_RX_INFO_PFET2)
#define MT7922_WFDMA0_GLO_CFG_INIT_VALUE (MT7922_WFDMA0_GLO_CFG_TX_WB_DDONE | \
    MT7922_WFDMA0_GLO_CFG_FIFO_LITTLE_ENDIAN | MT7922_WFDMA0_GLO_CFG_CLK_GAT_DIS | \
    MT7922_WFDMA0_GLO_CFG_OMIT_TX_INFO | (3UL << 4) | \
    MT7922_WFDMA0_GLO_CFG_FIFO_DIS_CHECK | MT7922_WFDMA0_GLO_CFG_RX_WB_DDONE | \
    MT7922_WFDMA0_GLO_CFG_CSR_DISP_BASE_PTR_CHAIN_EN | \
    MT7922_WFDMA0_GLO_CFG_OMIT_RX_INFO_PFET2)
#define MT7922_WFDMA0_RST_DTX_PTR_ALL        0xFFFFFFFFUL
#define MT7922_WFDMA0_PCI_DMA_ENABLE_MASK (MT7922_WFDMA0_GLO_CFG_TX_DMA_EN | \
    MT7922_WFDMA0_GLO_CFG_RX_DMA_EN)

#endif /* MT7922_REGS_H */
