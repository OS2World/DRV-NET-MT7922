/* (c) Sigurd Fastenrath - 2026 */
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>
#include "Dev32lib.h"
#include "pci_regs.h"
#include "mt7922_ioctl.h"
#include "mt7922_wpa.h"
#include "mt7922_dma.h"
#include "mt7922_connac.h"
#include "mt7922_rx_parse.h"
#include "mt7922_regs_R005_reference.h"
#include "Dev32ndis.h"
#include "Dev32rmbase.h"

extern void StrategyHandler(REQPACKET *prp);
extern int g_mt7922_test_suppress_tx_done;
extern int g_mt7922_test_suppress_tx_writeback;
extern int g_mt7922_test_suppress_channel_switch_tx;
extern int g_mt7922_test_fail_lpctl_set;
extern int g_mt7922_test_fail_lpctl_clear;
extern int g_mt7922_test_lpctl_set_fail_attempts;
extern int g_mt7922_test_lpctl_clear_fail_attempts;
extern int g_mt7922_test_suppress_sniffer_rx;
extern UCHAR g_mt7922_test_last_sniffer_enable[12];
extern UCHAR g_mt7922_test_last_sniffer_config[20];
extern UCHAR g_mt7922_test_last_chip_config[MT7922_CONNAC_CHIP_CONFIG_BYTES];
extern UCHAR g_mt7922_test_first_rx_filter[68];
extern UCHAR g_mt7922_test_last_rx_filter[68];
extern ULONG g_mt7922_test_sniffer_enable_seen;
extern ULONG g_mt7922_test_sniffer_config_seen;
extern ULONG g_mt7922_test_chip_config_seen;
extern ULONG g_mt7922_test_rx_filter_seen;
extern ULONG g_mt7922_test_mac_enable_seen;
extern ULONG g_mt7922_test_set_rx_path_seen;
extern ULONG g_mt7922_test_channel_switch_seen;
extern ULONG g_mt7922_test_chan_domain_seen;
extern UCHAR g_mt7922_test_last_chan_domain[MT7922_CONNAC_CHAN_DOMAIN_BYTES];
extern const UCHAR *g_mt7922_test_rx_frame;
extern ULONG g_mt7922_test_rx_frame_length;
extern ULONG g_mt7922_test_rx_frame_channel;
extern ULONG g_mt7922_test_coredump_channel;
extern ULONG g_mt7922_test_tx0_frames;
extern UCHAR g_mt7922_test_last_txwi[MT7922_CONNAC_TXWI_BYTES];
extern UCHAR g_mt7922_test_last_dev_info[MT7922_CONNAC_UNI_DEV_INFO_BYTES];
extern UCHAR g_mt7922_test_last_bss_info[MT7922_CONNAC_UNI_BSS_BASIC_BYTES];
extern UCHAR g_mt7922_test_last_bss_qbss[MT7922_CONNAC_UNI_BSS_BASIC_BYTES + MT7922_CONNAC_UNI_BSS_QBSS_BYTES];
extern UCHAR g_mt7922_test_last_roc[MT7922_CONNAC_UNI_ROC_ACQUIRE_BYTES];
extern ULONG g_mt7922_test_uni_dev_seen;
extern ULONG g_mt7922_test_uni_bss_seen;
extern ULONG g_mt7922_test_uni_roc_seen;
extern int g_mt7922_test_tx0_no_response;
extern UCHAR g_mt7922_test_last_rlm[MT7922_CONNAC_UNI_BSS_RLM_BYTES];
extern ULONG g_mt7922_test_uni_rlm_seen;
extern UCHAR g_mt7922_test_last_sta_rec[MT7922_CONNAC_STA_REC_MAX_BYTES];
extern ULONG g_mt7922_test_last_sta_rec_len;
extern ULONG g_mt7922_test_sta_rec_seen;
extern UCHAR g_mt7922_test_last_sta_key[MT7922_CONNAC_STA_KEY_BYTES];
extern ULONG g_mt7922_test_sta_key_seen;
extern int g_mt7922_test_ap_silent;
int Mt7922HostTestShortTxFree(ULONG token, ULONG *shortCount, ULONG *badLength);
extern UCHAR g_mt7922_test_last_tx_frame[640];
extern ULONG g_mt7922_test_last_tx_frame_len;
int Mt7922HostTestInjectEapol(const UCHAR *bssid, const UCHAR *da, const UCHAR *eapol, ULONG length);
void Mt7922HostTestClearJournal(void);
int Mt7922HostTestInjectEmpty(ULONG ringIndex);
void Mt7922HostTestLinkTick(void);
void Mt7922HostTestRxStall(ULONG secs, int apMoves, ULONG mode, ULONG out[4]);
void Mt7922HostTestRxRecover(ULONG stage, ULONG out[6]);
ULONG Mt7922HostTestRecoverReq(void);
int Mt7922HostTestLinkLockHeld(int hold);
int Mt7922HostTestInjectData(const UCHAR *bssid, const UCHAR *da, const UCHAR *sa, ULONG ethType, const UCHAR *payload, ULONG length, ULONG flags);
int Mt7922HostTestInjectFrame(const UCHAR *frame, ULONG length, ULONG rxd1);
void Mt7922HostTestSpeed(MT7922_SPEED_INFO *out);
ULONG Mt7922HostTestEigenParse(const char *args);   /* R0.9.12.0 */
void Mt7922HostTestEigenSet(ULONG level);
void Mt7922HostTestEigenDropSel(void);
void Mt7922HostTestEigenFlush(void);
void Mt7922HostTestEigenInfoReset(void);
ULONG Mt7922HostTestEigenInfoRaw(void);
void Mt7922HostTestLinkService(void);
void Mt7922HostTestIrqService(void);   /* 1.2 GA */
void Mt7922HostTestSetTscPer(ULONG v);
void Mt7922HostTestTicks(ULONG add);
ULONG Mt7922HostTestPoolGrab(ULONG n);
void Mt7922HostTestPoolRelease(void);
extern UCHAR g_mt7922_test_last_sta_ba[MT7922_CONNAC_STA_BA_BYTES];
extern ULONG g_mt7922_test_sta_ba_seen;
extern UCHAR g_mt7922_test_assoc_ies[160];
extern ULONG g_mt7922_test_assoc_ies_len;
extern ULONG g_mt7922_test_data_seq;
extern UCHAR g_mt7922_test_last_sta_rec_ap[MT7922_CONNAC_STA_REC_MAX_BYTES];
extern ULONG g_mt7922_test_last_sta_rec_ap_len;
extern UCHAR g_mt7922_test_last_data_frame[128];
extern ULONG g_mt7922_test_last_data_len;
extern UCHAR g_mt7922_test_last_data_txwi[MT7922_CONNAC_TXWI_BYTES];
extern int g_mt7922_test_rx_data_pending;
extern ULONG g_mt7922_test_rx_data_length;
extern int g_mt7922_test_delay_patch_finish_rx;
extern ULONG g_mt7922_test_patch_finish_delay_polls;
extern int g_mt7922_test_patch_finish_rx_pending;
extern int Mt7922HostTestPollRxData(void *bar0, void *descriptorPool,
                                    void *rxPool, ULONG rxPhysical,
                                    ULONG rxDataBus, ULONG descriptorOffset,
                                    ULONG ringCount,
                                    MT7922_FW_IOCTL_PACKET *packet,
                                    ULONG packetLength);
extern int Mt7922HostTestScanDoneEvent(void *bar0, void *descriptorPool,
                                       void *rxPool, ULONG rxPhysical,
                                       ULONG rxWaBus, ULONG descriptorOffset,
                                       ULONG ringCount, ULONG eventEid,
                                       ULONG *doneOut, ULONG *tailOut);
extern int Mt7922HostTestRxProbeChannelBand(ULONG channel);
extern void Mt7922HostTestSetScanFlags(ULONG flags);

#define TEST_BAR0_SIZE 0x00100000UL
#define TEST_MMIO_OFF  MT7922_WFDMA0_GLO_CFG
#define TEST_MMIO_OFF2 MT7922_WFDMA0_HOST_INT_STA
#define TEST_IOMMU_BDF 0x0002U
#define TEST_IOMMU_BASE 0xFEC00000UL
#define TEST_IOMMU_MAP_BYTES 0x1000UL
typedef struct _TEST_DMA_DESC { ULONG buf0, ctrl, buf1, info; } TEST_DMA_DESC;

extern void Mt7922HostResetPersistentRm(void);

static unsigned char g_cfg[256];
static unsigned char g_bridge_cfg[256];
static unsigned char g_iommu_cfg[256];
static unsigned char g_iommu_fake_map[TEST_IOMMU_MAP_BYTES];
static int g_write_count;
static int g_busmaster_enable_attempts;
static int g_fail_write_call;
static int g_fail_mask_read;
static int g_rm_fail_step;
static int g_rm_destroy_count;
static int g_unmap_count;
static int g_map_fail;
static int g_iommu_map_fail;
static int g_iommu_unmap_fail;
static int g_iommu_present;
static ULONG g_iommu_map_count;
static ULONG g_iommu_probe_reads;
static ULONG g_iommu_activate_on_probe;
static int g_unmap_fail;
static int g_fail_command_enable;
static int g_fail_command_restore;
static char g_call_order[32];
static int g_call_count;
static ULONG g_map_base;
static ULONG g_map_length;
static unsigned char g_fake_map[TEST_BAR0_SIZE];
static unsigned char g_desc_pool[MT7922_DESC_POOL_BYTES + 16UL];
static unsigned char g_rx_pool[MT7922_RX_BUFFER_POOL_BYTES + 16UL];
static unsigned char g_tx_pool[MT7922_DMA_TX_POOL_BYTES + 16UL];
static int g_desc_pool_allocated;
static int g_rx_pool_allocated;
static int g_tx_pool_allocated;
static int g_desc_pool_freed;
static int g_rx_pool_freed;
static int g_tx_pool_freed;
static int g_desc_free_fail;
static int g_rx_free_fail;
static int g_tx_free_fail;
static int g_lintophys_fail_pool;
static ULONG g_lintophys_fail_offset;
static ULONG g_tx_phys_override;
static ULONG g_lintophys_calls;
static ULONG g_mmio_write_count;
static int g_pci_device_present = 1;
static char g_boot_output[2048];
static unsigned int g_boot_output_length;
static unsigned int g_far16_to_flat_count;
static void (*g_timer_callback)(void);
static ULONG g_timer_count;
static ULONG g_timer_tick_call_count;
static int g_timer_suppress_callback;
static ULONG g_timer_reset_count;
static ULONG g_timer_yields_before_callback;
static ULONG g_timer_yield_count;
static int g_timer_callback_called;
static int g_timer_arm_fail;
static int g_timer_reset_fail;
static const unsigned long g_test_ring_offsets[24] = {
    MT7922_TX_BAND0_RING_BASE, MT7922_TX_BAND0_RING_BASE + 4UL, MT7922_TX_BAND0_RING_BASE + 8UL, MT7922_TX_BAND0_RING_BASE + 12UL,
    MT7922_TX_FWDL_RING_BASE, MT7922_TX_FWDL_RING_BASE + 4UL, MT7922_TX_FWDL_RING_BASE + 8UL, MT7922_TX_FWDL_RING_BASE + 12UL,
    MT7922_TX_MCU_WM_RING_BASE, MT7922_TX_MCU_WM_RING_BASE + 4UL, MT7922_TX_MCU_WM_RING_BASE + 8UL, MT7922_TX_MCU_WM_RING_BASE + 12UL,
    MT7922_RX_EVENT0_RING_BASE, MT7922_RX_EVENT0_RING_BASE + 4UL, MT7922_RX_EVENT0_RING_BASE + 8UL, MT7922_RX_EVENT0_RING_BASE + 12UL,
    MT7922_RX_MCU_WA_RING_BASE, MT7922_RX_MCU_WA_RING_BASE + 4UL, MT7922_RX_MCU_WA_RING_BASE + 8UL, MT7922_RX_MCU_WA_RING_BASE + 12UL,
    MT7922_RX_DATA0_RING_BASE, MT7922_RX_DATA0_RING_BASE + 4UL, MT7922_RX_DATA0_RING_BASE + 8UL, MT7922_RX_DATA0_RING_BASE + 12UL
};
static const unsigned long g_test_ring_ext_offsets[14] = {
    MT7922_TX_RING0_EXT_CTRL, MT7922_TX_RING1_EXT_CTRL, MT7922_TX_RING2_EXT_CTRL,
    MT7922_TX_RING3_EXT_CTRL, MT7922_TX_RING4_EXT_CTRL, MT7922_TX_RING5_EXT_CTRL,
    MT7922_TX_RING6_EXT_CTRL, MT7922_TX_RING16_EXT_CTRL, MT7922_TX_RING17_EXT_CTRL,
    MT7922_RX_RING0_EXT_CTRL, MT7922_RX_RING2_EXT_CTRL, MT7922_RX_RING3_EXT_CTRL,
    MT7922_RX_RING4_EXT_CTRL, MT7922_RX_RING5_EXT_CTRL
};

static void LogCall(char c)
{
    if (g_call_count < (int)(sizeof(g_call_order) - 1)) {
        g_call_order[g_call_count++] = c;
        g_call_order[g_call_count] = 0;
    }
}

static void PutIommu8(unsigned int offset, unsigned char value)
{
    g_iommu_cfg[offset] = value;
}

static void PutIommu16(unsigned int offset, unsigned short value)
{
    g_iommu_cfg[offset] = (unsigned char)(value & 0xFF);
    g_iommu_cfg[offset + 1] = (unsigned char)((value >> 8) & 0xFF);
}

static void PutIommu32(unsigned int offset, unsigned long value)
{
    g_iommu_cfg[offset] = (unsigned char)(value & 0xFF);
    g_iommu_cfg[offset + 1] = (unsigned char)((value >> 8) & 0xFF);
    g_iommu_cfg[offset + 2] = (unsigned char)((value >> 16) & 0xFF);
    g_iommu_cfg[offset + 3] = (unsigned char)((value >> 24) & 0xFF);
}

static void PutIommuMmio32(unsigned int offset, unsigned long value)
{
    g_iommu_fake_map[offset] = (unsigned char)(value & 0xFF);
    g_iommu_fake_map[offset + 1] = (unsigned char)((value >> 8) & 0xFF);
    g_iommu_fake_map[offset + 2] = (unsigned char)((value >> 16) & 0xFF);
    g_iommu_fake_map[offset + 3] = (unsigned char)((value >> 24) & 0xFF);
}

static void Put8(unsigned int offset, unsigned char value)
{
    g_cfg[offset] = value;
}

static void Put16(unsigned int offset, unsigned short value)
{
    g_cfg[offset] = (unsigned char)(value & 0xFF);
    g_cfg[offset + 1] = (unsigned char)((value >> 8) & 0xFF);
}

static void Put32(unsigned int offset, unsigned long value)
{
    g_cfg[offset] = (unsigned char)(value & 0xFF);
    g_cfg[offset + 1] = (unsigned char)((value >> 8) & 0xFF);
    g_cfg[offset + 2] = (unsigned char)((value >> 16) & 0xFF);
    g_cfg[offset + 3] = (unsigned char)((value >> 24) & 0xFF);
}

static unsigned long Get32(unsigned int offset)
{
    return (unsigned long)g_cfg[offset] |
           ((unsigned long)g_cfg[offset + 1] << 8) |
           ((unsigned long)g_cfg[offset + 2] << 16) |
           ((unsigned long)g_cfg[offset + 3] << 24);
}

static unsigned short Get16(unsigned int offset)
{
    return (unsigned short)((unsigned short)g_cfg[offset] |
           ((unsigned short)g_cfg[offset + 1] << 8));
}

static void PutBridge16(unsigned int offset, unsigned short value)
{
    g_bridge_cfg[offset] = (unsigned char)(value & 0xFF);
    g_bridge_cfg[offset + 1] = (unsigned char)((value >> 8) & 0xFF);
}

static void PutBridge32(unsigned int offset, unsigned long value)
{
    g_bridge_cfg[offset] = (unsigned char)(value & 0xFF);
    g_bridge_cfg[offset + 1] = (unsigned char)((value >> 8) & 0xFF);
    g_bridge_cfg[offset + 2] = (unsigned char)((value >> 16) & 0xFF);
    g_bridge_cfg[offset + 3] = (unsigned char)((value >> 24) & 0xFF);
}


static void PutMmio32(unsigned long offset, unsigned long value)
{
    g_fake_map[offset] = (unsigned char)(value & 0xFF);
    g_fake_map[offset + 1] = (unsigned char)((value >> 8) & 0xFF);
    g_fake_map[offset + 2] = (unsigned char)((value >> 16) & 0xFF);
    g_fake_map[offset + 3] = (unsigned char)((value >> 24) & 0xFF);
}

static unsigned long GetMmio32(unsigned long offset)
{
    return (unsigned long)g_fake_map[offset] |
           ((unsigned long)g_fake_map[offset + 1] << 8) |
           ((unsigned long)g_fake_map[offset + 2] << 16) |
           ((unsigned long)g_fake_map[offset + 3] << 24);
}

extern int g_mt7922_test_fail_top_ownership;

static void SetupDevice(void)
{
    Mt7922HostResetPersistentRm();
    memset(g_cfg, 0, sizeof(g_cfg));
    memset(g_bridge_cfg, 0, sizeof(g_bridge_cfg));
    memset(g_iommu_cfg, 0, sizeof(g_iommu_cfg));
    memset(g_fake_map, 0, sizeof(g_fake_map));
    memset(g_iommu_fake_map, 0, sizeof(g_iommu_fake_map));
    g_iommu_present = 1;
    PutIommu16(PCI_VENDOR_ID, 0x1022U);
    PutIommu16(PCI_STATUS, PCI_STATUS_CAP_LIST);
    PutIommu8(PCI_CAPABILITY_LIST, 0x40U);
    PutIommu8(0x40U, 0x0FU);
    PutIommu8(0x41U, 0U);
    PutIommu32(0x44U, TEST_IOMMU_BASE | 1UL);
    PutIommu32(0x48U, 0UL);
    PutIommuMmio32(0x18U, 0UL);
    g_iommu_map_fail = 0;
    g_iommu_unmap_fail = 0;
    g_iommu_map_count = 0UL;
    g_iommu_probe_reads = 0UL;
    g_iommu_activate_on_probe = 0UL;
    PutBridge16(PCI_VENDOR_ID, 0x1022U);
    PutBridge16(PCI_DEVICE_ID, 0x14EEU);
    PutBridge16(PCI_COMMAND, 0x0007U);
    PutBridge16(PCI_STATUS, 0x0010U);
    PutBridge32(0x18U, 0x00030300UL); /* primary 0, secondary 3, subordinate 3 */
    PutBridge16(0x1EU, 0x2000U);      /* read-only Received Master Abort snapshot */
    Put16(PCI_VENDOR_ID, 0x14C3);
    Put16(PCI_DEVICE_ID, 0x0616);
    Put16(PCI_COMMAND, 0x0000);
    Put16(PCI_STATUS, PCI_STATUS_CAP_LIST);
    Put8(PCI_REVISION_ID, 0x00);
    Put8(PCI_HEADER_TYPE, PCI_HEADER_TYPE_NORMAL);
    Put16(PCI_SUBSYSTEM_VENDOR_ID, 0x105B);
    Put16(PCI_SUBSYSTEM_VENDOR_ID + 2, 0xE0DF);
    Put32(PCI_BASE_ADDRESS_0, 0xA600000CUL);
    Put32(PCI_BASE_ADDRESS_1, 0x00000000UL);
    Put8(PCI_INTERRUPT_LINE, 11);
    Put8(PCI_INTERRUPT_PIN, 1);
    Put8(PCI_CAPABILITY_LIST, 0x40);
    Put8(0x40 + PCI_CAP_LIST_ID, PCI_CAP_ID_PM);
    Put8(0x40 + PCI_CAP_LIST_NEXT, 0x50);
    Put16(0x40 + PCI_PM_CTRL, PCI_PM_CTRL_STATE_D0);
    Put8(0x50 + PCI_CAP_LIST_ID, 0x05);
    Put8(0x50 + PCI_CAP_LIST_NEXT, 0x60);
    Put16(0x52, 0x0180);
    Put32(0x54, 0xFEE00000UL);
    Put32(0x58, 0x00000000UL);
    Put16(0x5C, 0x0045);
    Put8(0x60 + PCI_CAP_LIST_ID, 0x11);
    Put8(0x60 + PCI_CAP_LIST_NEXT, 0x70);
    Put16(0x62, 0x000F);
    Put8(0x70 + PCI_CAP_LIST_ID, 0x10);
    Put8(0x70 + PCI_CAP_LIST_NEXT, 0);
    Put16(0x78, 0x0001);
    Put16(0x80, 0x0062);
    Put16(0x82, 0x0083);
    PutMmio32(TEST_MMIO_OFF, 0x0000000AUL);
    PutMmio32(TEST_MMIO_OFF2, 0x00000005UL);
    PutMmio32(0x00010194UL, 0x00000005UL); /* original PCIe MAC PM */
    PutMmio32(MT7922_WFDMA0_RST, 0x00000010UL);
    PutMmio32(MT7922_WFDMA0_BUSY_ENA, 0x00000007UL);
    PutMmio32(MT7922_MCU2HOST_SW_INT_ENA, 0x20000000UL);
    PutMmio32(MT7922_WFDMA0_INT_RX_PRI, 0x00000100UL);
    PutMmio32(MT7922_WFDMA0_INT_TX_PRI, 0x00000700UL);
    PutMmio32(MT7922_WFDMA_EXT_CSR_HIF_MISC, 0x00000001UL);
    PutMmio32(MT7922_MCU_CMD, 0x00000038UL);
    PutMmio32(MT7922_MCU_INT_EVENT, 0x00000008UL);
    PutMmio32(MT7922_WFDMA0_WPDMA_PAUSE_RXQ_TH10, 0x01230045UL);
    PutMmio32(MT7922_WFDMA0_WPDMA_PAUSE_RXQ_TH32, 0x02340056UL);
    PutMmio32(MT7922_WFDMA0_WPDMA_PAUSE_RXQ_TH54, 0x03450067UL);
    PutMmio32(MT7922_WFDMA0_WPDMA_PAUSE_RXQ_TH76, 0x04560078UL);
    PutMmio32(MT7922_WFDMA0_GLO_CFG_EXT0, 0x12345678UL);
    PutMmio32(MT7922_DMASHDL_SW_CONTROL_BAR0, 0x0000000FUL);
    PutMmio32(MT7922_WFDMA0_GLO_CFG_EXT1, 0x23456789UL);
    PutMmio32(MT7922_WFDMA0_PRI_DLY_INT_CFG0, 0x3456789AUL);
    PutMmio32(MT7922_WFDMA_PREFETCH_CTRL, 0x456789ABUL);
    PutMmio32(MT7922_WFDMA_PREFETCH_CFG0, 0x56789ABCUL);
    PutMmio32(MT7922_WFDMA_PREFETCH_CFG1, 0x6789ABCDUL);
    PutMmio32(MT7922_WFDMA_PREFETCH_CFG2, 0x789ABCDEUL);
    PutMmio32(MT7922_WFDMA_PREFETCH_CFG3, 0x89ABCDEFUL);
    PutMmio32(MT7922_WFDMA0_HOST_INT_ENA, 0xA5A50000UL);
    {
        unsigned int j;
        for (j = 0; j < 24; ++j) PutMmio32(g_test_ring_offsets[j], 0x10000000UL + j);
        for (j = 0; j < 14; ++j) PutMmio32(g_test_ring_ext_offsets[j], 0x20000000UL + j);
    }
    g_write_count = 0;
    g_busmaster_enable_attempts = 0;
    g_fail_write_call = 0;
    g_fail_mask_read = 0;
    g_rm_fail_step = 0;
    g_rm_destroy_count = 0;
    g_unmap_count = 0;
    g_map_fail = 0;
    g_unmap_fail = 0;
    g_fail_command_enable = 0;
    g_fail_command_restore = 0;
    g_call_count = 0;
    g_call_order[0] = 0;
    g_map_base = 0;
    g_map_length = 0;
    g_desc_pool_allocated = 0; g_rx_pool_allocated = 0; g_tx_pool_allocated = 0;
    g_desc_pool_freed = 0; g_rx_pool_freed = 0; g_tx_pool_freed = 0;
    g_desc_free_fail = 0; g_rx_free_fail = 0; g_tx_free_fail = 0;
    g_lintophys_fail_pool = 0; g_lintophys_fail_offset = 0;
    g_tx_phys_override = 0UL; g_lintophys_calls = 0;
    g_mmio_write_count = 0;
    g_pci_device_present = 1;
    g_mt7922_test_fail_lpctl_set = 0;
    g_mt7922_test_fail_lpctl_clear = 0;
    g_mt7922_test_lpctl_set_fail_attempts = 0;
    g_mt7922_test_lpctl_clear_fail_attempts = 0;
    g_mt7922_test_suppress_sniffer_rx = 0;
    g_mt7922_test_mac_enable_seen = 0UL;
    g_mt7922_test_set_rx_path_seen = 0UL;
    g_mt7922_test_channel_switch_seen = 0UL;
    g_mt7922_test_sniffer_enable_seen = 0UL;
    g_mt7922_test_sniffer_config_seen = 0UL;
    g_mt7922_test_chip_config_seen = 0UL;
    g_mt7922_test_rx_filter_seen = 0UL;
    g_mt7922_test_fail_top_ownership = 0;
    g_boot_output[0] = 0;
    g_boot_output_length = 0;
    g_far16_to_flat_count = 0;
    g_timer_callback = 0;
    g_timer_count = 0;
    g_timer_tick_call_count = 0UL;
    g_timer_suppress_callback = 0;
    g_timer_reset_count = 0;
    g_timer_yields_before_callback = 0UL;
    g_timer_yield_count = 0UL;
    g_timer_callback_called = 0;
    g_timer_arm_fail = 0;
    g_timer_reset_fail = 0;
    memset(g_desc_pool, 0, sizeof(g_desc_pool));
    memset(g_rx_pool, 0, sizeof(g_rx_pool));
    memset(g_tx_pool, 0, sizeof(g_tx_pool));
    PutMmio32(MT7922_HIF_REMAP_L1, 0x12340056UL);
    PutMmio32(MT7922_HIF_REMAP_BASE_L1 + 0x0020UL, 0x00000000UL); /* MT_HW_BOUND */
    PutMmio32(MT7922_HIF_REMAP_BASE_L1 + 0x0200UL, 0x00007922UL);
    PutMmio32(MT7922_HIF_REMAP_BASE_L1 + 0x0204UL, 0x00000003UL); /* MT_HW_REV */
    PutMmio32(MT7922_HIF_REMAP_BASE_L1 + 0x0140UL, 0x00000010UL); /* WFSYS INIT_DONE */
    PutMmio32(MT7922_TOP_LPCR_WIN_OFFSET, 0x00000001UL);
    PutMmio32(MT7922_TOP_MISC_WIN_OFFSET, 0x00000005UL);
}

USHORT PciFindDevice(USHORT vendor, USHORT device, USHORT index)
{
    if (index == 0 && vendor == 0x14C3 && device == 0x0616 &&
        g_pci_device_present) return 0x0300;
    if (index == 0 && vendor == 0x1022 && device == 0x14EE)
        return 0x0012;
    return 0xFFFF;
}

USHORT PciFindClass(ULONG classCode, USHORT index)
{
    if (g_iommu_present && classCode == 0x00080600UL && index == 0U)
        return TEST_IOMMU_BDF;
    return 0xFFFFU;
}

int PciReadConfig(USHORT bdf, UCHAR reg, UCHAR size, void *data)
{
    unsigned long value;
    unsigned char *cfg;
    if (data == 0 || (size != 1 && size != 2 && size != 4))
        return 1;
    if (bdf == TEST_IOMMU_BDF) {
        cfg = g_iommu_cfg;
        if (!g_iommu_present) return 1;
    } else if (bdf == 0x0300) {
        cfg = g_cfg;
    } else if (bdf == 0x0012) {
        cfg = g_bridge_cfg;
    } else {
        return 1;
    }

    if (bdf == TEST_IOMMU_BDF) {
        if (size == 4)
            value = (unsigned long)cfg[reg] | ((unsigned long)cfg[reg + 1U] << 8) |
                    ((unsigned long)cfg[reg + 2U] << 16) | ((unsigned long)cfg[reg + 3U] << 24);
        else if (size == 2)
            value = (unsigned long)cfg[reg] | ((unsigned long)cfg[reg + 1U] << 8);
        else
            value = cfg[reg];
        if (size == 1) *(unsigned char *)data = (unsigned char)value;
        else if (size == 2) *(unsigned short *)data = (unsigned short)value;
        else *(ULONG *)data = (ULONG)value;
        return 0;
    }

    if (g_fail_mask_read && reg == PCI_BASE_ADDRESS_0 &&
        Get32(PCI_BASE_ADDRESS_0) == 0xFFFFFFFFUL)
        return 1;

    if (reg == PCI_BASE_ADDRESS_0 && size == 4 &&
        Get32(PCI_BASE_ADDRESS_0) == 0xFFFFFFFFUL) {
        value = 0xFFF0000CUL;
    } else if (reg == PCI_BASE_ADDRESS_1 && size == 4 &&
               Get32(PCI_BASE_ADDRESS_1) == 0xFFFFFFFFUL) {
        value = 0xFFFFFFFFUL;
    } else if (size == 4) {
        if (bdf == 0x0012)
            value = (unsigned long)cfg[reg] | ((unsigned long)cfg[reg + 1U] << 8) |
                    ((unsigned long)cfg[reg + 2U] << 16) | ((unsigned long)cfg[reg + 3U] << 24);
        else value = Get32(reg);
    } else if (size == 2) {
        if (bdf == 0x0012)
            value = (unsigned long)cfg[reg] | ((unsigned long)cfg[reg + 1U] << 8);
        else value = Get16(reg);
    } else {
        value = cfg[reg];
    }

    if (size == 1)
        *(unsigned char *)data = (unsigned char)value;
    else if (size == 2)
        *(unsigned short *)data = (unsigned short)value;
    else
        *(ULONG *)data = (ULONG)value;
    return 0;
}

int PciWriteConfig(USHORT bdf, UCHAR reg, UCHAR size, ULONG data)
{
    g_write_count++;
    if (bdf != 0x0300)
        return 1;
    if (g_fail_write_call != 0 && g_write_count == g_fail_write_call)
        return 1;

    if (reg == PCI_COMMAND && size == 2) {
        if ((data & PCI_COMMAND_MASTER) != 0)
            ++g_busmaster_enable_attempts;
        if ((data & PCI_COMMAND_MEMORY) != 0 && g_fail_command_enable)
            return 1;
        if ((data & PCI_COMMAND_MEMORY) == 0 && g_fail_command_restore)
            return 1;
        Put16(reg, (unsigned short)data);
        return 0;
    }
    if (size == 4) {
        Put32(reg, data);
        return 0;
    }
    if (size == 2 && reg == 0x78) {      /* R0.9.9.7: PCIe Device Control */
        Put16(reg, (unsigned short)data);
        return 0;
    }
    return 1;
}

void UtSetDriverName(char *name)
{
    (void)name;
}

void *Far16ToFlat(void *Pointer)
{
    ++g_far16_to_flat_count;
    return Pointer;
}

void iprintf(const char *format, ...)
{
    char buffer[512];
    va_list args;
    int written;

    va_start(args, format);
    written = vsprintf(buffer, format, args);
    va_end(args);
    if (written > 0 && g_boot_output_length < sizeof(g_boot_output) - 1U) {
        unsigned int copy_length;
        copy_length = (unsigned int)written;
        if (copy_length > sizeof(buffer) - 1U)
            copy_length = sizeof(buffer) - 1U;
        if (copy_length > sizeof(g_boot_output) - 1U - g_boot_output_length)
            copy_length = sizeof(g_boot_output) - 1U - g_boot_output_length;
        memcpy(g_boot_output + g_boot_output_length, buffer, copy_length);
        g_boot_output_length += copy_length;
        g_boot_output[g_boot_output_length] = 0;
    }
}

void DevMfence(void) { }
void DevWbinvd(void) { }
void Dev32Help_Yield(void)
{
    ++g_timer_yield_count;
    if (g_timer_callback != 0 && !g_timer_suppress_callback) {
        void (*callback)(void);
        if (g_timer_yields_before_callback != 0UL) {
            --g_timer_yields_before_callback;
            return;
        }
        callback = g_timer_callback;
        g_timer_callback = 0;
        g_timer_callback_called = 1;
        callback();
    }
}
/* R0.9.7.0: interrupt stand-ins */
static int (*g_irq_handler)(ULONG);
static ULONG g_irq_num, g_irq_shared, g_irq_set_calls, g_irq_eoi, g_msi_fail;
ULONG Dev32Help_SetIRQ(void *HandlerOffset, USHORT IRQ, UCHAR SharableFlag, ULONG ulIntData)
{
    (void)ulIntData;
    g_irq_handler = (int (*)(ULONG))HandlerOffset;
    g_irq_num = IRQ; g_irq_shared = SharableFlag; ++g_irq_set_calls;
    return 0UL;
}
void Dev32Help_EOI(ULONG Irq) { (void)Irq; ++g_irq_eoi; }
/* R0.9.11.0: event semaphore stand-ins for the indication helper */
static ULONG g_sem_open, g_sem_posts, g_sem_closed, g_sem_last, g_sem_fail;
ULONG Dev32Help_OpenEventSem(ULONG hEvent) { if (g_sem_fail) return 6UL; g_sem_last = hEvent; ++g_sem_open; return 0UL; }
ULONG Dev32Help_PostEventSem(ULONG hEvent) { if (hEvent != g_sem_last) return 6UL; ++g_sem_posts; return 0UL; }
ULONG Dev32Help_CloseEventSem(ULONG hEvent) { (void)hEvent; ++g_sem_closed; return 0UL; }
int PsdMsiAlloc(USHORT usBusDevFunc, ULONG *pulCount, UCHAR *pucIrq)
{
    (void)usBusDevFunc;
    if (g_msi_fail) return 1;
    *pulCount = 1UL; *pucIrq = 42U;
    return 0;
}

ULONG Dev32Help_TickCount(void *HandlerOffset, ULONG Count)
{
    if (g_timer_arm_fail) return 1UL;
    g_timer_callback = (void (*)(void))HandlerOffset;
    g_timer_count = Count;
    ++g_timer_tick_call_count;
    return 0UL;
}
ULONG Dev32Help_ResetTimer(void *HandlerOffset)
{
    (void)HandlerOffset;
    ++g_timer_reset_count;
    g_timer_callback = 0;
    return g_timer_reset_fail ? 1UL : 0UL;
}

static DRIVERSTRUCT g_last_rm_driver;
int Rm1CreateDriver(void *p)
{
    if (p != 0) memcpy(&g_last_rm_driver, p, sizeof(g_last_rm_driver));
    LogCall('D');
    return (g_rm_fail_step == 1) ? 1 : 0;
}

int Rm1AddMem(ULONG address, ULONG length)
{
    LogCall('M');
    if (address != 0xA6000000UL || length != TEST_BAR0_SIZE)
        return 2;
    return (g_rm_fail_step == 2) ? 1 : 0;
}

int Rm1AddIrq(USHORT irq, USHORT pin, USHORT flags)
{
    LogCall('I');
    if ((irq != 11 && irq != 42) || pin != 1 || flags != 0x04)   /* R0.9.9.4: 42 = MSI vector */
        return 2;
    return (g_rm_fail_step == 3) ? 1 : 0;
}

int Rm1CreateAdapter(void *p)
{
    (void)p;
    LogCall('A');
    return (g_rm_fail_step == 4) ? 1 : 0;
}

void *MapPhysToLin(ULONG address, ULONG length)
{
    if (address == TEST_IOMMU_BASE) {
        (void)length;
        ++g_iommu_map_count;
        ++g_iommu_probe_reads;
        if (g_iommu_activate_on_probe != 0UL &&
            g_iommu_probe_reads == g_iommu_activate_on_probe)
            PutIommuMmio32(0x18U, 1UL);
        if (g_iommu_map_fail)
            return 0;
        return (void *)g_iommu_fake_map;
    }
    LogCall('P');
    g_map_base = address;
    g_map_length = length;
    if (g_map_fail)
        return 0;
    return (void *)g_fake_map;
}

int D32UnMap(void *address)
{
    if (address == (void *)g_iommu_fake_map)
        return g_iommu_unmap_fail ? 1 : 0;
    LogCall('U');
    g_unmap_count++;
    if (g_unmap_fail)
        return 1;
    return (address == (void *)g_fake_map) ? 0 : 1;
}

void *D32AllocMem(ULONG size, ULONG *phys, ULONG flags)
{
    (void)flags;
    if (phys == 0) return 0;
    if (size == MT7922_DESC_POOL_BYTES && !g_desc_pool_allocated) {
        g_desc_pool_allocated = 1; *phys = 0x20000000UL; return (void *)g_desc_pool;
    }
    if (size == MT7922_RX_BUFFER_POOL_BYTES && !g_rx_pool_allocated) {
        g_rx_pool_allocated = 1; *phys = 0x21000000UL; return (void *)g_rx_pool;
    }
    if (size == MT7922_DMA_TX_POOL_BYTES && !g_tx_pool_allocated) {
        g_tx_pool_allocated = 1;
        *phys = (g_tx_phys_override != 0UL) ? g_tx_phys_override : 0x22000000UL;
        return (void *)g_tx_pool;
    }
    *phys = 0;
    return 0;
}

/* R0.9.12.0: GDT selector stand-ins (DevHlp AllocGDTSelector / LinToGDTSelector) */
static ULONG g_gdt_alloc_calls, g_gdt_alloc_fail, g_gdt_alloc_count, g_gdt_map_calls;
static ULONG g_gdt_map_size[8], g_gdt_map_sel[8];
ULONG Dev32Help_AllocGDTSelector(USHORT *pSelectors, ULONG Count)
{
    ULONG i;
    ++g_gdt_alloc_calls;
    if (g_gdt_alloc_fail || pSelectors == 0) return 8UL;
    for (i = 0UL; i < Count; ++i) pSelectors[i] = (USHORT)(0x1000UL + 8UL * i);
    g_gdt_alloc_count = Count;
    return 0UL;
}
ULONG Dev32Help_LinToGDTSelector(USHORT Selector, ULONG LinearAddr, ULONG Size)
{
    (void)LinearAddr;
    if (g_gdt_map_calls < 8UL) { g_gdt_map_size[g_gdt_map_calls] = Size; g_gdt_map_sel[g_gdt_map_calls] = Selector; }
    ++g_gdt_map_calls;
    return (Size > 65536UL) ? 87UL : 0UL;
}

ULONG Dev32Help_LinToPhys(void *linearAddress, ULONG size, ULONG *physicalAddress)
{
    unsigned long p;
    unsigned long base;
    ULONG physBase;
    int pool;
    (void)size;
    if (linearAddress == 0 || physicalAddress == 0) return 1UL;
    ++g_lintophys_calls;
    p = (unsigned long)linearAddress;
    pool = 0; base = 0; physBase = 0;
    if (p >= (unsigned long)g_desc_pool &&
        p < (unsigned long)g_desc_pool + sizeof(g_desc_pool)) {
        pool = 1; base = (unsigned long)g_desc_pool; physBase = 0x20000000UL;
    } else if (p >= (unsigned long)g_rx_pool &&
               p < (unsigned long)g_rx_pool + sizeof(g_rx_pool)) {
        pool = 2; base = (unsigned long)g_rx_pool; physBase = 0x21000000UL;
    } else if (p >= (unsigned long)g_tx_pool &&
               p < (unsigned long)g_tx_pool + sizeof(g_tx_pool)) {
        pool = 3; base = (unsigned long)g_tx_pool;
        physBase = (g_tx_phys_override != 0UL) ? g_tx_phys_override : 0x22000000UL;
    } else {
        return 2UL;
    }
    *physicalAddress = physBase + (ULONG)(p - base);
    if (pool == g_lintophys_fail_pool &&
        (ULONG)(p - base) >= g_lintophys_fail_offset)
        *physicalAddress += 0x1000UL;
    return 0UL;
}

int D32FreeMem(void *ptr)
{
    if (ptr == (void *)g_desc_pool) {
        if (g_desc_free_fail) return 1;
        g_desc_pool_freed = 1; g_desc_pool_allocated = 0; return 0;
    }
    if (ptr == (void *)g_rx_pool) {
        if (g_rx_free_fail) return 1;
        g_rx_pool_freed = 1; g_rx_pool_allocated = 0; return 0;
    }
    if (ptr == (void *)g_tx_pool) {
        if (g_tx_free_fail) return 1;
        g_tx_pool_freed = 1; g_tx_pool_allocated = 0; return 0;
    }
    return 1;
}

void Rm1Destroy(int destroyDriver)
{
    (void)destroyDriver;
    LogCall('X');
    g_rm_destroy_count++;
}

static int Check(const char *label, int condition)
{
    if (!condition) {
        fprintf(stderr, "FAIL: %s\n", label);
        return 1;
    }
    printf("PASS: %s\n", label);
    return 0;
}

static void CallIoctl(MT7922_PCI_DIAG_PACKET *packet, USHORT *status)
{
    REQPACKET request;
    memset(&request, 0, sizeof(request));
    request.bCommand = STRATEGY_GENIOCTL;
    request.ioctl.bCategory = MT7922_IOCTL_CATEGORY;
    request.ioctl.bFunction = MT7922_IOCTL_FUNCTION_PCI_DIAGNOSTIC;
    request.ioctl.usDataLen = sizeof(*packet);
    request.ioctl.pvData = packet;
    StrategyHandler(&request);
    *status = request.usStatus;
}

/* R0.9.11.0: small IOCTLs without the link lock */
static USHORT CallSmallIoctl(UCHAR fn, void *data, USHORT len)
{
    REQPACKET request;
    memset(&request, 0, sizeof(request));
    request.bCommand = STRATEGY_GENIOCTL;
    request.ioctl.bCategory = MT7922_IOCTL_CATEGORY;
    request.ioctl.bFunction = fn;
    request.ioctl.usDataLen = len;
    request.ioctl.pvData = data;
    StrategyHandler(&request);
    return request.usStatus;
}

static void CallFirmwareIoctl(MT7922_FW_IOCTL_PACKET *packet, USHORT *status)
{
    REQPACKET request;
    memset(&request, 0, sizeof(request));
    request.bCommand = STRATEGY_GENIOCTL;
    request.ioctl.bCategory = MT7922_IOCTL_CATEGORY;
    request.ioctl.bFunction = MT7922_IOCTL_FUNCTION_PCI_DIAGNOSTIC;
    request.ioctl.usDataLen = sizeof(*packet);
    request.ioctl.pvData = packet;
    StrategyHandler(&request);
    *status = request.usStatus;
}

/* R0.9.5.2: group key message 1/2 as an AP would send it (RFC 3394 wrap) */
static ULONG BuildGroupMsg1(UCHAR *f, const UCHAR ptk[48], UCHAR replayLow, const UCHAR gtk[16], UCHAR idx)
{
    UCHAR kde[32], a[8], b[16], r[4][8], mic[20];
    ULONG i, j, tt, len;
    memset(kde, 0, sizeof(kde));
    kde[0] = 0xDD; kde[1] = 22; kde[3] = 0x0F; kde[4] = 0xAC; kde[5] = 0x01;
    kde[6] = idx; memcpy(kde + 8, gtk, 16); kde[24] = 0xDD;
    memset(a, 0xA6, 8);
    for (i = 0; i < 4; ++i) memcpy(r[i], kde + 8 * i, 8);
    for (j = 0; j < 6; ++j)
        for (i = 0; i < 4; ++i) {
            memcpy(b, a, 8); memcpy(b + 8, r[i], 8);
            mt7922_aes128_encrypt(ptk + 16, b, b);
            tt = 4 * j + i + 1;
            memcpy(a, b, 8); a[7] ^= (UCHAR)tt;
            memcpy(r[i], b + 8, 8);
        }
    memset(f, 0, 160);
    f[0] = 2; f[1] = 3; f[4] = 2; f[5] = 0x13; f[6] = 0x82; f[8] = 16; f[16] = replayLow; f[98] = 40;
    memcpy(f + 99, a, 8);
    for (i = 0; i < 4; ++i) memcpy(f + 107 + 8 * i, r[i], 8);
    len = 139;
    f[3] = (UCHAR)(len - 4);
    mt7922_hmac_sha1(ptk, 16, f, len, mic);
    memcpy(f + 81, mic, 16);
    return len;
}

/* operation 15: the group key worker of MT7922FWLOAD */
static ULONG RekeyWork(ULONG *rcOut)
{
    static MT7922_FW_IOCTL_PACKET wp;
    USHORT st;
    memset(&wp, 0, sizeof(wp));
    wp.ulMagic = MT7922_FW_IOCTL_MAGIC; wp.ulVersion = MT7922_FW_IOCTL_VERSION;
    wp.ulOperation = MT7922_FW_IOCTL_OP_WORK;
    CallFirmwareIoctl(&wp, &st);
    if (rcOut) *rcOut = wp.ulRxProbeStage;
    return wp.ulResult;
}

static void InitPacket(MT7922_PCI_DIAG_PACKET *packet, ULONG command)
{
    memset(packet, 0, sizeof(*packet));
    packet->ulMagic = MT7922_IOCTL_MAGIC;
    packet->ulVersion = MT7922_IOCTL_VERSION;
    packet->ulCommand = command;
}

/* ---- R0.9.4.0 fake DRV32 NDIS module + test protocol ---- */
struct MACSpecChar AdapterSC;
struct MACSpecStat AdapterSS;
struct CommChar AdapterCC;
static int g_ndis_ind_enabled = 1;
static ULONG g_ndis_lk_calls, g_ndis_lk_len, g_ndis_lk_look, g_ndis_complete_calls, g_ndis_on_calls;
static UCHAR g_ndis_rx_copy[1600];
static USHORT g_ndis_rx_copied;
static int g_ndis_xmit_in_indication;
static int g_ndis_tcpip_mode;
static int g_ndis_xmit_rc = -100;
static int g_ndis_init_calls;
int NdisInit(char *pArgMsgFile) { (void)pArgMsgFile; ++g_ndis_init_calls; return 0; }
int NdisRegisterDriver(void) { return 0; }
/* R0.9.4.2: per-module PROTOCOL.INI image (DRIVERNAME / NETADDRESS per [section]) */
struct ndis_fake_mod { struct ModCfg *m; const char *drv; const char *addr; struct KeywordEntry *bind; };
static struct ndis_fake_mod g_ndis_mods[4];
static int g_ndis_mod_count;
struct KeywordEntry *FindKey(struct ModCfg *pConfig, char *pKey)
{
    int i;
    for (i = 0; i < g_ndis_mod_count; ++i) {
        if (g_ndis_mods[i].m != pConfig) continue;
        if (strcmp(pKey, "DRIVERNAME") == 0 && g_ndis_mods[i].drv) return (struct KeywordEntry *)&g_ndis_mods[i].drv;
        if (strcmp(pKey, "NETADDRESS") == 0 && g_ndis_mods[i].addr) return (struct KeywordEntry *)&g_ndis_mods[i].addr;
        if (strcmp(pKey, "BINDINGS") == 0) return g_ndis_mods[i].bind;
        return 0;
    }
    return 0;
}
char *GetConfigString(struct KeywordEntry *pEntry) { return pEntry ? (char *)*(const char **)pEntry : 0; }
static ULONG g_tsc;
ULONG MtTscLo(void) { g_tsc += 1000UL; return g_tsc; }   /* R0.9.10.0 */
/* R0.9.12.0: fake ReceiveChain and GetInfo of the DRV32 NDIS module */
static ULONG g_tao_calls, g_info_calls, g_chain_calls, g_chain_rc = SUCCESS;
static ULONG g_chain_last_len, g_chain_pos[64], g_chain_desc_ok, g_chain_data_ok;
static int g_info_mode;   /* 0: 1 = on, 1: inverted (0 = on), 2: always 7 (not usable) */
ULONG NdisIndicationsOn(void) { g_ndis_ind_enabled = 1; ++g_ndis_on_calls; return 0; }
ULONG NdisIndicationsOff(void) { g_ndis_ind_enabled = 0; return 0; }
static ULONG g_tao_on_after;   /* 1.2 Test 2: TCP/IP switches indications on at this TestAndOff call number */
ULONG NdisIndicationsTestAndOff(void) { ULONG was; ++g_tao_calls; if (g_tao_on_after != 0UL && g_tao_calls == g_tao_on_after) g_ndis_ind_enabled = 1; was = (ULONG)g_ndis_ind_enabled; g_ndis_ind_enabled = 0; return was; }
static int g_ndis_tcpip_late;   /* R0.9.10.0: TCP/IP switches indications on later, not in IndicationComplete */
ULONG NdisIndicationsComplete(void) { ++g_ndis_complete_calls; if (g_ndis_tcpip_mode && !g_ndis_tcpip_late) g_ndis_ind_enabled = 1; return 0; }
ULONG NdisTransmitConfirm(USHORT usStatus, ULONG h) { (void)usStatus; (void)h; return 0; }
ULONG NdisRcvLkAhead(UCHAR *pInd, void *pRxBuf, ULONG ulLen1, ULONG ulLen2)
{
    static struct TDBufDesc td;
    static UCHAR arp[60];
    static struct TxBufDesc tx;
    (void)pRxBuf;
    ++g_ndis_lk_calls;
    /* R0.9.4.4: DRV32 order is (BytesAvail, FrameSize) */
    g_ndis_lk_look = ulLen1;
    g_ndis_lk_len = ulLen2;
    if (g_ndis_tcpip_mode) *pInd = 0;   /* OS/2 TCP/IP: leave indications off until Complete */
    /* protocol copies the frame in two blocks via TransferData */
    memset(&td, 0, sizeof(td));
    td.TDDataCount = 2;
    td.TDDataBlk[0].TDPtrType = 1; td.TDDataBlk[0].TDDataLen = 20; td.TDDataBlk[0].TDDataPtr = g_ndis_rx_copy;
    td.TDDataBlk[1].TDPtrType = 1; td.TDDataBlk[1].TDDataLen = 1500; td.TDDataBlk[1].TDDataPtr = g_ndis_rx_copy + 20;
    (void)NdisDriverXferRx(&g_ndis_rx_copied, 0, &td);
    if (g_ndis_xmit_in_indication) {
        /* answer from inside the indication (ARP reply): immediate header + 1 block */
        memset(arp, 0x5A, sizeof(arp));
        memset(arp, 0xFF, 6); arp[12] = 0x08; arp[13] = 0x06;
        memset(&tx, 0, sizeof(tx));
        tx.TxImmedLen = 14; tx.TxImmedPtr = arp;
        tx.TxDataCount = 1;
        tx.TxDataBlk[0].TxPtrType = 1; tx.TxDataBlk[0].TxDataLen = 46; tx.TxDataBlk[0].TxDataPtr = arp + 14;
        g_ndis_xmit_rc = NdisDriverStartXmit(&tx, 0x00010002UL);
    }
    return SUCCESS;
}
ULONG NdisGetInfo(ULONG ulItem)
{
    ++g_info_calls;
    if (ulItem != NDISINFO_Indications) return 0xFFFFUL;
    if (g_info_mode == 2) return 7UL;
    return (g_info_mode == 1) ? (ULONG)(g_ndis_ind_enabled ? 0 : 1) : (ULONG)g_ndis_ind_enabled;
}
ULONG NdisRcvChain(UCHAR *pInd, void *pRxBuf, ULONG ulCurRx, ULONG ulLen)
{
    struct RxBufDesc *d = (struct RxBufDesc *)pRxBuf;
    if (g_chain_calls < 64UL) g_chain_pos[g_chain_calls] = ulCurRx;
    ++g_chain_calls;
    g_chain_last_len = ulLen;
    if (d != 0 && d->RxDataCount == 1U && d->RxDataBlk[0].RxDataLen == ulLen) ++g_chain_desc_ok;
    if (d != 0 && d->RxDataBlk[0].RxDataPtr != 0 &&
        d->RxDataBlk[0].RxDataPtr[12] == 0x08U && d->RxDataBlk[0].RxDataPtr[13] == 0x00U) ++g_chain_data_ok;
    if (g_ndis_tcpip_mode) *pInd = 0;   /* OS/2 TCP/IP: indications stay off */
    return g_chain_rc;
}
void Mt7922HostTestNdisEnable(int registered, int opened);
int Mt7922HostTestDmaRunning(int on);

static char g_build_iso[11];
static void BuildIsoFromDate(char *o)
{
    static const char mon[] = "JanFebMarAprMayJunJulAugSepOctNovDec";
    const char *d = __DATE__;
    int m = 0, day;
    while (m < 12 && strncmp(mon + m * 3, d, 3) != 0) ++m;
    day = atoi(d + 4);
    sprintf(o, "%.4s-%02d-%02d", d + 7, m + 1, day);
}

int main(void)
{
    MT7922_PCI_DIAG_PACKET packet;
    USHORT requestStatus;
    int failures;
    int ring_values_ok;
    int ring_unchanged;
    unsigned int i;

    failures = 0;

    failures += Check("RX probe maps German 2.4-GHz and 5-GHz channels to their separate firmware bands",
        Mt7922HostTestRxProbeChannelBand(1UL) == 0 &&
        Mt7922HostTestRxProbeChannelBand(13UL) == 0 &&
        Mt7922HostTestRxProbeChannelBand(36UL) == 1 &&
        Mt7922HostTestRxProbeChannelBand(64UL) == 1 &&
        Mt7922HostTestRxProbeChannelBand(100UL) == 1 &&
        Mt7922HostTestRxProbeChannelBand(140UL) == 1 &&
        Mt7922HostTestRxProbeChannelBand(144UL) == -1 &&
        Mt7922HostTestRxProbeChannelBand(149UL) == 1 &&      /* R0.9.9.4 */
        Mt7922HostTestRxProbeChannelBand(165UL) == 1 &&
        Mt7922HostTestRxProbeChannelBand(169UL) == -1 &&
        Mt7922HostTestRxProbeChannelBand(99UL) == -1);

    /* Verify the asynchronous scan-done event on MCU-WA RX ring 4 is
       consumed/recycled and that unrelated MCU events do not finish a scan. */
    SetupDevice();
    {
        ULONG scanDone, scanTail;
        int eventRc;
        eventRc = Mt7922HostTestScanDoneEvent(g_fake_map, g_desc_pool, g_rx_pool,
                    0x21000000UL, 0x21000000UL, 0x00001000UL, 4UL,
                    0x0DUL, &scanDone, &scanTail);
        failures += Check("MCU_EVENT_SCAN_DONE EID 0x0d completes firmware scan and recycles RX-WA ring 4",
            eventRc == 1 && scanDone == 1UL && scanTail == 1UL &&
            GetMmio32(MT7922_RX_MCU_WA_RING_BASE + MT7922_RING_REG_CPU_IDX) == 0UL);
        eventRc = Mt7922HostTestScanDoneEvent(g_fake_map, g_desc_pool, g_rx_pool,
                    0x21000000UL, 0x21000000UL, 0x00001000UL, 4UL,
                    0x01UL, &scanDone, &scanTail);
        failures += Check("unrelated MCU-WA events are recycled without falsely completing scan",
            eventRc == 1 && scanDone == 0UL && scanTail == 1UL);
    }

    /* Model one hardware completion on RX_DATA0/q5, then verify payload copy
       and recycling of the consumed descriptor back to the ring head. */
    SetupDevice();
    {
        MT7922_FW_IOCTL_PACKET rxPacket;
        TEST_DMA_DESC *rxTail;
        TEST_DMA_DESC *rxHead;
        ULONG rxPhysical;
        ULONG rxDataBus;
        ULONG descOffset;
        ULONG i;
        int rxRc;
        memset(&rxPacket, 0, sizeof(rxPacket));
        /* MCU-WA/q4 evidence must remain intact while RX_DATA0/q5 is polled. */
        rxPacket.ulRxWaitLastSequence = 11UL;
        rxPacket.ulRxWaitLastEid = 0xECUL;
        rxPacket.ulRxWaitPollCount = 77UL;
        rxPhysical = 0x00100000UL;
        rxDataBus = rxPhysical + 518UL * MT7922_DMA_RX_BUFFER_BYTES;
        descOffset = 0x0000B880UL;
        PutMmio32(MT7922_RX_DATA0_RING_BASE + MT7922_RING_REG_DESC_BASE, 0x12345000UL);
        PutMmio32(MT7922_RX_DATA0_RING_BASE + MT7922_RING_REG_SIZE, 8UL);
        PutMmio32(MT7922_RX_DATA0_RING_BASE + MT7922_RING_REG_CPU_IDX, 7UL);
        PutMmio32(MT7922_RX_DATA0_RING_BASE + MT7922_RING_REG_DMA_IDX, 3UL);
        rxRc = Mt7922HostTestPollRxData(g_fake_map, g_desc_pool, g_rx_pool,
                                        rxPhysical, rxDataBus, descOffset, 8UL,
                                        &rxPacket, 64UL);
        rxTail = (TEST_DMA_DESC *)(g_desc_pool + descOffset);
        rxHead = (TEST_DMA_DESC *)(g_desc_pool + descOffset +
                                     7UL * MT7922_DMA_DESC_BYTES);
        i = 0UL;
        while (i < 64UL && rxPacket.payload[i] ==
               (unsigned char)(0xA0U + (i & 0x1FUL))) ++i;
        failures += Check("RX_DATA0/q5 polling receives, copies and validates a synthetic 64-byte DMA frame",
            rxRc == 0 && rxPacket.ulPayloadLength == 64UL &&
            rxPacket.ulQueue == 5UL && rxPacket.ulSequence == 0UL &&
            rxPacket.ulRxProbeStage == MT7922_RX_PROBE_STAGE_COMPLETE &&
            rxPacket.ulRxProbeDataPollSamples == 1UL &&
            rxPacket.ulRxProbeDmaDoneCount == 1UL &&
            rxPacket.ulRxProbeTimeoutTicksRequested == 32UL &&
            rxPacket.ulRxProbeTimeoutReason == MT7922_RX_PROBE_TIMEOUT_NONE && i == 64UL);
        failures += Check("RX_DATA0 captures ring base/size and CPU/DMA indices before and after receive",
            rxPacket.ulRxProbeRingDescBase == 0x12345000UL &&
            rxPacket.ulRxProbeRingSize == 8UL &&
            rxPacket.ulRxProbeCpuIndexBefore == 7UL &&
            rxPacket.ulRxProbeCpuIndexAfter == 0UL &&
            rxPacket.ulRxProbeDmaIndexBefore == 3UL &&
            rxPacket.ulRxProbeDmaIndexAfter == 3UL);
        failures += Check("q4 MCU-WA response evidence is not overwritten by q5 data-ring polling",
            rxPacket.ulRxWaitLastSequence == 11UL &&
            rxPacket.ulRxWaitLastEid == 0xECUL &&
            rxPacket.ulRxWaitPollCount == 77UL);
        failures += Check("RX_DATA0 completed descriptor is recycled and CPU_IDX doorbell advances",
            rxTail->buf0 == 0UL && rxHead->buf0 == rxDataBus &&
            rxHead->ctrl == (2048UL << 16) &&
            GetMmio32(MT7922_RX_DATA0_RING_BASE + MT7922_RING_REG_CPU_IDX) == 0UL);
        failures += Check("RX_DATA0/q5 timeline and recycle counters distinguish received traffic from an idle channel",
            rxPacket.ulRxProbeTimelineSampleCount >= 1UL &&
            rxPacket.ulRxProbeTimelineDmaIndex[0] == 3UL &&
            rxPacket.ulRxProbeRecycleCount == 1UL &&
            rxPacket.ulRxProbeRecycleFailCount == 0UL);
    }

    /* A timer callback without a completed descriptor must be reported as a
       real timer expiry, separately from the emergency spin guard. */
    SetupDevice();
    {
        MT7922_FW_IOCTL_PACKET rxPacket;
        ULONG rxPhysical, rxDataBus, descOffset;
        int rxRc;
        memset(&rxPacket, 0, sizeof(rxPacket));
        rxPhysical = 0x00100000UL;
        rxDataBus = rxPhysical + 518UL * MT7922_DMA_RX_BUFFER_BYTES;
        descOffset = 0x0000B880UL;
        rxRc = Mt7922HostTestPollRxData(g_fake_map, g_desc_pool, g_rx_pool,
                                        rxPhysical, rxDataBus, descOffset, 8UL,
                                        &rxPacket, 0UL);
        failures += Check("RX_DATA0 timer expiry is distinguished from a spin-guard exhaustion",
            rxRc == -5 &&
            rxPacket.ulRxProbeTimeoutReason == MT7922_RX_PROBE_TIMEOUT_TIMER_EXPIRED &&
            rxPacket.ulRxProbeTimeoutTicksRequested == 32UL &&
            rxPacket.ulRxProbeTimelineSampleCount == 8UL &&
            rxPacket.ulRxProbeTimelineElapsedTicks[0] == 0UL &&
            rxPacket.ulRxProbeTimelineElapsedTicks[1] == 5UL &&
            rxPacket.ulRxProbeTimelineElapsedTicks[2] == 10UL &&
            rxPacket.ulRxProbeTimelineElapsedTicks[3] == 14UL &&
            rxPacket.ulRxProbeTimelineElapsedTicks[4] == 19UL &&
            rxPacket.ulRxProbeTimelineElapsedTicks[5] == 23UL &&
            rxPacket.ulRxProbeTimelineElapsedTicks[6] == 28UL &&
            rxPacket.ulRxProbeTimelineElapsedTicks[7] == 32UL &&
            rxPacket.ulRxProbeDmaDoneCount == 0UL &&
            g_timer_callback_called && g_timer_tick_call_count == 7UL &&
            g_timer_reset_count == 7UL);
    }

    /* A failure to arm the OS/2 timer must stop before entering the RX poll. */
    SetupDevice();
    {
        MT7922_FW_IOCTL_PACKET rxPacket;
        ULONG rxPhysical, rxDataBus, descOffset;
        int rxRc;
        memset(&rxPacket, 0, sizeof(rxPacket));
        rxPhysical = 0x00100000UL;
        rxDataBus = rxPhysical + 518UL * MT7922_DMA_RX_BUFFER_BYTES;
        descOffset = 0x0000B880UL;
        g_timer_arm_fail = 1;
        rxRc = Mt7922HostTestPollRxData(g_fake_map, g_desc_pool, g_rx_pool,
                                        rxPhysical, rxDataBus, descOffset, 8UL,
                                        &rxPacket, 0UL);
        failures += Check("RX_DATA0 fails closed with a distinct timer-arm error",
            rxRc == -6 &&
            rxPacket.ulRxProbeTimeoutReason == MT7922_RX_PROBE_TIMEOUT_TIMER_ARM_FAILED &&
            rxPacket.ulRxProbeDataPollIterations == 0UL &&
            rxPacket.ulRxProbeCpuIndexAfter == rxPacket.ulRxProbeCpuIndexBefore &&
            rxPacket.ulRxProbeDmaIndexAfter == rxPacket.ulRxProbeDmaIndexBefore);
    }

    /* The emergency spin guard must be independently identifiable if the
       system timer never calls back. The host-only guard is deliberately short. */
    SetupDevice();
    {
        MT7922_FW_IOCTL_PACKET rxPacket;
        ULONG rxPhysical, rxDataBus, descOffset;
        int rxRc;
        memset(&rxPacket, 0, sizeof(rxPacket));
        rxPhysical = 0x00100000UL;
        rxDataBus = rxPhysical + 518UL * MT7922_DMA_RX_BUFFER_BYTES;
        descOffset = 0x0000B880UL;
        g_timer_suppress_callback = 1;
        rxRc = Mt7922HostTestPollRxData(g_fake_map, g_desc_pool, g_rx_pool,
                                        rxPhysical, rxDataBus, descOffset, 8UL,
                                        &rxPacket, 0UL);
        failures += Check("RX_DATA0 emergency spin guard is distinct when the OS/2 timer does not fire",
            rxRc == -7 &&
            rxPacket.ulRxProbeTimeoutReason == MT7922_RX_PROBE_TIMEOUT_SPIN_GUARD &&
            rxPacket.ulRxProbeDataPollIterations == 4096UL &&
            rxPacket.ulRxProbeTimelineSampleCount == 1UL &&
            g_timer_reset_count == 1UL);
    }

    /* A valid frame can be copied even if the OS/2 timer cannot be reset;
       preserve the payload but report a distinct timer cleanup failure. */
    SetupDevice();
    {
        MT7922_FW_IOCTL_PACKET rxPacket;
        ULONG rxPhysical, rxDataBus, descOffset;
        int rxRc;
        memset(&rxPacket, 0, sizeof(rxPacket));
        rxPhysical = 0x00100000UL;
        rxDataBus = rxPhysical + 518UL * MT7922_DMA_RX_BUFFER_BYTES;
        descOffset = 0x0000B880UL;
        g_timer_reset_fail = 1;
        rxRc = Mt7922HostTestPollRxData(g_fake_map, g_desc_pool, g_rx_pool,
                                        rxPhysical, rxDataBus, descOffset, 8UL,
                                        &rxPacket, 64UL);
        failures += Check("RX_DATA0 timer-reset failure is distinct after preserving a received frame",
            rxRc == -8 && rxPacket.ulPayloadLength == 64UL &&
            rxPacket.ulRxProbeTimeoutReason == MT7922_RX_PROBE_TIMEOUT_TIMER_RESET_FAIL &&
            g_timer_reset_count == 1UL);
    }

    SetupDevice();
    {
        REQPACKET initRequest;
        memset(&initRequest, 0, sizeof(initRequest));
        initRequest.bCommand = STRATEGY_INIT;
        initRequest.init_in.szArgs = "C:\\OS2\\BOOT\\MT7922.SYS";
        StrategyHandler(&initRequest);
        failures += Check("INIT is silent without /V", g_boot_output_length == 0);
        failures += Check("INIT completes without /V", initRequest.usStatus == RPDONE);
        failures += Check("INIT argument pointer is converted from FAR16", g_far16_to_flat_count == 1U);
        failures += Check("INIT registers persistent Hardware Manager adapter in RM order D-M-I-A",
            strcmp(g_call_order, "DMIA") == 0 && g_rm_destroy_count == 0);
        {
            REQPACKET notifyRequest;
            memset(&notifyRequest, 0, sizeof(notifyRequest));
            notifyRequest.bCommand = STRATEGY_OPEN;
            StrategyHandler(&notifyRequest);
            failures += Check("OPEN does not destroy persistent Hardware Manager entry",
                notifyRequest.usStatus == RPDONE && g_rm_destroy_count == 0);
            notifyRequest.bCommand = STRATEGY_CLOSE;
            StrategyHandler(&notifyRequest);
            failures += Check("CLOSE does not destroy persistent Hardware Manager entry",
                notifyRequest.usStatus == RPDONE && g_rm_destroy_count == 0);
            notifyRequest.bCommand = STRATEGY_DEINSTALL;
            StrategyHandler(&notifyRequest);
            failures += Check("DEINSTALL releases persistent Hardware Manager entry exactly once",
                notifyRequest.usStatus == RPDONE && g_rm_destroy_count == 1);
        }
    }

    SetupDevice();
    /* More than the old 0x01000000-iteration guard, but below the dedicated
     * boot-pause guard: catch premature spin-guard expiry in host tests. */
    g_timer_yields_before_callback = 20000000UL;
    {
        REQPACKET initRequest;
        memset(&initRequest, 0, sizeof(initRequest));
        initRequest.bCommand = STRATEGY_INIT;
        initRequest.init_in.szArgs = "C:\\OS2\\BOOT\\MT7922.SYS /V";
        StrategyHandler(&initRequest);
        BuildIsoFromDate(g_build_iso);
        failures += Check("Hardware Manager: version 1.2 (from \"1.2 GA\"), real build date, full revision in description",
            g_last_rm_driver.MajorVer == 1U && g_last_rm_driver.MinorVer == 2U &&
            g_last_rm_driver.Date.Year == (uint16_t)atoi(__DATE__ + 7) &&
            g_last_rm_driver.Date.Day == (uint8_t)atoi(__DATE__ + 4) &&
            g_last_rm_driver.DrvrDescript != 0 &&
            strstr((const char *)g_last_rm_driver.DrvrDescript, "1.2 GA Build ") != 0 &&
            strstr((const char *)g_last_rm_driver.DrvrDescript, g_build_iso) != 0);
        failures += Check("R0.9.9.1 INIT without /NDIS probes PROTOCOL.INI (NdisInit) but registers nothing without a MT7922$ section",
            g_ndis_init_calls >= 1 && strstr(g_boot_output, "kein PROTOCOL.INI-Abschnitt, NDIS aus") != 0);
        failures += Check("R0.9.8.0 /V shows the banner without the boot pause",
            strstr(g_boot_output, "Pause ") == 0 && strstr(g_boot_output, "Boot-Pause konnte nicht") == 0);
        failures += Check("/V prints driver name, revision and build date",
            strstr(g_boot_output, "MT7922.SYS") != 0 &&
            strstr(g_boot_output, "1.2 GA") != 0 &&
            strstr(g_boot_output, g_build_iso) != 0 &&
            strstr(g_boot_output, "(c) Sigurd Fastenrath - 2026") != 0);
        failures += Check("/V prints MT7922 PCI and subsystem IDs",
            strstr(g_boot_output, "14c3:0616") != 0 &&
            strstr(g_boot_output, "105b:e0df") != 0);
        failures += Check("/V prints discovered model and PCI location",
            strstr(g_boot_output, "MediaTek MT7922") != 0 &&
            strstr(g_boot_output, "03:00.0") != 0);
        failures += Check("/V INIT leaves PCI command and MMIO untouched",
            g_write_count == 0 && g_mmio_write_count == 0);
        failures += Check("/V INIT completes successfully", initRequest.usStatus == RPDONE);
        failures += Check("R0.9.8.0 /V does not arm the boot-pause timer at all",
            g_timer_count == 0UL && g_timer_yield_count == 0UL);
        failures += Check("/V argument is read through FAR16 conversion", g_far16_to_flat_count == 1U);
    }

    SetupDevice();
    {
        REQPACKET initRequest;
        memset(&initRequest, 0, sizeof(initRequest));
        initRequest.bCommand = STRATEGY_INIT;
        initRequest.init_in.szArgs = "/V";
        StrategyHandler(&initRequest);
        failures += Check("INIT parses /V when szArgs contains only the argument tail",
            strstr(g_boot_output, "Hardware-ID") != 0 && initRequest.usStatus == RPDONE);
    }

    SetupDevice();
    g_timer_yields_before_callback = 1000UL;
    {   /* R0.9.8.0: /V:3 pauses 3 s = 96 OS/2 ticks */
        REQPACKET initRequest;
        memset(&initRequest, 0, sizeof(initRequest));
        initRequest.bCommand = STRATEGY_INIT;
        initRequest.init_in.szArgs = "C:\\OS2\\BOOT\\MT7922.SYS /V:3";
        StrategyHandler(&initRequest);
        failures += Check("R0.9.8.0 /V:3 shows the banner and waits 96 ticks (3 s) after it",
            strstr(g_boot_output, "Hardware-ID") != 0 && strstr(g_boot_output, "Pause 3 s") != 0 &&
            g_timer_count == 96UL && g_timer_callback_called && initRequest.usStatus == RPDONE);
    }

    SetupDevice();
    {
        REQPACKET initRequest;
        memset(&initRequest, 0, sizeof(initRequest));
        initRequest.bCommand = STRATEGY_INIT;
        initRequest.init_in.szArgs = "C:\\OS2\\BOOT\\MT7922.SYS /v";
        StrategyHandler(&initRequest);
        failures += Check("/v is accepted case-insensitively", strstr(g_boot_output, "Hardware-ID") != 0);
    }

    SetupDevice();
    {
        REQPACKET initRequest;
        memset(&initRequest, 0, sizeof(initRequest));
        initRequest.bCommand = STRATEGY_INIT;
        initRequest.init_in.szArgs = "C:\\OS2\\BOOT\\MT7922.SYS /Q /V";
        StrategyHandler(&initRequest);
        failures += Check("/V is recognized among other command-line options",
            strstr(g_boot_output, "Treiber:") != 0 && initRequest.usStatus == RPDONE);
    }

    SetupDevice();
    {
        REQPACKET initRequest;
        memset(&initRequest, 0, sizeof(initRequest));
        initRequest.bCommand = STRATEGY_INIT;
        initRequest.init_in.szArgs = "C:\\OS2\\BOOT\\MT7922.SYS /VERBOSE";
        StrategyHandler(&initRequest);
        failures += Check("/VERBOSE is accepted as an alias", strstr(g_boot_output, "Hardware-ID") != 0);
    }

    SetupDevice();
    {
        REQPACKET initRequest;
        memset(&initRequest, 0, sizeof(initRequest));
        initRequest.bCommand = STRATEGY_INIT;
        initRequest.init_in.szArgs = "C:\\OS2\\BOOT\\MT7922.SYS /!V";
        StrategyHandler(&initRequest);
        failures += Check("/!V disables verbose output", g_boot_output_length == 0);
    }

    SetupDevice();
    {
        REQPACKET initRequest;
        memset(&initRequest, 0, sizeof(initRequest));
        initRequest.bCommand = STRATEGY_INIT;
        initRequest.init_in.szArgs = 0;
        StrategyHandler(&initRequest);
        failures += Check("NULL FAR16 argument pointer remains quiet and is not converted",
            g_boot_output_length == 0U && g_far16_to_flat_count == 0U && initRequest.usStatus == RPDONE);
    }

    SetupDevice();
    {
        REQPACKET initRequest;
        memset(&initRequest, 0, sizeof(initRequest));
        g_pci_device_present = 0;
        initRequest.bCommand = STRATEGY_INIT;
        initRequest.init_in.szArgs = "C:\\OS2\\BOOT\\MT7922.SYS /V";
        StrategyHandler(&initRequest);
        failures += Check("/V reports missing hardware without failing INIT",
            strstr(g_boot_output, "nicht gefunden") != 0 && initRequest.usStatus == RPDONE);
    }

    /* The address preflight must be read-only: it allocates the three exact
     * pools, validates their CPU-linear-to-physical mapping, then frees them.
     * It must not map BAR0, write PCI config, touch MMIO or enable Bus Master. */
    SetupDevice();
    InitPacket(&packet, MT7922_IOCTL_COMMAND_DMA_VERIFY);
    CallIoctl(&packet, &requestStatus);
    failures += Check("DMA_VERIFY accepts matching page-by-page CPU physical mappings",
        requestStatus == RPDONE && packet.ulStatus == MT7922_IOCTL_STATUS_OK &&
        packet.ulDmaAddressCheckStatus == MT7922_DMA_ADDR_CHECK_CPU_PHYS_MATCH &&
        packet.ulDmaAddressCheckCount > 1000UL &&
        packet.ulDmaIommuState == MT7922_DMA_IOMMU_STATE_DISABLED &&
        packet.ulDmaIommuUnitCount == 1UL &&
        packet.ulDmaIommuBdf == TEST_IOMMU_BDF &&
        packet.ulDmaIommuBase == TEST_IOMMU_BASE &&
        packet.ulDmaIommuControl == 0UL);
    failures += Check("DMA_VERIFY is hardware-read-only and frees all test pools",
        g_write_count == 0 && g_mmio_write_count == 0 && g_call_count == 0 &&
        Get16(PCI_COMMAND) == 0 && g_desc_pool_freed && g_rx_pool_freed && g_tx_pool_freed);

    SetupDevice();
    PutIommuMmio32(0x18U, 1UL);
    InitPacket(&packet, MT7922_IOCTL_COMMAND_DMA_VERIFY);
    CallIoctl(&packet, &requestStatus);
    failures += Check("DMA_VERIFY reports an active AMD-Vi IommuEn bit from live MMIO",
        packet.ulStatus == MT7922_IOCTL_STATUS_OK &&
        packet.ulDmaIommuState == MT7922_DMA_IOMMU_STATE_ACTIVE &&
        packet.ulDmaIommuControl == 1UL && g_write_count == 0 &&
        g_mmio_write_count == 0 && Get16(PCI_COMMAND) == 0);

    SetupDevice();
    g_iommu_unmap_fail = 1;
    InitPacket(&packet, MT7922_IOCTL_COMMAND_DMA_VERIFY);
    CallIoctl(&packet, &requestStatus);
    failures += Check("DMA_VERIFY fails closed when AMD-Vi MMIO cannot be unmapped",
        packet.ulStatus == MT7922_IOCTL_STATUS_OK &&
        packet.ulDmaIommuState == MT7922_DMA_IOMMU_STATE_UNKNOWN &&
        g_desc_pool_freed && g_rx_pool_freed && g_tx_pool_freed &&
        g_write_count == 0 && g_mmio_write_count == 0);

    SetupDevice();
    g_lintophys_fail_pool = 2;
    g_lintophys_fail_offset = 4096UL;
    InitPacket(&packet, MT7922_IOCTL_COMMAND_DMA_VERIFY);
    CallIoctl(&packet, &requestStatus);
    failures += Check("DMA_VERIFY detects a mismatching RX physical page and fails closed",
        (requestStatus & RPERR) != 0 &&
        packet.ulStatus == MT7922_IOCTL_STATUS_DMA_ADDRESS_FAIL &&
        packet.ulDmaAddressCheckStatus == MT7922_DMA_ADDR_CHECK_FAILED &&
        packet.ulDmaAddressCheckBadPool == 2UL &&
        packet.ulDmaAddressCheckBadOffset >= 4096UL);
    failures += Check("failed DMA_VERIFY still frees every allocation without touching hardware",
        g_desc_pool_freed && g_rx_pool_freed && g_tx_pool_freed &&
        g_write_count == 0 && g_mmio_write_count == 0 && g_call_count == 0 &&
        Get16(PCI_COMMAND) == 0);

    SetupDevice();
    g_tx_phys_override = 0x20000000UL; /* overlap descriptor pool by design */
    InitPacket(&packet, MT7922_IOCTL_COMMAND_DMA_VERIFY);
    CallIoctl(&packet, &requestStatus);
    failures += Check("DMA_VERIFY rejects overlapping descriptor and TX physical ranges",
        (requestStatus & RPERR) != 0 &&
        packet.ulStatus == MT7922_IOCTL_STATUS_DMA_LAYOUT_FAIL &&
        packet.ulDmaAddressCheckStatus == MT7922_DMA_ADDR_CHECK_CPU_PHYS_MATCH);
    failures += Check("overlap rejection frees all pools without any PCI/MMIO writes",
        g_desc_pool_freed && g_rx_pool_freed && g_tx_pool_freed &&
        g_write_count == 0 && g_mmio_write_count == 0 && g_call_count == 0 &&
        Get16(PCI_COMMAND) == 0);

    SetupDevice();
    g_desc_free_fail = 1;
    InitPacket(&packet, MT7922_IOCTL_COMMAND_DMA_VERIFY);
    CallIoctl(&packet, &requestStatus);
    failures += Check("DMA_VERIFY reports a pool-free failure and retains the failed allocation",
        packet.ulStatus == MT7922_IOCTL_STATUS_MEMORY_FREE_FAIL &&
        g_desc_pool_allocated && !g_desc_pool_freed &&
        g_rx_pool_freed && g_tx_pool_freed);
    g_desc_free_fail = 0;
    InitPacket(&packet, MT7922_IOCTL_COMMAND_DMA_STOP);
    CallIoctl(&packet, &requestStatus);
    failures += Check("DMA_STOP can release a pool retained after preflight free failure",
        packet.ulStatus == MT7922_IOCTL_STATUS_OK && g_desc_pool_freed &&
        Get16(PCI_COMMAND) == 0 && g_mmio_write_count == 0);

    SetupDevice();
    Put16(PCI_COMMAND, PCI_COMMAND_MASTER);
    InitPacket(&packet, MT7922_IOCTL_COMMAND_DMA_VERIFY);
    CallIoctl(&packet, &requestStatus);
    failures += Check("DMA_VERIFY refuses to allocate memory while PCI Bus Master is already enabled",
        packet.ulStatus == MT7922_IOCTL_STATUS_DEVICE_ACTIVE &&
        !g_desc_pool_allocated && !g_rx_pool_allocated && !g_tx_pool_allocated &&
        g_write_count == 0 && g_mmio_write_count == 0);

    SetupDevice();
    InitPacket(&packet, MT7922_IOCTL_COMMAND_READ_PCI_INFO);
    CallIoctl(&packet, &requestStatus);
    failures += Check("read-only PCI IOCTL succeeds", packet.ulStatus == MT7922_IOCTL_STATUS_OK);
    failures += Check("read-only PCI IOCTL reports BDF 03:00.0", packet.ulBdf == 0x0300UL);
    failures += Check("read-only PCI IOCTL reports MT7922 and ASUS IDs",
        packet.ulVendorDevice == 0x061614C3UL && packet.ulSubsystem == 0xE0DF105BUL);
    failures += Check("read-only PCI capability inventory finds PM/MSI/MSI-X/PCIe",
        packet.ulPciCapabilityCount == 4UL && packet.ulMsiCapabilityOffset == 0x50UL &&
        packet.ulMsixCapabilityOffset == 0x60UL && packet.ulPcieCapabilityOffset == 0x70UL);
    failures += Check("MSI/MSI-X controls and PCIe link status are captured",
        packet.ulMsiControl == 0x0180UL && packet.ulMsixControl == 0x000FUL &&
        packet.ulPcieLinkStatus == 0x0083UL);
    failures += Check("MSI 64-bit message address/data are read without enabling MSI",
        packet.ulMsiConfigValidMask == 0x07UL &&
        packet.ulMsiMessageAddressLow == 0xFEE00000UL &&
        packet.ulMsiMessageAddressHigh == 0UL && packet.ulMsiMessageData == 0x45UL &&
        (packet.ulMsiControl & 1UL) == 0UL);
    failures += Check("PCIe Link Control and Device Control are read-only inventoried",
        packet.ulPcieLinkControl == 0x0062UL && packet.ulPcieDeviceControl == 0x0001UL);
    failures += Check("read-only PCI IOCTL makes no config writes", g_write_count == 0);

    SetupDevice();
    InitPacket(&packet, MT7922_IOCTL_COMMAND_PROBE_BAR0_SIZE);
    CallIoctl(&packet, &requestStatus);
    failures += Check("64-bit BAR size probe succeeds", packet.ulStatus == MT7922_IOCTL_STATUS_OK);
    failures += Check("1 MiB aperture decoded", packet.ulBar0SizeLow == TEST_BAR0_SIZE && packet.ulBar0SizeHigh == 0UL);
    failures += Check("BARs restored and verified", packet.ulRestoreStatus == MT7922_RESTORE_VERIFIED);
    failures += Check("BAR0 and BAR1 original values restored", Get32(PCI_BASE_ADDRESS_0) == 0xA600000CUL && Get32(PCI_BASE_ADDRESS_1) == 0UL);

    SetupDevice();
    InitPacket(&packet, MT7922_IOCTL_COMMAND_TEST_RM_MAP);
    CallIoctl(&packet, &requestStatus);
    failures += Check("R011 RM/map regression test succeeds", packet.ulStatus == MT7922_IOCTL_STATUS_OK);
    failures += Check("RM/map call order remains D-M-I-A-P-U-X", strcmp(g_call_order, "DMIAPUX") == 0);
    failures += Check("RM/map test leaves PCI Command untouched", Get16(PCI_COMMAND) == 0 && g_write_count == 0);

    SetupDevice();
    InitPacket(&packet, MT7922_IOCTL_COMMAND_TEST_MMIO_READ);
    CallIoctl(&packet, &requestStatus);
    failures += Check("MMIO three-sample command succeeds", packet.ulStatus == MT7922_IOCTL_STATUS_OK);
    failures += Check("PCI PM capability is found and D0 confirmed", packet.ulPmCapabilityOffset == 0x40UL && (packet.ulPmcsr & 3UL) == 0);
    failures += Check("exact WFDMA0_GLO_CFG offset requested", packet.ulMmioOffset == TEST_MMIO_OFF);
    failures += Check("three GLO_CFG 32-bit MMIO samples are completed",
        packet.ulMmioReadStatus == MT7922_MMIO_READ_OK && packet.ulMmioSamplesCompleted == 3UL);
    failures += Check("all three GLO_CFG samples contain the same value",
        packet.ulMmioValue == 0x0AUL && packet.ulMmioValue2 == 0x0AUL &&
        packet.ulMmioValue3 == 0x0AUL && packet.ulMmioSamplesIdentical == 1UL);
    failures += Check("fixed HOST_INT_STA offset is 0xD4200", packet.ulMmioOffset2 == TEST_MMIO_OFF2);
    failures += Check("three HOST_INT_STA 32-bit reads are completed",
        packet.ulMmioReadStatus2 == MT7922_MMIO_READ_OK && packet.ulMmioSamples2Completed == 3UL);
    failures += Check("all three HOST_INT_STA samples match the mock status value",
        packet.ulMmioValue4 == 0x05UL && packet.ulMmioValue5 == 0x05UL &&
        packet.ulMmioValue6 == 0x05UL && packet.ulMmioSamples2Identical == 1UL);
    failures += Check("all six extended one-shot reads completed", packet.ulSnapshotValidMask == 0x3FUL);
    failures += Check("WFDMA0_RST snapshot matches fake register", packet.ulWfdma0RstValue == 0x10UL);
    failures += Check("WFDMA0_BUSY_ENA snapshot matches fake register", packet.ulWfdma0BusyEnaValue == 0x07UL);
    failures += Check("MCU2HOST_SW_INT_ENA snapshot matches fake register", packet.ulMcu2HostSwIntEnaValue == 0x20000000UL);
    failures += Check("WFDMA0_INT_RX_PRI snapshot matches fake register", packet.ulWfdma0IntRxPriValue == 0x100UL);
    failures += Check("WFDMA0_INT_TX_PRI snapshot matches fake register", packet.ulWfdma0IntTxPriValue == 0x700UL);
    failures += Check("WFDMA_EXT_CSR_HIF_MISC snapshot matches fake register", packet.ulWfdmaExtHifMiscValue == 1UL);
    failures += Check("MCU_CMD three reads are identical and complete", packet.ulMcuCmdReadStatus == MT7922_MMIO_READ_OK && packet.ulMcuCmdSamplesCompleted == 3UL && packet.ulMcuCmdSamplesIdentical == 1UL && packet.ulMcuCmdValue1 == 0x38UL && packet.ulMcuCmdValue2 == 0x38UL && packet.ulMcuCmdValue3 == 0x38UL);
    failures += Check("MCU_INT_EVENT three reads are identical and complete", packet.ulMcuIntEventReadStatus == MT7922_MMIO_READ_OK && packet.ulMcuIntEventSamplesCompleted == 3UL && packet.ulMcuIntEventSamplesIdentical == 1UL && packet.ulMcuIntEventValue1 == 8UL && packet.ulMcuIntEventValue3 == 8UL);
    failures += Check("all twelve additional config snapshot reads completed", packet.ulExtendedSnapshotValidMask == 0xFFFUL);
    failures += Check("RXQ threshold snapshot values match fake registers", packet.ulWfdma0WpdmaPauseRxqTh10 == 0x01230045UL && packet.ulWfdma0WpdmaPauseRxqTh32 == 0x02340056UL && packet.ulWfdma0WpdmaPauseRxqTh54 == 0x03450067UL && packet.ulWfdma0WpdmaPauseRxqTh76 == 0x04560078UL);
    failures += Check("WFDMA global extended config registers match fake registers", packet.ulWfdma0GloCfgExt0 == 0x12345678UL && packet.ulWfdma0GloCfgExt1 == 0x23456789UL && packet.ulWfdma0PriDlyIntCfg0 == 0x3456789AUL);
    failures += Check("all prefetch configuration registers match fake registers", packet.ulWfdmaPrefetchCtrl == 0x456789ABUL && packet.ulWfdmaPrefetchCfg0 == 0x56789ABCUL && packet.ulWfdmaPrefetchCfg1 == 0x6789ABCDUL && packet.ulWfdmaPrefetchCfg2 == 0x789ABCDEUL && packet.ulWfdmaPrefetchCfg3 == 0x89ABCDEFUL);
    failures += Check("WFDMA host interrupt-enable register is read but not modified", packet.ulWfdma0HostIntEnaValue == 0xA5A50000UL);
    ring_values_ok = (packet.ulRingSnapshotValidMask == 0x00FFFFFFUL);
    for (i = 0; i < 24; ++i)
        if (packet.ulRingSnapshot[i] != 0x10000000UL + i) ring_values_ok = 0;
    failures += Check("all twenty-four ring descriptor/index words are captured", ring_values_ok);
    ring_values_ok = (packet.ulRingExtSnapshotValidMask == 0x00003FFFUL);
    for (i = 0; i < 14; ++i)
        if (packet.ulRingExtSnapshot[i] != 0x20000000UL + i) ring_values_ok = 0;
    failures += Check("all fourteen ring extension controls are captured", ring_values_ok);
    failures += Check("L1 remap TOP access reads ownership and firmware state", packet.ulL1RemapStatus == 1UL && packet.ulOwnershipValidMask == 3UL && packet.ulHostFwOwn == 1UL && packet.ulHostDrvOwn == 0UL && packet.ulFirmwareState == 5UL);
    failures += Check("L1 remap selects TOP using low16=0x1806 and preserves upper bits", packet.ulL1RemapProgrammed == 0x12341806UL && packet.ulL1RemapFlushReadback == 0x12341806UL);
    failures += Check("L1 remap is restored exactly", packet.ulL1RemapRestoreStatus == 1UL && packet.ulL1RemapOriginal == 0x12340056UL && packet.ulL1RemapRestoreReadback == 0x12340056UL && GetMmio32(MT7922_HIF_REMAP_L1) == 0x12340056UL);
    failures += Check("descriptor candidate memory allocation and addresses validate", packet.ulDescAllocRc == 0UL && packet.ulDescPoolPhysical == 0x20000000UL && packet.ulCandidateDescPhys[5] == 0x2000B880UL && (packet.ulDmaPlanValidMask & 1UL) != 0);
    failures += Check("RX buffer candidate memory allocation and ring splits validate", packet.ulRxBufferAllocRc == 0UL && packet.ulCandidateRxBufferPhys[0] == 0x21000000UL && packet.ulCandidateRxBufferPhys[1] == 0x21004000UL && packet.ulCandidateRxBufferPhys[2] == 0x21104000UL && (packet.ulDmaPlanValidMask & 2UL) != 0);
    failures += Check("descriptor and RX pool candidates are disjoint; full CPU read/write pattern tests pass", packet.ulDmaPlanValidMask == 15UL && packet.ulDmaPlanStatus == 4UL);
    failures += Check("candidate physical memory is freed before IOCTL returns", packet.ulDescFreeRc == 0UL && packet.ulRxBufferFreeRc == 0UL && g_desc_pool_freed && g_rx_pool_freed);
    failures += Check("TOP ownership bits and ring registers are not altered", GetMmio32(MT7922_TOP_LPCR_WIN_OFFSET) == 1UL && GetMmio32(MT7922_TOP_MISC_WIN_OFFSET) == 5UL);
    failures += Check("TX/RX low control bits in test value are 0xA", (packet.ulMmioValue & 0x0FUL) == 0x0AUL);
    failures += Check("PCI Memory Space is enabled only for the access", packet.ulPciCommandAfterEnable == PCI_COMMAND_MEMORY);
    failures += Check("PCI Command is restored and verified", packet.ulPciCommandRestoreStatus == MT7922_COMMAND_RESTORE_VERIFIED && packet.ulPciCommandAfterRestore == 0 && Get16(PCI_COMMAND) == 0);
    failures += Check("Bus Master remains disabled", (Get16(PCI_COMMAND) & PCI_COMMAND_MASTER) == 0);
    failures += Check("RM claims/map are fully cleaned up", g_unmap_count == 1 && g_rm_destroy_count == 1 && packet.ulResourceResult == MT7922_RM_RESULT_OK);
    failures += Check("MMIO path keeps DRV32 RM order", strcmp(g_call_order, "DMIAPUX") == 0);
    failures += Check("PCI config writes are only the temporary Memory Space enable/restore", g_write_count == 2);
    failures += Check("L1 remap is the only MMIO write (and is restored)", GetMmio32(MT7922_HIF_REMAP_L1) == 0x12340056UL);
    failures += Check("all MMIO test registers remain unchanged (no MMIO writes)",
        GetMmio32(TEST_MMIO_OFF) == 0x0AUL &&
        GetMmio32(TEST_MMIO_OFF2) == 0x05UL &&
        GetMmio32(MT7922_WFDMA0_RST) == 0x10UL &&
        GetMmio32(MT7922_WFDMA0_BUSY_ENA) == 0x07UL &&
        GetMmio32(MT7922_MCU2HOST_SW_INT_ENA) == 0x20000000UL &&
        GetMmio32(MT7922_WFDMA0_INT_RX_PRI) == 0x100UL &&
        GetMmio32(MT7922_WFDMA0_INT_TX_PRI) == 0x700UL &&
        GetMmio32(MT7922_WFDMA_EXT_CSR_HIF_MISC) == 1UL &&
        GetMmio32(MT7922_MCU_CMD) == 0x38UL &&
        GetMmio32(MT7922_MCU_INT_EVENT) == 8UL &&
        GetMmio32(MT7922_WFDMA0_WPDMA_PAUSE_RXQ_TH10) == 0x01230045UL &&
        GetMmio32(MT7922_WFDMA0_WPDMA_PAUSE_RXQ_TH32) == 0x02340056UL &&
        GetMmio32(MT7922_WFDMA0_WPDMA_PAUSE_RXQ_TH54) == 0x03450067UL &&
        GetMmio32(MT7922_WFDMA0_WPDMA_PAUSE_RXQ_TH76) == 0x04560078UL &&
        GetMmio32(MT7922_WFDMA0_GLO_CFG_EXT0) == 0x12345678UL &&
        GetMmio32(MT7922_WFDMA0_GLO_CFG_EXT1) == 0x23456789UL &&
        GetMmio32(MT7922_WFDMA0_PRI_DLY_INT_CFG0) == 0x3456789AUL &&
        GetMmio32(MT7922_WFDMA_PREFETCH_CTRL) == 0x456789ABUL &&
        GetMmio32(MT7922_WFDMA_PREFETCH_CFG0) == 0x56789ABCUL &&
        GetMmio32(MT7922_WFDMA_PREFETCH_CFG1) == 0x6789ABCDUL &&
        GetMmio32(MT7922_WFDMA_PREFETCH_CFG2) == 0x789ABCDEUL &&
        GetMmio32(MT7922_WFDMA_PREFETCH_CFG3) == 0x89ABCDEFUL &&
        GetMmio32(MT7922_WFDMA0_HOST_INT_ENA) == 0xA5A50000UL &&
        GetMmio32(MT7922_TX_BAND0_RING_BASE) == 0x10000000UL &&
        GetMmio32(MT7922_RX_DATA0_RING_BASE + 12UL) == 0x10000017UL &&
        GetMmio32(MT7922_TX_RING0_EXT_CTRL) == 0x20000000UL &&
        GetMmio32(MT7922_RX_RING5_EXT_CTRL) == 0x2000000DUL);
    ring_unchanged = 1;
    for (i = 0; i < 24; ++i)
        if (GetMmio32(g_test_ring_offsets[i]) != 0x10000000UL + i) ring_unchanged = 0;
    for (i = 0; i < 14; ++i)
        if (GetMmio32(g_test_ring_ext_offsets[i]) != 0x20000000UL + i) ring_unchanged = 0;
    failures += Check("every new ring/extension MMIO word remains unchanged", ring_unchanged);
    failures += Check("BAR0 mapped at expected base/size", g_map_base == 0xA6000000UL && g_map_length == TEST_BAR0_SIZE);

    /* Real-path host simulation: initialize the six WFDMA rings, then stop
     * them again.  This does not emulate PCI bus mastering; it verifies the
     * driver's ordering, descriptor contents, register readback and cleanup. */
    SetupDevice();
    PutIommuMmio32(0x18U, 1UL); /* Hardware reports AMD-Vi IommuEn=1. */
    PutMmio32(MT7922_WFDMA0_GLO_CFG, 0UL);
    PutMmio32(MT7922_TOP_LPCR_WIN_OFFSET, 0UL);
    InitPacket(&packet, MT7922_IOCTL_COMMAND_DMA_INITIALIZE);
    CallIoctl(&packet, &requestStatus);
    failures += Check("DMA initialize blocks an active AMD-Vi IOMMU from hardware state",
        packet.ulStatus == MT7922_IOCTL_STATUS_DMA_IOMMU_UNSAFE &&
        packet.ulDmaIommuState == MT7922_DMA_IOMMU_STATE_ACTIVE &&
        Get16(PCI_COMMAND) == 0 && g_busmaster_enable_attempts == 0 &&
        g_call_count == 0);

    SetupDevice();
    g_iommu_map_fail = 1;
    InitPacket(&packet, MT7922_IOCTL_COMMAND_DMA_VERIFY);
    CallIoctl(&packet, &requestStatus);
    failures += Check("DMA_VERIFY marks an inaccessible AMD-Vi MMIO window UNKNOWN",
        packet.ulStatus == MT7922_IOCTL_STATUS_OK &&
        packet.ulDmaIommuState == MT7922_DMA_IOMMU_STATE_UNKNOWN &&
        packet.ulDmaAddressCheckStatus == MT7922_DMA_ADDR_CHECK_CPU_PHYS_MATCH);

    SetupDevice();
    g_iommu_present = 0;
    InitPacket(&packet, MT7922_IOCTL_COMMAND_DMA_VERIFY);
    CallIoctl(&packet, &requestStatus);
    failures += Check("DMA_VERIFY refuses to infer direct DMA when no IOMMU function is enumerated",
        packet.ulStatus == MT7922_IOCTL_STATUS_OK &&
        packet.ulDmaIommuState == MT7922_DMA_IOMMU_STATE_UNKNOWN &&
        packet.ulDmaIommuUnitCount == 0UL);

    SetupDevice();
    PutIommu32(0x44U, TEST_IOMMU_BASE); /* PCI capability MMIO Enable=0 */
    InitPacket(&packet, MT7922_IOCTL_COMMAND_DMA_VERIFY);
    CallIoctl(&packet, &requestStatus);
    failures += Check("AMD-Vi capability MMIO Enable=0 is recognized as not started",
        packet.ulStatus == MT7922_IOCTL_STATUS_OK &&
        packet.ulDmaIommuState == MT7922_DMA_IOMMU_STATE_DISABLED &&
        packet.ulDmaIommuControl == 0xFFFFFFFFUL);

    SetupDevice();
    PutIommu32(0x48U, 1UL); /* IOMMU MMIO base above the 32-bit DRV32 mapper */
    InitPacket(&packet, MT7922_IOCTL_COMMAND_DMA_VERIFY);
    CallIoctl(&packet, &requestStatus);
    failures += Check("AMD-Vi MMIO base above 4 GiB remains UNKNOWN and fails closed",
        packet.ulStatus == MT7922_IOCTL_STATUS_OK &&
        packet.ulDmaIommuState == MT7922_DMA_IOMMU_STATE_UNKNOWN);

    SetupDevice();
    PutMmio32(MT7922_WFDMA0_GLO_CFG, 0UL);
    PutMmio32(MT7922_TOP_LPCR_WIN_OFFSET, 0UL);
    g_lintophys_fail_pool = 2;
    g_lintophys_fail_offset = 4096UL;
    InitPacket(&packet, MT7922_IOCTL_COMMAND_DMA_INITIALIZE);
    CallIoctl(&packet, &requestStatus);
    failures += Check("DMA_INITIALIZE repeats address checks on retained pools and rejects a bad RX page",
        packet.ulStatus == MT7922_IOCTL_STATUS_DMA_ADDRESS_FAIL &&
        packet.ulDmaAddressCheckStatus == MT7922_DMA_ADDR_CHECK_FAILED &&
        packet.ulDmaAddressCheckBadPool == 2UL);
    failures += Check("DMA address mismatch is rejected before PCI Bus Master is ever enabled",
        g_busmaster_enable_attempts == 0 && Get16(PCI_COMMAND) == 0 &&
        g_desc_pool_freed && g_rx_pool_freed && g_tx_pool_freed &&
        g_unmap_count == 1 && g_rm_destroy_count == 0);

    SetupDevice();
    PutMmio32(MT7922_WFDMA0_GLO_CFG, 0UL);
    PutMmio32(MT7922_TOP_LPCR_WIN_OFFSET, 0UL);
    g_iommu_activate_on_probe = 2UL; /* enable only at the final bus-master boundary */
    InitPacket(&packet, MT7922_IOCTL_COMMAND_DMA_INITIALIZE);
    CallIoctl(&packet, &requestStatus);
    failures += Check("DMA rechecks AMD-Vi immediately before Bus Master and aborts if it became active",
        packet.ulStatus == MT7922_IOCTL_STATUS_DMA_IOMMU_UNSAFE &&
        packet.ulDmaIommuState == MT7922_DMA_IOMMU_STATE_ACTIVE &&
        g_busmaster_enable_attempts == 0 &&
        (Get16(PCI_COMMAND) & PCI_COMMAND_MASTER) == 0);

    SetupDevice();
    g_mt7922_test_fail_lpctl_set = 1;
    PutMmio32(MT7922_WFDMA0_GLO_CFG, 0UL);
    PutMmio32(MT7922_TOP_LPCR_WIN_OFFSET, 0UL);
    InitPacket(&packet, MT7922_IOCTL_COMMAND_DMA_INITIALIZE);
    CallIoctl(&packet, &requestStatus);
    failures += Check("DMA initialize fails closed when PCIe firmware-own LPCTL sync never arrives",
        packet.ulStatus == MT7922_IOCTL_STATUS_PCIE_LPCTL_OWNERSHIP_FAIL &&
        packet.ulStage == MT7922_DMA_STAGE_PCIE_LPCTL_FW_OWN &&
        packet.ulPcieLpctlSetPollCount > 0UL &&
        g_busmaster_enable_attempts == 0 &&
        (Get16(PCI_COMMAND) & PCI_COMMAND_MASTER) == 0);

    SetupDevice();
    g_mt7922_test_fail_lpctl_clear = 1;
    PutMmio32(MT7922_WFDMA0_GLO_CFG, 0UL);
    PutMmio32(MT7922_TOP_LPCR_WIN_OFFSET, 0UL);
    InitPacket(&packet, MT7922_IOCTL_COMMAND_DMA_INITIALIZE);
    CallIoctl(&packet, &requestStatus);
    failures += Check("DMA initialize fails closed when PCIe driver-own LPCTL sync never clears",
        packet.ulStatus == MT7922_IOCTL_STATUS_PCIE_LPCTL_OWNERSHIP_FAIL &&
        packet.ulStage == MT7922_DMA_STAGE_PCIE_LPCTL_DRV_OWN &&
        packet.ulPcieLpctlAfterSetOwn == MT7922_PCIE_LPCR_HOST_OWN_SYNC &&
        (packet.ulPcieLpctlAfterClrOwn & MT7922_PCIE_LPCR_HOST_OWN_SYNC) != 0UL &&
        g_busmaster_enable_attempts == 0 &&
        (Get16(PCI_COMMAND) & PCI_COMMAND_MASTER) == 0);

    SetupDevice();
    PutMmio32(MT7922_HIF_REMAP_BASE_L1 + 0x0200UL,
              MT7922_HW_CHIPID_MT7920_COMPAT);
    PutMmio32(MT7922_HIF_REMAP_BASE_L1 + 0x0020UL,
              MT7922_HW_BOUND_MT7920_BIT);
    PutMmio32(MT7922_WFDMA0_GLO_CFG, 0UL);
    PutMmio32(MT7922_TOP_LPCR_WIN_OFFSET, 0UL);
    InitPacket(&packet, MT7922_IOCTL_COMMAND_DMA_INITIALIZE);
    CallIoctl(&packet, &requestStatus);
    failures += Check("Linux ASIC compatibility rule maps 0x7961 plus HW_BOUND[7] to 0x7920",
        packet.ulStatus == MT7922_IOCTL_STATUS_OK &&
        packet.ulDmaState == MT7922_DMA_STATE_RUNNING &&
        packet.ulHwChipId == MT7922_HW_CHIPID_MT7920 &&
        packet.ulHwBound == MT7922_HW_BOUND_MT7920_BIT &&
        packet.ulHwIdentityValidMask == 0x0FUL &&
        GetMmio32(MT7922_HIF_REMAP_L1) == 0x12340056UL);
    InitPacket(&packet, MT7922_IOCTL_COMMAND_DMA_STOP);
    CallIoctl(&packet, &requestStatus);
    failures += Check("ASIC compatibility test stops WFDMA and restores all resources",
        packet.ulStatus == MT7922_IOCTL_STATUS_OK &&
        packet.ulDmaState == MT7922_DMA_STATE_STOPPED &&
        packet.ulDmaRingMask == 0UL);

    SetupDevice();
    PutMmio32(MT7922_WFDMA0_GLO_CFG, 0UL);
    PutMmio32(MT7922_TOP_LPCR_WIN_OFFSET, 0UL);
    InitPacket(&packet, MT7922_IOCTL_COMMAND_DMA_INITIALIZE);
    CallIoctl(&packet, &requestStatus);
    failures += Check("DMA initialize succeeds in the host MMIO model with AMD-Vi disabled",
        packet.ulStatus == MT7922_IOCTL_STATUS_OK &&
        packet.ulDmaState == MT7922_DMA_STATE_RUNNING &&
        packet.ulDmaRingMask == MT7922_DMA_RING_MASK_ALL);
    failures += Check("Linux ASIC identification reads CHIPID then REV and restores L1 selector",
        packet.ulHwChipId == 0x7922UL && packet.ulHwRevision == 3UL &&
        packet.ulHwBound == 0UL && packet.ulHwIdentityValidMask == 0x0BUL &&
        GetMmio32(MT7922_HIF_REMAP_L1) == 0x12340056UL);
    InitPacket(&packet, MT7922_IOCTL_COMMAND_DMA_STOP);
    CallIoctl(&packet, &requestStatus);
    failures += Check("baseline DMA device is quiesced before isolated LPCTL retry tests",
        packet.ulStatus == MT7922_IOCTL_STATUS_OK &&
        packet.ulDmaState == MT7922_DMA_STATE_STOPPED);

    SetupDevice();
    g_mt7922_test_lpctl_set_fail_attempts = 1;
    PutMmio32(MT7922_WFDMA0_GLO_CFG, 0UL);
    PutMmio32(MT7922_TOP_LPCR_WIN_OFFSET, 0UL);
    InitPacket(&packet, MT7922_IOCTL_COMMAND_DMA_INITIALIZE);
    CallIoctl(&packet, &requestStatus);
    failures += Check("PCIe LPCTL firmware-own retries once after a missing first acknowledgement",
        packet.ulStatus == MT7922_IOCTL_STATUS_OK &&
        packet.ulPcieLpctlSetPollCount > 1UL &&
        packet.ulPcieLpctlAfterSetOwn == MT7922_PCIE_LPCR_HOST_OWN_SYNC);
    InitPacket(&packet, MT7922_IOCTL_COMMAND_DMA_STOP);
    CallIoctl(&packet, &requestStatus);
    failures += Check("firmware-own retry test stops DMA cleanly",
        packet.ulStatus == MT7922_IOCTL_STATUS_OK);

    SetupDevice();
    g_mt7922_test_lpctl_clear_fail_attempts = 1;
    PutMmio32(MT7922_WFDMA0_GLO_CFG, 0UL);
    PutMmio32(MT7922_TOP_LPCR_WIN_OFFSET, 0UL);
    InitPacket(&packet, MT7922_IOCTL_COMMAND_DMA_INITIALIZE);
    CallIoctl(&packet, &requestStatus);
    failures += Check("PCIe LPCTL driver-own retries once after a stale OWN_SYNC acknowledgement",
        packet.ulStatus == MT7922_IOCTL_STATUS_OK &&
        packet.ulPcieLpctlClrPollCount > 1UL &&
        packet.ulPcieLpctlAfterClrOwn == 0UL);
    InitPacket(&packet, MT7922_IOCTL_COMMAND_DMA_STOP);
    CallIoctl(&packet, &requestStatus);
    failures += Check("driver-own retry test stops DMA cleanly",
        packet.ulStatus == MT7922_IOCTL_STATUS_OK);

    SetupDevice();
    PutMmio32(MT7922_WFDMA0_GLO_CFG, 0UL);
    PutMmio32(MT7922_TOP_LPCR_WIN_OFFSET, 0UL);
    InitPacket(&packet, MT7922_IOCTL_COMMAND_DMA_INITIALIZE);
    CallIoctl(&packet, &requestStatus);
    failures += Check("fresh DMA state restored after isolated LPCTL retry tests",
        packet.ulStatus == MT7922_IOCTL_STATUS_OK &&
        packet.ulDmaState == MT7922_DMA_STATE_RUNNING);

    failures += Check("PCIe LPCTL performs firmware-own then driver-own handshake on direct BAR0 map",
        packet.ulPcieLpctlOffset == MT7922_CONN_ON_LPCTL &&
        packet.ulPcieLpctlSetPollCount == 1UL &&
        packet.ulPcieLpctlClrPollCount == 1UL &&
        (packet.ulPcieLpctlValidMask & 0x0FUL) == 0x0FUL &&
        packet.ulPcieLpctlAfterSetOwn == MT7922_PCIE_LPCR_HOST_OWN_SYNC &&
        packet.ulPcieLpctlAfterClrOwn == 0UL &&
        packet.ulPcieLpctlAfter == 0UL &&
        g_timer_tick_call_count >= 3UL);
    failures += Check("PCIe LPCTL handshake is complete while TOP_LPCR is still deferred",
        packet.ulPcieLpctlOffset == MT7922_CONN_ON_LPCTL &&
        packet.ulPcieLpctlOffset != MT7922_TOP_LPCR_WIN_OFFSET &&
        GetMmio32(MT7922_HIF_REMAP_L1) == 0x12340056UL &&
        GetMmio32(MT7922_TOP_LPCR_WIN_OFFSET) == 0UL);
    failures += Check("DMA init enables PCI memory+bus master only after setup",
        Get16(PCI_COMMAND) == (PCI_COMMAND_MEMORY | PCI_COMMAND_MASTER) &&
        (GetMmio32(MT7922_WFDMA0_GLO_CFG) & MT7922_WFDMA0_PCI_DMA_ENABLE_MASK) ==
        MT7922_WFDMA0_PCI_DMA_ENABLE_MASK);
    failures += Check("DMA init snapshot records MT7922 PCI Command 0x0006 on BDF 03:00.0",
        packet.ulBdf == 0x00000300UL && packet.ulPciCommand == 0UL &&
        packet.ulDmaPciCommandAfter ==
            (PCI_COMMAND_MEMORY | PCI_COMMAND_MASTER));
    failures += Check("WFDMA logic and DMASHDL reset bits are pulsed before ring start",
        (GetMmio32(MT7922_WFDMA0_RST) & MT7922_WFDMA0_RST_DMA_PREP_MASK) ==
        MT7922_WFDMA0_RST_DMA_PREP_MASK);
    failures += Check("DMASHDL TX scheduler is disabled and direct BAR0 bypass is set",
        (GetMmio32(MT7922_WFDMA0_GLO_CFG_EXT0) &
         MT7922_WFDMA0_CSR_TX_DMASHDL_ENABLE) == 0UL &&
        GetMmio32(MT7922_DMASHDL_SW_CONTROL_BAR0) ==
            (0x0000000FUL | MT7922_DMASHDL_DMASHDL_BYPASS));
    failures += Check("DMASHDL bypass uses PCI fixed-map without changing L1 selector",
        GetMmio32(MT7922_HIF_REMAP_L1) == 0x12340056UL &&
        GetMmio32(MT7922_HIF_REMAP_BASE_L1 + 0x6004UL) == 0UL);
    failures += Check("PCIe L0s remains unchanged during ring initialization",
        GetMmio32(0x00010194UL) == 0x00000005UL);
    failures += Check("all six WFDMA ring bases and sizes are programmed",
        GetMmio32(MT7922_TX_BAND0_RING_BASE) == 0x20000000UL &&
        GetMmio32(MT7922_TX_BAND0_RING_BASE + 4UL) == 2048UL &&
        GetMmio32(MT7922_TX_FWDL_RING_BASE) == 0x20008000UL &&
        GetMmio32(MT7922_TX_MCU_WM_RING_BASE) == 0x20008800UL &&
        GetMmio32(MT7922_RX_EVENT0_RING_BASE) == 0x20009800UL &&
        GetMmio32(MT7922_RX_MCU_WA_RING_BASE) == 0x20009880UL &&
        GetMmio32(MT7922_RX_DATA0_RING_BASE) == 0x2000B880UL);
    failures += Check("all 14 MT792x RX/TX prefetch assignments match Linux reference",
        GetMmio32(MT7922_RX_RING0_EXT_CTRL) == 0x00000004UL &&
        GetMmio32(MT7922_RX_RING2_EXT_CTRL) == 0x00400004UL &&
        GetMmio32(MT7922_RX_RING3_EXT_CTRL) == 0x00800004UL &&
        GetMmio32(MT7922_RX_RING4_EXT_CTRL) == 0x00C00004UL &&
        GetMmio32(MT7922_RX_RING5_EXT_CTRL) == 0x01000004UL &&
        GetMmio32(MT7922_TX_RING0_EXT_CTRL) == 0x01400004UL &&
        GetMmio32(MT7922_TX_RING1_EXT_CTRL) == 0x01800004UL &&
        GetMmio32(MT7922_TX_RING2_EXT_CTRL) == 0x01C00004UL &&
        GetMmio32(MT7922_TX_RING3_EXT_CTRL) == 0x02000004UL &&
        GetMmio32(MT7922_TX_RING4_EXT_CTRL) == 0x02400004UL &&
        GetMmio32(MT7922_TX_RING5_EXT_CTRL) == 0x02800004UL &&
        GetMmio32(MT7922_TX_RING6_EXT_CTRL) == 0x02C00004UL &&
        GetMmio32(MT7922_TX_RING16_EXT_CTRL) == 0x03400004UL &&
        GetMmio32(MT7922_TX_RING17_EXT_CTRL) == 0x03800004UL);
    failures += Check("all eight event RX buffers use Linux mt76 RX descriptor format (SD_LEN0 only)",
        ((ULONG *)g_desc_pool)[(0x09800UL / 4UL) + 1UL] ==
        (2048UL << 16));
    failures += Check("RX DMA index remains at zero and CPU index posts n-1",
        GetMmio32(MT7922_RX_EVENT0_RING_BASE + 8UL) == 7UL &&
        GetMmio32(MT7922_RX_EVENT0_RING_BASE + 12UL) == 0UL &&
        GetMmio32(MT7922_RX_DATA0_RING_BASE + 8UL) == 1535UL);
    failures += Check("MT7922 WFDMA NEED_REINIT latch is set via PCI fixed map",
        (GetMmio32(MT7922_WFDMA_DUMMY_CR) & MT7922_WFDMA_NEED_REINIT) != 0UL);
    failures += Check("TOP driver ownership is deferred until firmware start",
        packet.ulL1RemapRestoreStatus == 0UL &&
        GetMmio32(MT7922_TOP_LPCR_WIN_OFFSET) == 0UL &&
        GetMmio32(MT7922_HIF_REMAP_L1) == 0x12340056UL);
    failures += Check("Connac2 WFSYS reset completed and reset bit is released",
        (GetMmio32(MT7922_HIF_REMAP_BASE_L1 + 0x0140UL) & 0x11UL) == 0x11UL);
    failures += Check("WFSYS L1 remap selector is restored after reset",
        GetMmio32(MT7922_HIF_REMAP_L1) == 0x12340056UL);
    failures += Check("DMA init retains descriptor, RX and TX pools plus BAR map",
        g_desc_pool_allocated && g_rx_pool_allocated && g_tx_pool_allocated &&
        !g_desc_pool_freed && !g_rx_pool_freed && !g_tx_pool_freed && g_unmap_count == 0);
    {
        MT7922_FW_IOCTL_PACKET fwPacket;
        MT7922_FW_U32 k;
        memset(&fwPacket, 0, sizeof(fwPacket));
        fwPacket.ulMagic = MT7922_FW_IOCTL_MAGIC;
        fwPacket.ulVersion = MT7922_FW_IOCTL_VERSION;
        fwPacket.ulOperation = MT7922_FW_IOCTL_OP_SEND_MCU;
        fwPacket.ulFwCommand = MT7922_FW_CMD_TARGET_ADDRESS_LENGTH;
        fwPacket.ulPayloadLength = 12UL;
        for (k = 0; k < 12UL; ++k) fwPacket.payload[k] = (UCHAR)(0xA0U + k);
        CallFirmwareIoctl(&fwPacket, &requestStatus);
        failures += Check("MCU-WM q17 command IOCTL receives a matched polled RX event",
            requestStatus == RPDONE && fwPacket.ulStatus == MT7922_FW_IOCTL_STATUS_OK &&
            fwPacket.ulQueue == 17UL && fwPacket.ulSequence == 1UL &&
            fwPacket.ulResponseCode == 0UL);

        failures += Check("first MCU command follows Linux ownership poll even when DRV_OWN is not latched",
            (fwPacket.ulTxOwnershipValidMask & 0x08UL) != 0UL &&
            fwPacket.ulTxOwnershipRemapRestoreStatus == 1UL &&
            (fwPacket.ulTxOwnershipLpcr & MT7922_TOP_LPCR_HOST_FW_OWN) == 0UL &&
            (fwPacket.ulTxOwnershipLpcr & MT7922_TOP_LPCR_HOST_DRV_OWN) == 0UL &&
            GetMmio32(MT7922_TOP_LPCR_WIN_OFFSET) == 0UL &&
            GetMmio32(0x00010194UL) == 0x00000105UL &&
            GetMmio32(MT7922_HIF_REMAP_L1) == 0x12340056UL);
        failures += Check("mt76 q17 TX submits, advances DMA_IDX and reclaims descriptor",
            fwPacket.ulTxDescriptorControl ==
                ((76UL << 16) | MT7922_DMA_DESC_LAST_SEC0 | MT7922_DMA_DESC_DMA_DONE) &&
            fwPacket.ulTxCpuIndex == 1UL &&
            fwPacket.ulTxCpuIndexBefore == 0UL &&
            fwPacket.ulTxRingRegisterBase == MT7922_TX_MCU_WM_RING_BASE &&
            fwPacket.ulTxRingSize == 256UL &&
            fwPacket.ulTxRingDescriptorBase != 0UL &&
            fwPacket.ulTxDescriptorBusAddress == fwPacket.ulTxRingDescriptorBase &&
            fwPacket.ulTxDmaIndexBefore == 0UL &&
            fwPacket.ulTxDmaIndexAfter == 1UL &&
            fwPacket.ulTxQueueHead == 1UL && fwPacket.ulTxQueueTail == 1UL &&
            fwPacket.ulTxQueueQueued == 0UL &&
            (fwPacket.ulTxGlobalConfig & MT7922_WFDMA0_PCI_DMA_ENABLE_MASK) ==
                MT7922_WFDMA0_PCI_DMA_ENABLE_MASK &&
            fwPacket.ulTxPrefetchControl == 0x03800004UL &&
            (fwPacket.ulWfdmaReset & MT7922_WFDMA0_RST_DMA_PREP_MASK) ==
                MT7922_WFDMA0_RST_DMA_PREP_MASK &&
            (fwPacket.ulWfdmaGloCfgExt0 & MT7922_WFDMA0_CSR_TX_DMASHDL_ENABLE) == 0UL &&
            (fwPacket.ulDmashdlSwControl & MT7922_DMASHDL_DMASHDL_BYPASS) != 0UL);
        failures += Check("R0.5.1 captures descriptor words and CPU/bus address provenance",
            fwPacket.ulTxDescriptorCpuLinear != 0UL &&
            fwPacket.ulTxBufferCpuLinear != 0UL &&
            fwPacket.ulTxBufferBusAddress != 0UL &&
            fwPacket.ulTxDescriptorWord0 == fwPacket.ulTxBufferBusAddress &&
            fwPacket.ulTxDescriptorWord1 == fwPacket.ulTxDescriptorControl &&
            fwPacket.ulTxDescriptorWord2 == 0UL &&
            fwPacket.ulTxDescriptorWord3 == 0UL);
        failures += Check("R0.5.1 captures q17 ring readbacks and post-doorbell DMA_IDX",
            fwPacket.ulTxRingDescriptorBaseReadback == fwPacket.ulTxRingDescriptorBase &&
            fwPacket.ulTxRingSizeReadback == fwPacket.ulTxRingSize &&
            fwPacket.ulTxDmaIndexAfterDoorbell == 0UL);
        failures += Check("R0.5.1 captures read-only WFDMA and MCU status registers",
            fwPacket.ulWfdmaBusyEnable == 0x00000007UL &&
            fwPacket.ulWfdmaHostIntStatus == 0x00000005UL &&
            fwPacket.ulWfdmaResetAfter == 0x00000030UL &&
            fwPacket.ulMcuCommandState == 0x00000038UL &&
            fwPacket.ulMcuInterruptEvent == 0x00000008UL &&
            fwPacket.ulTxPrefetchControlAfter == 0x03800004UL);
        failures += Check("MCU command frame has Connac2 TXD and command payload",
            ((ULONG *)(g_tx_pool + MT7922_DMA_TX_Q16_DESC_COUNT *
                       MT7922_DMA_TX_BUFFER_BYTES))[0] ==
                (76UL | (2UL << 23) | (0x20UL << 25)) &&
            ((ULONG *)(g_tx_pool + MT7922_DMA_TX_Q16_DESC_COUNT *
                       MT7922_DMA_TX_BUFFER_BYTES))[1] == 0x80010000UL &&
            ((UCHAR *)(g_tx_pool + MT7922_DMA_TX_Q16_DESC_COUNT *
                       MT7922_DMA_TX_BUFFER_BYTES))[36] == 0x01 &&
            ((UCHAR *)(g_tx_pool + MT7922_DMA_TX_Q16_DESC_COUNT *
                       MT7922_DMA_TX_BUFFER_BYTES))[39] == 1U &&
            ((UCHAR *)(g_tx_pool + MT7922_DMA_TX_Q16_DESC_COUNT *
                       MT7922_DMA_TX_BUFFER_BYTES))[64] == 0xA0U);
        memset(&fwPacket, 0, sizeof(fwPacket));
        fwPacket.ulMagic = MT7922_FW_IOCTL_MAGIC;
        fwPacket.ulVersion = MT7922_FW_IOCTL_VERSION;
        fwPacket.ulOperation = MT7922_FW_IOCTL_OP_SEND_MCU;
        fwPacket.ulFwCommand = MT7922_FW_CMD_PATCH_SEMAPHORE;
        fwPacket.ulPayloadLength = 4UL;
        fwPacket.payload[0] = 1U;
        CallFirmwareIoctl(&fwPacket, &requestStatus);
        failures += Check("PATCH_SEM_GET is acknowledged as not-yet-downloaded",
            requestStatus == RPDONE && fwPacket.ulStatus == MT7922_FW_IOCTL_STATUS_OK &&
            fwPacket.ulResponseCode == 2UL);
        memset(&fwPacket, 0, sizeof(fwPacket));
        fwPacket.ulMagic = MT7922_FW_IOCTL_MAGIC;
        fwPacket.ulVersion = MT7922_FW_IOCTL_VERSION;
        fwPacket.ulOperation = MT7922_FW_IOCTL_OP_SEND_MCU;
        fwPacket.ulFwCommand = MT7922_FW_CMD_PATCH_SEMAPHORE;
        fwPacket.ulPayloadLength = 4UL;
        CallFirmwareIoctl(&fwPacket, &requestStatus);
        failures += Check("PATCH_SEM_RELEASE uses op zero and expects release-success code",
            requestStatus == RPDONE && fwPacket.ulStatus == MT7922_FW_IOCTL_STATUS_OK &&
            fwPacket.ulResponseCode == 3UL);
        memset(&fwPacket, 0, sizeof(fwPacket));
        fwPacket.ulMagic = MT7922_FW_IOCTL_MAGIC;
        fwPacket.ulVersion = MT7922_FW_IOCTL_VERSION;
        fwPacket.ulOperation = MT7922_FW_IOCTL_OP_SEND_SCATTER;
        fwPacket.ulPayloadLength = 64UL;
        for (k = 0; k < 64UL; ++k) fwPacket.payload[k] = (UCHAR)(0x5A ^ k);
        CallFirmwareIoctl(&fwPacket, &requestStatus);
        failures += Check("FW_SCATTER uses raw FWDL q16 bytes without MCU TXD",
            requestStatus == RPDONE && fwPacket.ulStatus == MT7922_FW_IOCTL_STATUS_OK &&
            fwPacket.ulQueue == 16UL &&
            memcmp(g_tx_pool, fwPacket.payload, 64UL) == 0);
        failures += Check("FWDL q16 TX descriptor completion and prefetch diagnostics are valid",
            fwPacket.ulTxDescriptorControl ==
                ((64UL << 16) | MT7922_DMA_DESC_LAST_SEC0 | MT7922_DMA_DESC_DMA_DONE) &&
            fwPacket.ulTxCpuIndex == 1UL &&
            fwPacket.ulTxCpuIndexBefore == 0UL &&
            fwPacket.ulTxRingRegisterBase == MT7922_TX_FWDL_RING_BASE &&
            fwPacket.ulTxRingSize == 128UL &&
            fwPacket.ulTxRingDescriptorBase != 0UL &&
            fwPacket.ulTxDescriptorBusAddress == fwPacket.ulTxRingDescriptorBase &&
            fwPacket.ulTxDmaIndexBefore == 0UL &&
            fwPacket.ulTxDmaIndexAfter == 1UL &&
            fwPacket.ulTxQueueHead == 1UL && fwPacket.ulTxQueueTail == 1UL &&
            fwPacket.ulTxQueueQueued == 0UL &&
            fwPacket.ulTxPrefetchControl == 0x03400004UL);
        PutMmio32(0x000E00F0UL, 0x00000003UL); /* MT_CONN_ON_MISC N9_READY bits */
        memset(&fwPacket, 0, sizeof(fwPacket));
        fwPacket.ulMagic = MT7922_FW_IOCTL_MAGIC;
        fwPacket.ulVersion = MT7922_FW_IOCTL_VERSION;
        fwPacket.ulOperation = MT7922_FW_IOCTL_OP_QUERY_READY;
        CallFirmwareIoctl(&fwPacket, &requestStatus);
        failures += Check("firmware-ready query reports loaded firmware and raw register",
            requestStatus == RPDONE && fwPacket.ulStatus == MT7922_FW_IOCTL_STATUS_OK &&
            fwPacket.ulResult == 1UL && fwPacket.ulResponseCode == 3UL);
        memset(&fwPacket, 0, sizeof(fwPacket));
        fwPacket.ulMagic = MT7922_FW_IOCTL_MAGIC;
        fwPacket.ulVersion = MT7922_FW_IOCTL_VERSION;
        fwPacket.ulOperation = MT7922_FW_IOCTL_OP_WAIT_READY;
        fwPacket.ulTimeoutMs = 5UL;
        CallFirmwareIoctl(&fwPacket, &requestStatus);
        failures += Check("firmware-ready polling accepts both N9_READY bits",
            requestStatus == RPDONE && fwPacket.ulStatus == MT7922_FW_IOCTL_STATUS_OK);

        /* A missing DMA_IDX advance remains a hard timeout; queue ownership
           is retained and no forced reclaim occurs. */
        g_mt7922_test_suppress_tx_done = 1;
        memset(&fwPacket, 0, sizeof(fwPacket));
        fwPacket.ulMagic = MT7922_FW_IOCTL_MAGIC;
        fwPacket.ulVersion = MT7922_FW_IOCTL_VERSION;
        fwPacket.ulOperation = MT7922_FW_IOCTL_OP_SEND_MCU;
        fwPacket.ulFwCommand = MT7922_FW_CMD_PATCH_SEMAPHORE;
        fwPacket.ulPayloadLength = 4UL;
        fwPacket.payload[0] = 1U;
        CallFirmwareIoctl(&fwPacket, &requestStatus);
        g_mt7922_test_suppress_tx_done = 0;
        failures += Check("missing DMA_IDX advance retains TX_TIMEOUT and queued ownership",
            requestStatus != RPDONE &&
            fwPacket.ulStatus == MT7922_FW_IOCTL_STATUS_TX_TIMEOUT &&
            fwPacket.ulResult == (MT7922_U32)(-33L) && fwPacket.ulQueue == 17UL &&
            fwPacket.ulTxDmaIndexBefore == 3UL && fwPacket.ulTxDmaIndexAfter == 3UL &&
            (fwPacket.ulTxDescriptorControl & MT7922_DMA_DESC_DMA_DONE) == 0UL &&
            fwPacket.ulTxCpuIndex == 4UL &&
            fwPacket.ulTxCpuIndexBefore == 3UL &&
            fwPacket.ulTxRingRegisterBase == MT7922_TX_MCU_WM_RING_BASE &&
            fwPacket.ulTxRingSize == 256UL &&
            fwPacket.ulTxDescriptorBusAddress ==
                fwPacket.ulTxRingDescriptorBase + (3UL * MT7922_DMA_DESC_BYTES) &&
            fwPacket.ulTxQueueHead == 4UL && fwPacket.ulTxQueueTail == 3UL &&
            fwPacket.ulTxQueueQueued == 1UL &&
            fwPacket.ulTxGraceStatus == 3UL &&
            fwPacket.ulTxGracePollIterations != 0UL &&
            fwPacket.ulTxFrameLength == 68UL &&
            Get16(PCI_COMMAND) == (PCI_COMMAND_MEMORY | PCI_COMMAND_MASTER));
        failures += Check("q17 timeout captures live endpoint PCI and matching upstream bridge status",
            fwPacket.ulTxPciValidMask == 0x03UL &&
            fwPacket.ulTxPciCommand == (PCI_COMMAND_MEMORY | PCI_COMMAND_MASTER) &&
            fwPacket.ulTxPciStatus == PCI_STATUS_CAP_LIST &&
            fwPacket.ulTxBridgeBdf == 0x0012UL &&
            fwPacket.ulTxBridgeBusNumbers == 0x00030300UL &&
            fwPacket.ulTxBridgeCommandStatus == 0x00100007UL &&
            fwPacket.ulTxBridgeSecondaryStatus == 0x2000UL &&
            (fwPacket.ulTxBridgeValidMask & 0x0FUL) == 0x0FUL);
        failures += Check("q17 timeout captures live ownership, remap restore and WFDMA fail-state registers",
            (fwPacket.ulTxOwnershipValidMask & 0x07UL) == 0x07UL &&
            fwPacket.ulTxOwnershipLpcr == 0x00000000UL &&
            fwPacket.ulTxOwnershipMisc == 0x00000005UL &&
            fwPacket.ulTxFirmwareState == 5UL &&
            fwPacket.ulTxOwnershipRemapRestoreStatus == 1UL &&
            fwPacket.ulTxWfdmaHifMisc == 0x00000001UL &&
            fwPacket.ulTxWfdmaGloCfgExt1 == 0x23456789UL &&
            fwPacket.ulTxPrefetchGlobal == 0x456789ABUL &&
            fwPacket.ulTxCpuIndexFinal == 4UL);
    }

    InitPacket(&packet, MT7922_IOCTL_COMMAND_DMA_STOP);
    CallIoctl(&packet, &requestStatus);
    failures += Check("DMA stop disables WFDMA and restores PCI Command",
        packet.ulStatus == MT7922_IOCTL_STATUS_OK &&
        packet.ulDmaState == MT7922_DMA_STATE_STOPPED &&
        Get16(PCI_COMMAND) == 0 &&
        (GetMmio32(MT7922_WFDMA0_GLO_CFG) & MT7922_WFDMA0_PCI_DMA_ENABLE_MASK) == 0);
    failures += Check("DMA stop restores the original PCIe L0s policy",
        GetMmio32(0x00010194UL) == 0x00000005UL);
    failures += Check("DMA stop clears six ring bases and releases resources",
        GetMmio32(MT7922_TX_BAND0_RING_BASE) == 0UL &&
        GetMmio32(MT7922_RX_DATA0_RING_BASE) == 0UL &&
        g_desc_pool_freed && g_rx_pool_freed && g_tx_pool_freed &&
        g_unmap_count == 1 && g_rm_destroy_count == 0);

    /* Run the delayed PATCH_FINISH response scenario on a clean DMA engine,
       after earlier TX assertions have consumed their original diagnostics. */
    SetupDevice();
    PutMmio32(MT7922_WFDMA0_GLO_CFG, 0UL);
    PutMmio32(MT7922_TOP_LPCR_WIN_OFFSET, 0UL);
    InitPacket(&packet, MT7922_IOCTL_COMMAND_DMA_INITIALIZE);
    CallIoctl(&packet, &requestStatus);
    failures += Check("fresh DMA setup for delayed PATCH_FINISH response test",
        packet.ulStatus == MT7922_IOCTL_STATUS_OK &&
        packet.ulDmaState == MT7922_DMA_STATE_RUNNING);
    {
        MT7922_FW_IOCTL_PACKET fwPacket;
        memset(&fwPacket, 0, sizeof(fwPacket));
        fwPacket.ulMagic = MT7922_FW_IOCTL_MAGIC;
        fwPacket.ulVersion = MT7922_FW_IOCTL_VERSION;
        fwPacket.ulOperation = MT7922_FW_IOCTL_OP_SEND_MCU;
        /* Linux mt76 uses DMA_IDX as the ownership boundary.  Suppress only
           descriptor DMA_DONE writeback while allowing the hardware index and
           matching MCU response to advance.  This isolated DMA session avoids
           shifting the earlier queue-index forensic assertions. */
        g_mt7922_test_suppress_tx_writeback = 1;
        fwPacket.ulFwCommand = MT7922_FW_CMD_PATCH_SEMAPHORE;
        fwPacket.ulPayloadLength = 4UL;
        fwPacket.payload[0] = 1U;
        CallFirmwareIoctl(&fwPacket, &requestStatus);
        g_mt7922_test_suppress_tx_writeback = 0;
        failures += Check("Linux mt76 DMA_IDX advance reclaims q17 even without descriptor DMA_DONE writeback",
            requestStatus == RPDONE && fwPacket.ulStatus == MT7922_FW_IOCTL_STATUS_OK &&
            fwPacket.ulTxDmaIndexAfter == fwPacket.ulTxQueueHead &&
            fwPacket.ulTxQueueQueued == 0UL && fwPacket.ulTxQueueTail == fwPacket.ulTxQueueHead &&
            fwPacket.ulTxDescriptorDmaDone == 0UL);
        memset(&fwPacket, 0, sizeof(fwPacket));
        fwPacket.ulMagic = MT7922_FW_IOCTL_MAGIC;
        fwPacket.ulVersion = MT7922_FW_IOCTL_VERSION;
        fwPacket.ulOperation = MT7922_FW_IOCTL_OP_SEND_MCU;
        fwPacket.ulFwCommand = MT7922_FW_CMD_PATCH_FINISH;
        fwPacket.ulPayloadLength = 4UL;
        g_mt7922_test_delay_patch_finish_rx = 1;
        g_mt7922_test_patch_finish_delay_polls = 3UL;
        g_timer_yields_before_callback = 10UL;
        CallFirmwareIoctl(&fwPacket, &requestStatus);
        g_mt7922_test_delay_patch_finish_rx = 0;
        g_mt7922_test_patch_finish_rx_pending = 0;
        g_timer_yields_before_callback = 0UL;
        failures += Check("PATCH_FINISH survives delayed RX event with cache-safe polling and Linux 3-second deadline",
            requestStatus == RPDONE && fwPacket.ulStatus == MT7922_FW_IOCTL_STATUS_OK &&
            fwPacket.ulResponseCode == 0UL &&
            fwPacket.ulRxWaitTimeoutTicks == 96UL &&
            fwPacket.ulRxWaitPollCount >= 3UL &&
            fwPacket.ulRxWaitLastSequence == fwPacket.ulSequence &&
            fwPacket.ulRxWaitLastLength == MT7922_CONNAC_MCU_RXD_BYTES &&
            g_timer_count == 96UL && g_timer_callback == 0);
    }
    InitPacket(&packet, MT7922_IOCTL_COMMAND_DMA_STOP);
    CallIoctl(&packet, &requestStatus);
    failures += Check("delayed PATCH_FINISH test releases DMA resources cleanly",
        packet.ulStatus == MT7922_IOCTL_STATUS_OK &&
        packet.ulDmaState == MT7922_DMA_STATE_STOPPED &&
        (Get16(PCI_COMMAND) & PCI_COMMAND_MASTER) == 0UL);

    /* End-to-end 5-GHz monitor path: first suppress the SNIFFER_ENABLE ACK,
       then stop/reinitialize without resetting the host test fixture, and
       finally capture a synthetic q5 data packet on channel 100. */
    SetupDevice();
    g_mt7922_test_sniffer_enable_seen = 0UL;
    g_mt7922_test_sniffer_config_seen = 0UL;
    g_mt7922_test_chip_config_seen = 0UL;
    g_mt7922_test_rx_filter_seen = 0UL;
    memset(g_mt7922_test_last_sniffer_enable, 0, sizeof(g_mt7922_test_last_sniffer_enable));
    memset(g_mt7922_test_last_sniffer_config, 0, sizeof(g_mt7922_test_last_sniffer_config));
    memset(g_mt7922_test_last_chip_config, 0, sizeof(g_mt7922_test_last_chip_config));
    memset(g_mt7922_test_first_rx_filter, 0, 68UL);
    memset(g_mt7922_test_last_rx_filter, 0, 68UL);
    PutMmio32(MT7922_WFDMA0_GLO_CFG, 0UL);
    PutMmio32(MT7922_TOP_LPCR_WIN_OFFSET, 0UL);
    InitPacket(&packet, MT7922_IOCTL_COMMAND_DMA_INITIALIZE);
    CallIoctl(&packet, &requestStatus);
    failures += Check("fresh DMA setup for 5-GHz SNIFFER and warmstart regression",
        packet.ulStatus == MT7922_IOCTL_STATUS_OK &&
        packet.ulDmaState == MT7922_DMA_STATE_RUNNING);
    {
        MT7922_FW_IOCTL_PACKET fwPacket;
        memset(&fwPacket, 0, sizeof(fwPacket));
        fwPacket.ulMagic = MT7922_FW_IOCTL_MAGIC;
        fwPacket.ulVersion = MT7922_FW_IOCTL_VERSION;
        fwPacket.ulOperation = MT7922_FW_IOCTL_OP_RX_PROBE;
        fwPacket.ulFwCommand = 100UL;
        fwPacket.ulTimeoutMs = 1000UL;
        g_mt7922_test_suppress_sniffer_rx = 1;
        CallFirmwareIoctl(&fwPacket, &requestStatus);
        failures += Check("5-GHz channel-100 probe reaches SNIFFER_ENABLE and records a bounded MCU timeout",
            requestStatus != RPDONE &&
            fwPacket.ulStatus == MT7922_FW_IOCTL_STATUS_RX_TIMEOUT &&
            fwPacket.ulRxProbeStage == MT7922_RX_PROBE_STAGE_SNIFFER_ENABLE &&
            fwPacket.ulRxProbeLastCommand == MT7922_FW_CMD_SNIFFER_ENABLE &&
            fwPacket.ulRxProbeMcuWaitTimeoutReason == MT7922_RX_PROBE_TIMEOUT_TIMER_EXPIRED);
    }
    InitPacket(&packet, MT7922_IOCTL_COMMAND_DMA_STOP);
    CallIoctl(&packet, &requestStatus);
    failures += Check("failed 5-GHz SNIFFER probe quiesces WFDMA before warmstart",
        packet.ulStatus == MT7922_IOCTL_STATUS_OK &&
        packet.ulDmaState == MT7922_DMA_STATE_STOPPED &&
        Get16(PCI_COMMAND) == 0);
    g_mt7922_test_suppress_sniffer_rx = 0;
    PutMmio32(MT7922_WFDMA0_GLO_CFG, 0UL);
    PutMmio32(MT7922_TOP_LPCR_WIN_OFFSET, 0UL);
    InitPacket(&packet, MT7922_IOCTL_COMMAND_DMA_INITIALIZE);
    CallIoctl(&packet, &requestStatus);
    failures += Check("DMA reinitializes after an aborted 5-GHz sniffer probe without resetting the host fixture",
        packet.ulStatus == MT7922_IOCTL_STATUS_OK &&
        packet.ulDmaState == MT7922_DMA_STATE_RUNNING);
    /* Ignore request captures from the deliberately aborted probe. */
    g_mt7922_test_sniffer_enable_seen = 0UL;
    g_mt7922_test_sniffer_config_seen = 0UL;
    g_mt7922_test_chip_config_seen = 0UL;
    g_mt7922_test_rx_filter_seen = 0UL;
    memset(g_mt7922_test_last_sniffer_enable, 0, sizeof(g_mt7922_test_last_sniffer_enable));
    memset(g_mt7922_test_last_sniffer_config, 0, sizeof(g_mt7922_test_last_sniffer_config));
    memset(g_mt7922_test_last_chip_config, 0, sizeof(g_mt7922_test_last_chip_config));
    memset(g_mt7922_test_first_rx_filter, 0, 68UL);
    memset(g_mt7922_test_last_rx_filter, 0, 68UL);
    {
        MT7922_FW_IOCTL_PACKET fwPacket;
        memset(&fwPacket, 0, sizeof(fwPacket));
        fwPacket.ulMagic = MT7922_FW_IOCTL_MAGIC;
        fwPacket.ulVersion = MT7922_FW_IOCTL_VERSION;
        fwPacket.ulOperation = MT7922_FW_IOCTL_OP_RX_PROBE;
        fwPacket.ulFwCommand = 100UL;
        fwPacket.ulTimeoutMs = 1000UL;
        g_mt7922_test_rx_data_pending = 1;
        g_mt7922_test_rx_data_length = 96UL;
        CallFirmwareIoctl(&fwPacket, &requestStatus);
        failures += Check("Linux-aligned 5-GHz channel-100 path reaches q5 and captures synthetic RX data after warmstart",
            requestStatus == RPDONE &&
            fwPacket.ulStatus == MT7922_FW_IOCTL_STATUS_OK &&
            fwPacket.ulRxProbeStage == MT7922_RX_PROBE_STAGE_COMPLETE &&
            fwPacket.ulPayloadLength == 96UL &&
            fwPacket.payload[0] == 0xA0U &&
            fwPacket.payload[95] == (UCHAR)(0xA0U + (95U & 0x1FU)) &&
            fwPacket.ulRxProbeDmaDoneCount == 1UL);
    }
    failures += Check("R0.9.1.4 CHIP_CONFIG uses Linux mt76_connac_config: header 0, data_size 0, KeepFullPwr 1 at offset 8",
        g_mt7922_test_chip_config_seen == 1UL &&
        g_mt7922_test_last_chip_config[0] == 0U &&
        g_mt7922_test_last_chip_config[1] == 0U &&
        g_mt7922_test_last_chip_config[2] == 0U &&
        g_mt7922_test_last_chip_config[3] == 0U &&
        g_mt7922_test_last_chip_config[4] == 0U &&
        g_mt7922_test_last_chip_config[5] == 0U &&
        memcmp(g_mt7922_test_last_chip_config + 8U, "KeepFullPwr 1",
               sizeof("KeepFullPwr 1")) == 0);
    failures += Check("SNIFFER_ENABLE uses UNI TLV 0/8 with the primary PHY band index",
        g_mt7922_test_sniffer_enable_seen == 1UL &&
        g_mt7922_test_last_sniffer_enable[0] == 0U &&
        g_mt7922_test_last_sniffer_enable[4] == 0U &&
        g_mt7922_test_last_sniffer_enable[6] == 8U &&
        g_mt7922_test_last_sniffer_enable[8] == 1U);
    failures += Check("5-GHz SNIFFER_CONFIG carries ch_band=2 channel=100 and Linux drop_err=1",
        g_mt7922_test_sniffer_config_seen == 1UL &&
        g_mt7922_test_last_sniffer_config[4] == 1U &&
        g_mt7922_test_last_sniffer_config[6] == 16U &&
        g_mt7922_test_last_sniffer_config[10] == 2U &&
        g_mt7922_test_last_sniffer_config[12] == 100U &&
        g_mt7922_test_last_sniffer_config[14] == 100U &&
        g_mt7922_test_last_sniffer_config[16] == 1U);
    failures += Check("Linux monitor RX filter requests FCSFAIL/control/other-BSS and clears DROP_OTHER_BEACON",
        g_mt7922_test_rx_filter_seen == 2UL &&
        g_mt7922_test_first_rx_filter[4] == 1U &&
        g_mt7922_test_first_rx_filter[8] == 0x64U &&
        g_mt7922_test_first_rx_filter[11] == 0x80U &&
        g_mt7922_test_last_rx_filter[4] == 2U &&
        g_mt7922_test_last_rx_filter[13] == 0x08U &&
        g_mt7922_test_last_rx_filter[16] == 2U);
    InitPacket(&packet, MT7922_IOCTL_COMMAND_DMA_STOP);
    CallIoctl(&packet, &requestStatus);
    failures += Check("synthetic channel-100 RX capture stops DMA and releases resources",
        packet.ulStatus == MT7922_IOCTL_STATUS_OK &&
        packet.ulDmaState == MT7922_DMA_STATE_STOPPED &&
        Get16(PCI_COMMAND) == 0);

    /* Exercise the non-DFS 5-GHz channel 36 path after WFSYS warm recovery. */
    PutMmio32(MT7922_WFDMA0_GLO_CFG, 0UL);
    PutMmio32(MT7922_TOP_LPCR_WIN_OFFSET, 0UL);
    InitPacket(&packet, MT7922_IOCTL_COMMAND_DMA_INITIALIZE);
    CallIoctl(&packet, &requestStatus);
    failures += Check("WFSYS recovery permits immediate DMA reinitialization for channel 36",
        packet.ulStatus == MT7922_IOCTL_STATUS_OK &&
        packet.ulDmaState == MT7922_DMA_STATE_RUNNING);
    g_mt7922_test_sniffer_enable_seen = 0UL;
    g_mt7922_test_sniffer_config_seen = 0UL;
    g_mt7922_test_chip_config_seen = 0UL;
    g_mt7922_test_rx_filter_seen = 0UL;
    memset(g_mt7922_test_last_sniffer_enable, 0, sizeof(g_mt7922_test_last_sniffer_enable));
    memset(g_mt7922_test_last_sniffer_config, 0, sizeof(g_mt7922_test_last_sniffer_config));
    memset(g_mt7922_test_last_chip_config, 0, sizeof(g_mt7922_test_last_chip_config));
    memset(g_mt7922_test_first_rx_filter, 0, 68UL);
    memset(g_mt7922_test_last_rx_filter, 0, 68UL);
    {
        MT7922_FW_IOCTL_PACKET fwPacket;
        memset(&fwPacket, 0, sizeof(fwPacket));
        fwPacket.ulMagic = MT7922_FW_IOCTL_MAGIC;
        fwPacket.ulVersion = MT7922_FW_IOCTL_VERSION;
        fwPacket.ulOperation = MT7922_FW_IOCTL_OP_RX_PROBE;
        fwPacket.ulFwCommand = 36UL;
        fwPacket.ulTimeoutMs = 1000UL;
        g_mt7922_test_rx_data_pending = 1;
        g_mt7922_test_rx_data_length = 96UL;
        CallFirmwareIoctl(&fwPacket, &requestStatus);
        failures += Check("Linux-aligned non-DFS 5-GHz channel-36 path reaches q5 and captures synthetic RX data",
            requestStatus == RPDONE &&
            fwPacket.ulStatus == MT7922_FW_IOCTL_STATUS_OK &&
            fwPacket.ulRxProbeStage == MT7922_RX_PROBE_STAGE_COMPLETE &&
            fwPacket.ulPayloadLength == 96UL &&
            fwPacket.ulRxProbeDmaDoneCount == 1UL);
        failures += Check("channel-36 monitor configuration uses 5-GHz ch_band=2 with channel 36",
            g_mt7922_test_sniffer_config_seen == 1UL &&
            g_mt7922_test_last_sniffer_config[10] == 2U &&
            g_mt7922_test_last_sniffer_config[12] == 36U &&
            g_mt7922_test_last_sniffer_config[14] == 36U &&
            g_mt7922_test_last_sniffer_config[16] == 1U);
    }
    InitPacket(&packet, MT7922_IOCTL_COMMAND_DMA_STOP);
    CallIoctl(&packet, &requestStatus);
    failures += Check("channel-36 synthetic RX test cleanly stops WFDMA and resets WFSYS",
        packet.ulStatus == MT7922_IOCTL_STATUS_OK &&
        packet.ulDmaState == MT7922_DMA_STATE_STOPPED &&
        Get16(PCI_COMMAND) == 0);

    /* R0.9.1.2: Linux CNM channel-context lifecycle: SET_RX_PATH is a
       one-time start action; every channel sends SNIFFER_ENABLE+SNIFFER_CONFIG. */
    PutMmio32(MT7922_WFDMA0_GLO_CFG, 0UL);
    PutMmio32(MT7922_TOP_LPCR_WIN_OFFSET, 0UL);
    InitPacket(&packet, MT7922_IOCTL_COMMAND_DMA_INITIALIZE);
    CallIoctl(&packet, &requestStatus);
    failures += Check("fresh DMA initialization clears the monitor-session state",
        packet.ulStatus == MT7922_IOCTL_STATUS_OK &&
        packet.ulDmaState == MT7922_DMA_STATE_RUNNING);
    g_mt7922_test_mac_enable_seen = 0UL;
    g_mt7922_test_set_rx_path_seen = 0UL;
    g_mt7922_test_channel_switch_seen = 0UL;
    g_mt7922_test_sniffer_enable_seen = 0UL;
    g_mt7922_test_sniffer_config_seen = 0UL;
    g_mt7922_test_chip_config_seen = 0UL;
    g_mt7922_test_rx_filter_seen = 0UL;
    g_mt7922_test_rx_data_pending = 0;
    {
        MT7922_FW_IOCTL_PACKET fwPacket;
        memset(&fwPacket, 0, sizeof(fwPacket));
        fwPacket.ulMagic = MT7922_FW_IOCTL_MAGIC;
        fwPacket.ulVersion = MT7922_FW_IOCTL_VERSION;
        fwPacket.ulOperation = MT7922_FW_IOCTL_OP_RX_BEACON_SCAN;
        fwPacket.ulFwCommand = 1UL;
        fwPacket.ulTimeoutMs = 1000UL;
        CallFirmwareIoctl(&fwPacket, &requestStatus);
        failures += Check("R0.9.1.2 first beacon-scan channel: Linux CNM monitor setup once, no CHANNEL_SWITCH",
            fwPacket.ulStatus == MT7922_FW_IOCTL_STATUS_RX_TIMEOUT &&
            fwPacket.ulRxProbeStage == MT7922_RX_PROBE_STAGE_DATA_POLL &&
            g_mt7922_test_mac_enable_seen == 1UL &&
            g_mt7922_test_sniffer_enable_seen == 1UL &&
            g_mt7922_test_chip_config_seen == 1UL &&
            g_mt7922_test_rx_filter_seen == 2UL &&
            g_mt7922_test_set_rx_path_seen == 1UL &&
            g_mt7922_test_channel_switch_seen == 0UL &&
            g_mt7922_test_sniffer_config_seen == 1UL);

        memset(&fwPacket, 0, sizeof(fwPacket));
        fwPacket.ulMagic = MT7922_FW_IOCTL_MAGIC;
        fwPacket.ulVersion = MT7922_FW_IOCTL_VERSION;
        fwPacket.ulOperation = MT7922_FW_IOCTL_OP_RX_BEACON_SCAN;
        fwPacket.ulFwCommand = 6UL;
        fwPacket.ulTimeoutMs = 1000UL;
        CallFirmwareIoctl(&fwPacket, &requestStatus);
        failures += Check("R0.9.1.2 second channel retunes via SNIFFER_ENABLE + SNIFFER_CONFIG only (mt7921_change_chanctx)",
            fwPacket.ulStatus == MT7922_FW_IOCTL_STATUS_RX_TIMEOUT &&
            fwPacket.ulRxProbeStage == MT7922_RX_PROBE_STAGE_DATA_POLL &&
            g_mt7922_test_mac_enable_seen == 1UL &&
            g_mt7922_test_sniffer_enable_seen == 2UL &&
            g_mt7922_test_chip_config_seen == 1UL &&
            g_mt7922_test_rx_filter_seen == 2UL &&
            g_mt7922_test_set_rx_path_seen == 1UL &&
            g_mt7922_test_channel_switch_seen == 0UL &&
            g_mt7922_test_sniffer_config_seen == 2UL &&
            g_mt7922_test_last_sniffer_config[10] == 1U &&
            g_mt7922_test_last_sniffer_config[12] == 6U);

        memset(&fwPacket, 0, sizeof(fwPacket));
        fwPacket.ulMagic = MT7922_FW_IOCTL_MAGIC;
        fwPacket.ulVersion = MT7922_FW_IOCTL_VERSION;
        fwPacket.ulOperation = MT7922_FW_IOCTL_OP_RX_BEACON_SCAN;
        fwPacket.ulFwCommand = 36UL;
        fwPacket.ulTimeoutMs = 1000UL;
        CallFirmwareIoctl(&fwPacket, &requestStatus);
        failures += Check("R0.9.1.2 2.4-to-5-GHz transition is a normal Sniffer context retune (band 2, ch 36)",
            fwPacket.ulStatus == MT7922_FW_IOCTL_STATUS_RX_TIMEOUT &&
            g_mt7922_test_set_rx_path_seen == 1UL &&
            g_mt7922_test_channel_switch_seen == 0UL &&
            g_mt7922_test_sniffer_enable_seen == 3UL &&
            g_mt7922_test_sniffer_config_seen == 3UL &&
            g_mt7922_test_last_sniffer_config[10] == 2U &&
            g_mt7922_test_last_sniffer_config[12] == 36U &&
            g_mt7922_test_last_sniffer_config[14] == 36U);

        memset(&fwPacket, 0, sizeof(fwPacket));
        fwPacket.ulMagic = MT7922_FW_IOCTL_MAGIC;
        fwPacket.ulVersion = MT7922_FW_IOCTL_VERSION;
        fwPacket.ulOperation = MT7922_FW_IOCTL_OP_RX_BEACON_SCAN;
        fwPacket.ulFwCommand = 40UL;
        fwPacket.ulTimeoutMs = 1000UL;
        CallFirmwareIoctl(&fwPacket, &requestStatus);
        failures += Check("R0.9.1.2 same-band 5-GHz retune also reconfigures the Sniffer context (ch 40)",
            fwPacket.ulStatus == MT7922_FW_IOCTL_STATUS_RX_TIMEOUT &&
            g_mt7922_test_set_rx_path_seen == 1UL &&
            g_mt7922_test_channel_switch_seen == 0UL &&
            g_mt7922_test_sniffer_config_seen == 4UL &&
            g_mt7922_test_last_sniffer_config[12] == 40U);

        /* Opt-in legacy flag: CHANNEL_SWITCH after SNIFFER_CONFIG. Capture a
         * failing CHANNEL_SWITCH and compare its full 140 bytes with the
         * last successful channel-40 (5-GHz) command. */
        Mt7922HostTestSetScanFlags(MT7922_SCAN_FLAG_LEGACY_CHANNEL_SWITCH);
        memset(&fwPacket, 0, sizeof(fwPacket));
        fwPacket.ulMagic = MT7922_FW_IOCTL_MAGIC;
        fwPacket.ulVersion = MT7922_FW_IOCTL_VERSION;
        fwPacket.ulOperation = MT7922_FW_IOCTL_OP_RX_BEACON_SCAN;
        fwPacket.ulFwCommand = 40UL;
        fwPacket.ulTimeoutMs = 1000UL;
        CallFirmwareIoctl(&fwPacket, &requestStatus);
        failures += Check("legacy flag adds exactly one CHANNEL_SWITCH after SNIFFER_CONFIG",
            fwPacket.ulStatus == MT7922_FW_IOCTL_STATUS_RX_TIMEOUT &&
            g_mt7922_test_channel_switch_seen == 1UL &&
            g_mt7922_test_sniffer_config_seen == 5UL);
        g_mt7922_test_suppress_channel_switch_tx = 1;
        memset(&fwPacket, 0, sizeof(fwPacket));
        fwPacket.ulMagic = MT7922_FW_IOCTL_MAGIC;
        fwPacket.ulVersion = MT7922_FW_IOCTL_VERSION;
        fwPacket.ulOperation = MT7922_FW_IOCTL_OP_RX_BEACON_SCAN;
        fwPacket.ulFwCommand = 56UL;
        fwPacket.ulTimeoutMs = 1000UL;
        CallFirmwareIoctl(&fwPacket, &requestStatus);
        g_mt7922_test_suppress_channel_switch_tx = 0;
        failures += Check("q17 forensic compares complete failed channel-56 frame with prior successful channel-40 frame",
            fwPacket.ulStatus == MT7922_FW_IOCTL_STATUS_INTERNAL &&
            fwPacket.ulResult == (MT7922_U32)(-33L) &&
            fwPacket.ulTxFrameLength == 140UL &&
            fwPacket.ulTxPreviousChannelSwitchFrameLength == 140UL &&
            fwPacket.ulTxPreviousChannelSwitchChannel == 40UL &&
            fwPacket.ulTxPreviousChannelSwitchBand == 1UL &&
            (fwPacket.ulTxFrameWords[16] & 0xFFUL) == 56UL &&
            (fwPacket.ulTxFrameWords[18] & 0x00FF0000UL) == 0x00010000UL &&
            (fwPacket.ulTxPreviousChannelSwitchFrameWords[16] & 0xFFUL) == 40UL &&
            (fwPacket.ulTxPreviousChannelSwitchFrameWords[18] & 0x00FF0000UL) == 0x00010000UL &&
            fwPacket.ulTxGraceStatus == 3UL && fwPacket.ulTxQueueQueued == 1UL &&
            fwPacket.ulTxBufferBusAddress != 0UL &&
            fwPacket.ulTxDescriptorWord0 == fwPacket.ulTxBufferBusAddress &&
            fwPacket.ulTxBufferBusAddress == packet.ulTxBufferPoolPhysical +
                (MT7922_DMA_TX_Q16_DESC_COUNT +
                 ((fwPacket.ulTxDescriptorBusAddress -
                   fwPacket.ulTxRingDescriptorBase) / MT7922_DMA_DESC_BYTES)) *
                MT7922_DMA_TX_BUFFER_BYTES &&
            g_mt7922_test_set_rx_path_seen == 1UL &&
            g_mt7922_test_channel_switch_seen == 1UL &&
            g_mt7922_test_sniffer_config_seen == 6UL);
        Mt7922HostTestSetScanFlags(0UL);
    }
    InitPacket(&packet, MT7922_IOCTL_COMMAND_DMA_STOP);
    CallIoctl(&packet, &requestStatus);
    failures += Check("beacon-scan monitor-session test stops WFDMA and releases resources",
        packet.ulStatus == MT7922_IOCTL_STATUS_OK &&
        packet.ulDmaState == MT7922_DMA_STATE_STOPPED &&
        Get16(PCI_COMMAND) == 0);

    /* Reinitialize and verify the monitor setup is performed again after DMA_STOP. */
    PutMmio32(MT7922_WFDMA0_GLO_CFG, 0UL);
    PutMmio32(MT7922_TOP_LPCR_WIN_OFFSET, 0UL);
    InitPacket(&packet, MT7922_IOCTL_COMMAND_DMA_INITIALIZE);
    CallIoctl(&packet, &requestStatus);
    g_mt7922_test_mac_enable_seen = 0UL;
    g_mt7922_test_set_rx_path_seen = 0UL;
    g_mt7922_test_channel_switch_seen = 0UL;
    g_mt7922_test_sniffer_enable_seen = 0UL;
    g_mt7922_test_sniffer_config_seen = 0UL;
    g_mt7922_test_chip_config_seen = 0UL;
    g_mt7922_test_rx_filter_seen = 0UL;
    {
        MT7922_FW_IOCTL_PACKET fwPacket;
        memset(&fwPacket, 0, sizeof(fwPacket));
        fwPacket.ulMagic = MT7922_FW_IOCTL_MAGIC;
        fwPacket.ulVersion = MT7922_FW_IOCTL_VERSION;
        fwPacket.ulOperation = MT7922_FW_IOCTL_OP_RX_BEACON_SCAN;
        fwPacket.ulFwCommand = 11UL;
        fwPacket.ulTimeoutMs = 1000UL;
        CallFirmwareIoctl(&fwPacket, &requestStatus);
        failures += Check("new DMA session re-enters monitor mode and restores one-time setup",
            fwPacket.ulStatus == MT7922_FW_IOCTL_STATUS_RX_TIMEOUT &&
            fwPacket.ulRxProbeStage == MT7922_RX_PROBE_STAGE_DATA_POLL &&
            g_mt7922_test_mac_enable_seen == 1UL &&
            g_mt7922_test_sniffer_enable_seen == 1UL &&
            g_mt7922_test_chip_config_seen == 1UL &&
            g_mt7922_test_rx_filter_seen == 2UL &&
            g_mt7922_test_set_rx_path_seen == 1UL &&
            g_mt7922_test_channel_switch_seen == 0UL &&
            g_mt7922_test_sniffer_config_seen == 1UL);
    }
    InitPacket(&packet, MT7922_IOCTL_COMMAND_DMA_STOP);
    CallIoctl(&packet, &requestStatus);
    failures += Check("monitor-session reset regression leaves DMA stopped",
        packet.ulStatus == MT7922_IOCTL_STATUS_OK &&
        packet.ulDmaState == MT7922_DMA_STATE_STOPPED &&
        Get16(PCI_COMMAND) == 0);

    /* R0.9.1.2: complete operation-9 sweep with the Linux CNM retune path,
       off-channel Beacon attribution, statistics tail and q17 telemetry. */
    PutMmio32(MT7922_WFDMA0_GLO_CFG, 0UL);
    PutMmio32(MT7922_TOP_LPCR_WIN_OFFSET, 0UL);
    InitPacket(&packet, MT7922_IOCTL_COMMAND_DMA_INITIALIZE);
    CallIoctl(&packet, &requestStatus);
    failures += Check("R0.9.1.2 sweep test starts from a fresh DMA session",
        packet.ulStatus == MT7922_IOCTL_STATUS_OK &&
        packet.ulDmaState == MT7922_DMA_STATE_RUNNING);
    {
        static UCHAR beacon36[MT7922_DMA_RX_BUFFER_BYTES];
        static MT7922_FW_IOCTL_PACKET fwPacket;
        MT7922_RX_BEACON_INFO record;
        MT7922_SCAN_SUMMARY summary;
        MT7922_SCAN_CHANNEL_STATS st[MT7922_SCAN_STATS_MAX_CHANNELS];
        MT7922_Q17_TELEMETRY tele;
        ULONG count, rawLength, magic, version, nStats, off;
        size_t beaconLength;
        FILE *bf;
        bf = fopen("tests/fixtures/G14_BCN_036.bin", "rb");
        beaconLength = (bf != 0) ? fread(beacon36, 1, sizeof(beacon36), bf) : 0;
        if (bf != 0) fclose(bf);
        failures += Check("real G14 channel-36 Beacon (R0.8.9.12 evidence) is available for injection",
            beaconLength == 486U);
        g_mt7922_test_mac_enable_seen = 0UL;
        g_mt7922_test_set_rx_path_seen = 0UL;
        g_mt7922_test_channel_switch_seen = 0UL;
        g_mt7922_test_sniffer_enable_seen = 0UL;
        g_mt7922_test_sniffer_config_seen = 0UL;
        g_mt7922_test_chan_domain_seen = 0UL;
        g_mt7922_test_rx_data_pending = 0;
        g_mt7922_test_rx_frame = beacon36;
        g_mt7922_test_rx_frame_length = (ULONG)beaconLength;
        g_mt7922_test_rx_frame_channel = 40UL; /* heard while tuned to 40 */
        memset(&fwPacket, 0, sizeof(fwPacket));
        fwPacket.ulMagic = MT7922_FW_IOCTL_MAGIC;
        fwPacket.ulVersion = MT7922_FW_IOCTL_VERSION;
        fwPacket.ulOperation = MT7922_FW_IOCTL_OP_RX_DUAL_BAND_SCAN;
        fwPacket.ulFwCommand = 0UL;
        fwPacket.ulTimeoutMs = 60000UL;
        CallFirmwareIoctl(&fwPacket, &requestStatus);
        g_mt7922_test_rx_frame = 0;
        memset(&summary, 0, sizeof(summary));
        memset(st, 0, sizeof(st));
        count = rawLength = magic = version = nStats = 0UL;
        memcpy(&count, fwPacket.payload, 4U);
        off = 4UL + count * (ULONG)sizeof(MT7922_RX_BEACON_INFO);
        memset(&record, 0, sizeof(record));
        if (count != 0UL) memcpy(&record, fwPacket.payload + 4, sizeof(record));
        memcpy(&rawLength, fwPacket.payload + off, 4U); off += 4UL + rawLength;
        if (off + 12UL + sizeof(summary) <= fwPacket.ulPayloadLength) {
            memcpy(&magic, fwPacket.payload + off, 4U); off += 4UL;
            memcpy(&version, fwPacket.payload + off, 4U); off += 4UL;
            memcpy(&summary, fwPacket.payload + off, sizeof(summary));
            off += (ULONG)sizeof(summary);
            memcpy(&nStats, fwPacket.payload + off, 4U); off += 4UL;
            if (nStats <= MT7922_SCAN_STATS_MAX_CHANNELS)
                memcpy(st, fwPacket.payload + off, nStats * sizeof(st[0]));
        }
        failures += Check("R0.9.9.4 operation 9 completes all 37 channels (2.4 GHz first, 124 after 140, then 149-165)",
            requestStatus == RPDONE &&
            fwPacket.ulStatus == MT7922_FW_IOCTL_STATUS_OK &&
            magic == MT7922_SCAN_STATS_MAGIC && version == MT7922_SCAN_STATS_VERSION &&
            summary.ulChannelsPlanned == 37UL && summary.ulChannelsCompleted == 37UL &&
            nStats == 37UL && st[0].ulChannel == 1UL && st[12].ulChannel == 13UL &&
            st[13].ulChannel == 36UL && st[31].ulChannel == 124UL &&
            st[32].ulChannel == 149UL && st[36].ulChannel == 165UL &&
            off + nStats * sizeof(st[0]) == fwPacket.ulPayloadLength);
        failures += Check("R0.9.1.2 sweep: SET_CHAN_DOMAIN once, SET_RX_PATH once, 37x SNIFFER_ENABLE+CONFIG, no CHANNEL_SWITCH",
            g_mt7922_test_mac_enable_seen == 1UL &&
            g_mt7922_test_chan_domain_seen == 1UL &&
            g_mt7922_test_set_rx_path_seen == 1UL &&
            g_mt7922_test_sniffer_enable_seen == 37UL &&
            g_mt7922_test_sniffer_config_seen == 37UL &&
            g_mt7922_test_channel_switch_seen == 0UL &&
            g_mt7922_test_last_sniffer_config[10] == 2U &&
            g_mt7922_test_last_sniffer_config[12] == 165U);
        failures += Check("SET_CHAN_DOMAIN payload: DE, bw 0/3/3, 13+24 channels, DFS 52 NO_IR|RADAR, 36 and 149 clear",
            g_mt7922_test_last_chan_domain[0] == 'D' &&
            g_mt7922_test_last_chan_domain[1] == 'E' &&
            g_mt7922_test_last_chan_domain[5] == 3U &&
            g_mt7922_test_last_chan_domain[8] == 13U &&
            g_mt7922_test_last_chan_domain[9] == 24U &&
            g_mt7922_test_last_chan_domain[12 + 32 * 8] == 149U &&
            g_mt7922_test_last_chan_domain[12 + 32 * 8 + 4] == 0U &&
            g_mt7922_test_last_chan_domain[12 + 36 * 8] == 165U &&
            g_mt7922_test_last_chan_domain[12 + 13 * 8] == 36U &&
            g_mt7922_test_last_chan_domain[12 + 13 * 8 + 4] == 0U &&
            g_mt7922_test_last_chan_domain[12 + 17 * 8] == 52U &&
            g_mt7922_test_last_chan_domain[12 + 17 * 8 + 4] == 0x0AU);
        failures += Check("off-channel Beacon heard on 40 is kept as a channel-36 BSS and counted separately",
            count == 1UL && record.channel == 36U &&
            st[14].ulChannel == 40UL && st[14].ulFrames == 1UL &&
            st[14].ulBeaconsOffChannel == 1UL && st[14].ulBeaconsOnChannel == 0UL &&
            st[14].ulLastOffChannel == 36UL && st[14].ulNewBss == 1UL &&
            summary.ulBeaconsTotal == 1UL && summary.ulBeaconsOffChannel == 1UL &&
            summary.ulFramesTotal == 1UL && rawLength == (ULONG)beaconLength);
        failures += Check("unsolicited ring-3 event (fake CE reply) is drained instead of filling the 8-entry ring",
            summary.ulUnsolicitedRing3 >= 1UL &&
            summary.ulQ17Submitted != 0UL &&
            st[36].ulQ17Submitted == summary.ulQ17Submitted);

        memset(&fwPacket, 0, sizeof(fwPacket));
        fwPacket.ulMagic = MT7922_FW_IOCTL_MAGIC;
        fwPacket.ulVersion = MT7922_FW_IOCTL_VERSION;
        fwPacket.ulOperation = MT7922_FW_IOCTL_OP_Q17_POLICY;
        fwPacket.ulFwCommand = MT7922_Q17_POLICY_QUERY_ONLY;
        CallFirmwareIoctl(&fwPacket, &requestStatus);
        memcpy(&tele, fwPacket.payload, sizeof(tele));
        failures += Check("operation 10 query returns q17/ring telemetry without changing the policy",
            requestStatus == RPDONE && fwPacket.ulStatus == MT7922_FW_IOCTL_STATUS_OK &&
            fwPacket.ulPayloadLength == sizeof(tele) &&
            tele.ulQ17Submitted == summary.ulQ17Submitted &&
            tele.ulQ17Queued == 0UL && tele.ulQ17RebaseThreshold == 0UL &&
            tele.ulQ17Head == tele.ulQ17HwCpuIndex &&
            tele.ulQ17Head == tele.ulQ17HwDmaIndex);

        fwPacket.ulFwCommand = 8UL;
        fwPacket.ulPayloadLength = 0UL;
        CallFirmwareIoctl(&fwPacket, &requestStatus);
        failures += Check("operation 10 rejects a rebase threshold below the safe minimum",
            fwPacket.ulStatus == MT7922_FW_IOCTL_STATUS_BAD_LENGTH);

        fwPacket.ulFwCommand = 20UL;
        fwPacket.ulPayloadLength = 0UL;
        CallFirmwareIoctl(&fwPacket, &requestStatus);
        failures += Check("operation 10 enables the opt-in idle q17 rebase policy",
            fwPacket.ulStatus == MT7922_FW_IOCTL_STATUS_OK);
        memset(&fwPacket, 0, sizeof(fwPacket));
        fwPacket.ulMagic = MT7922_FW_IOCTL_MAGIC;
        fwPacket.ulVersion = MT7922_FW_IOCTL_VERSION;
        fwPacket.ulOperation = MT7922_FW_IOCTL_OP_RX_BEACON_SCAN;
        fwPacket.ulFwCommand = 44UL;
        fwPacket.ulTimeoutMs = 1000UL;
        CallFirmwareIoctl(&fwPacket, &requestStatus);
        memset(&fwPacket, 0, sizeof(fwPacket));
        fwPacket.ulMagic = MT7922_FW_IOCTL_MAGIC;
        fwPacket.ulVersion = MT7922_FW_IOCTL_VERSION;
        fwPacket.ulOperation = MT7922_FW_IOCTL_OP_Q17_POLICY;
        fwPacket.ulFwCommand = MT7922_Q17_POLICY_QUERY_ONLY;
        CallFirmwareIoctl(&fwPacket, &requestStatus);
        memcpy(&tele, fwPacket.payload, sizeof(tele));
        failures += Check("idle q17 rebase resets ring 17 to index 0 and later MCU commands still complete",
            tele.ulQ17RebaseCount == 1UL && tele.ulQ17LastRebaseResult == 1UL &&
            tele.ulQ17Head == 2UL && tele.ulQ17HwCpuIndex == 2UL &&
            tele.ulQ17HwDmaIndex == 2UL && tele.ulQ17Queued == 0UL &&
            tele.ulQ17Submitted == summary.ulQ17Submitted + 2UL &&
            (GetMmio32(MT7922_WFDMA0_GLO_CFG) & MT7922_WFDMA0_GLO_CFG_TX_DMA_EN) != 0UL);
    }
    /* R0.9.2.0: operation 12 management TX test (station step 1). */
    {
        static MT7922_FW_IOCTL_PACKET fwPacket;
        MT7922_TX_PROBE_REQUEST req;
        MT7922_TX_PROBE_RESULT res;
        MT7922_EVENT_CAPTURE_HEADER hdr;
        static const UCHAR ownMac[6] = {0xE8,0x65,0x38,0x70,0x7A,0x6F};
        static const UCHAR apMac[6] = {0x02,0x11,0x22,0x33,0x44,0x55};
        ULONG w0, w1, w2, rec, off, txs, txfree, normal, events;
        memset(&req, 0, sizeof(req));
        req.ulMagic = MT7922_TX_PROBE_MAGIC;
        req.ulChannel = 6UL;
        req.ulCount = 2UL;
        req.ulIntervalMs = 200UL;
        req.ulWcid = 19UL;
        req.ulOmac = 0UL;
        req.ulSsidLength = 13UL;
        memcpy(req.ownMac, ownMac, 6U);
        memcpy(req.bssid, apMac, 6U);
        memcpy(req.ssid, "AndroidAPD947", 13U);
        g_mt7922_test_uni_dev_seen = g_mt7922_test_uni_bss_seen = g_mt7922_test_uni_roc_seen = 0UL;
        g_mt7922_test_sniffer_enable_seen = 0UL;
        g_mt7922_test_tx0_frames = 0UL;
        memset(&fwPacket, 0, sizeof(fwPacket));
        fwPacket.ulMagic = MT7922_FW_IOCTL_MAGIC;
        fwPacket.ulVersion = MT7922_FW_IOCTL_VERSION;
        fwPacket.ulOperation = MT7922_FW_IOCTL_OP_TX_PROBE;
        fwPacket.ulPayloadLength = sizeof(req);
        memcpy(fwPacket.payload, &req, sizeof(req));
        CallFirmwareIoctl(&fwPacket, &requestStatus);
        memset(&res, 0, sizeof(res));
        memcpy(&res, fwPacket.payload, sizeof(res));
        failures += Check("R0.9.2.0 operation 12 (station) completes: SNIFFER off, DEV_INFO, BSS_INFO, ROC, 2 frames, cleanup",
            requestStatus == RPDONE && fwPacket.ulStatus == MT7922_FW_IOCTL_STATUS_OK &&
            res.ulMagic == MT7922_TX_PROBE_MAGIC && res.ulStage == MT7922_TX_PROBE_STAGE_DONE &&
            res.ulCleanupRc == 0UL && res.ulFirmwareAsserted == 0UL &&
            g_mt7922_test_sniffer_enable_seen == 1UL &&
            g_mt7922_test_uni_dev_seen == 2UL && g_mt7922_test_uni_bss_seen == 2UL &&
            g_mt7922_test_uni_roc_seen == 1UL && g_mt7922_test_tx0_frames == 2UL);
        failures += Check("SNIFFER disable is UNI tag 0 len 8 enable 0 (mt7921_mcu_set_sniffer(false))",
            g_mt7922_test_last_sniffer_enable[6] == 8U && g_mt7922_test_last_sniffer_enable[8] == 0U);
        failures += Check("uni_add_dev DEV_INFO: omac 0, tag 0 len 12, own MAC; final call deactivates",
            g_mt7922_test_last_dev_info[0] == 0U && g_mt7922_test_last_dev_info[4] == 0U &&
            g_mt7922_test_last_dev_info[6] == 12U && g_mt7922_test_last_dev_info[8] == 0U &&
            memcmp(g_mt7922_test_last_dev_info + 10, ownMac, 6U) == 0);
        failures += Check("uni_add_dev BSS_INFO basic: len 32, CONNECTION_INFRA_STA, conn_state 1, bmc/sta wcid 19",
            g_mt7922_test_last_bss_info[6] == 32U && g_mt7922_test_last_bss_info[8] == 0U &&
            g_mt7922_test_last_bss_info[12] == 0x01U && g_mt7922_test_last_bss_info[14] == 0x01U &&
            g_mt7922_test_last_bss_info[16] == 1U &&
            g_mt7922_test_last_bss_info[24] == 19U && g_mt7922_test_last_bss_info[30] == 19U);
        failures += Check("ROC JOIN acquire: tag 0 len 24, ch 6, band 1 (2.4 GHz), 20 MHz, dbdc auto",
            g_mt7922_test_last_roc[4] == 0U && g_mt7922_test_last_roc[6] == 24U &&
            g_mt7922_test_last_roc[9] == 1U && g_mt7922_test_last_roc[10] == 6U &&
            g_mt7922_test_last_roc[12] == 1U && g_mt7922_test_last_roc[13] == 0U &&
            g_mt7922_test_last_roc[14] == 6U && g_mt7922_test_last_roc[19] == 0U &&
            g_mt7922_test_last_roc[24] == 0xFFU);
        memcpy(&w0, g_mt7922_test_last_txwi, 4U);
        memcpy(&w1, g_mt7922_test_last_txwi + 4, 4U);
        memcpy(&w2, g_mt7922_test_last_txwi + 8, 4U);
        failures += Check("TXD: TX_BYTES=len+32, CT, ALTX0; long format, wcid 19, 802.11 hdr, hdr_info 12; mgmt subtype 4, FIX_RATE, HTC_VLD",
            (w0 >> 25) == 0x10UL && ((w0 >> 23) & 3UL) == 0UL && (w0 & 0xFFFFUL) > 32UL + 24UL &&
            (w1 & 0x80000000UL) != 0UL && (w1 & 0x3FFUL) == 19UL &&
            ((w1 >> 16) & 3UL) == 2UL && ((w1 >> 11) & 0x1FUL) == 12UL &&
            (w2 & 0xFUL) == 4UL && ((w2 >> 4) & 3UL) == 0UL &&
            (w2 & 0x80000000UL) != 0UL && (w2 & 0x2000UL) != 0UL && (w2 & 0x400UL) == 0UL);
        failures += Check("TXP: msdu_id token 0x100+slot|VALID (slot 0 reused after TX-free), buf0 = frame behind the TXWI, len0 = frame|LAST",
            g_mt7922_test_last_txwi[32] == 0x00U && g_mt7922_test_last_txwi[33] == 0x81U &&
            (g_mt7922_test_last_txwi[45] & 0x80U) != 0U &&
            ((ULONG)g_mt7922_test_last_txwi[44] | ((ULONG)(g_mt7922_test_last_txwi[45] & 0x0FU) << 8)) + 32UL ==
                (w0 & 0xFFFFUL) &&
            g_mt7922_test_last_txwi[40] == 0x40U && (g_mt7922_test_last_txwi[41] & 0x0FU) == 0U);
        failures += Check("ROC grant event, TXS, TX-free token matches and Probe Responses to own MAC are counted",
            res.ulRocGrantSeen == 1UL && res.ulRocGrantChannel == 6UL && res.ulRocGrantStatus == 0UL &&
            res.ulFramesSubmitted == 2UL && res.ulTx0DoneCount == 2UL &&
            res.ulTxsCount == 2UL && res.ulTxFreeCount == 2UL && res.ulTxFreeTokenMatches == 2UL &&
            res.ulProbeRespToUs == 2UL && res.ulMgmtToUs == 2UL && res.ulAuxRing4 == 2UL &&
            fwPacket.ulResult == 2UL);
        txs = txfree = normal = events = 0UL;
        for (off = sizeof(res), rec = 0UL; off + 4UL <= fwPacket.ulPayloadLength && rec < res.ulCapturedRecords; ++rec) {
            ULONG len, copy;
            len = (ULONG)fwPacket.payload[off + 2] | ((ULONG)fwPacket.payload[off + 3] << 8);
            copy = len < MT7922_TX_PROBE_RECORD_COPY ? len : MT7922_TX_PROBE_RECORD_COPY;
            if (fwPacket.payload[off + 1] == MT7922_CONNAC_PKT_TYPE_TXS) ++txs;
            if (fwPacket.payload[off + 1] == MT7922_CONNAC_PKT_TYPE_TXRX_NOTIFY) ++txfree;
            if (fwPacket.payload[off + 1] == MT7922_CONNAC_PKT_TYPE_NORMAL) ++normal;
            if (fwPacket.payload[off + 1] == MT7922_CONNAC_PKT_TYPE_RX_EVENT) ++events;
            off += 4UL + ((copy + 3UL) & ~3UL);
        }
        failures += Check("operation 12 records are well-formed and cover TXS, TX-free, Probe Response and MCU events",
            off == fwPacket.ulPayloadLength && rec == res.ulCapturedRecords &&
            txs == 2UL && txfree == 2UL && normal == 2UL && events >= 1UL);
        memset(&fwPacket, 0, sizeof(fwPacket));
        fwPacket.ulMagic = MT7922_FW_IOCTL_MAGIC;
        fwPacket.ulVersion = MT7922_FW_IOCTL_VERSION;
        fwPacket.ulOperation = MT7922_FW_IOCTL_OP_EVENT_CAPTURE;
        fwPacket.ulFwCommand = MT7922_EVENT_CAPTURE_JOURNAL;
        CallFirmwareIoctl(&fwPacket, &requestStatus);
        memcpy(&hdr, fwPacket.payload, sizeof(hdr));
        failures += Check("TXS/TX-free packets on ring 4 are never treated as coredump or MCU reply",
            hdr.ulCoredumpEvents == 0UL && hdr.ulFirmwareAsserted == 0UL);
        /* Without a monitor context (sniffer was left) operation 12 refuses. */
        memset(&fwPacket, 0, sizeof(fwPacket));
        fwPacket.ulMagic = MT7922_FW_IOCTL_MAGIC;
        fwPacket.ulVersion = MT7922_FW_IOCTL_VERSION;
        fwPacket.ulOperation = MT7922_FW_IOCTL_OP_TX_PROBE;
        fwPacket.ulPayloadLength = sizeof(req);
        req.ulFlags = MT7922_TX_PROBE_FLAG_INJECT;
        memcpy(fwPacket.payload, &req, sizeof(req));
        CallFirmwareIoctl(&fwPacket, &requestStatus);
        memcpy(&res, fwPacket.payload, sizeof(res));
        failures += Check("operation 12 refuses without a fresh monitor scan (precondition, no TX)",
            fwPacket.ulStatus != MT7922_FW_IOCTL_STATUS_OK &&
            g_mt7922_test_tx0_frames == 2UL);
        req.ulCount = 9UL;
        memcpy(fwPacket.payload, &req, sizeof(req));
        fwPacket.ulPayloadLength = sizeof(req);
        CallFirmwareIoctl(&fwPacket, &requestStatus);
        failures += Check("operation 12 rejects more than 8 frames per call",
            fwPacket.ulStatus == MT7922_FW_IOCTL_STATUS_BAD_LENGTH);
        /* Re-establish monitor mode, then the INJECT comparison variant. */
        memset(&fwPacket, 0, sizeof(fwPacket));
        fwPacket.ulMagic = MT7922_FW_IOCTL_MAGIC;
        fwPacket.ulVersion = MT7922_FW_IOCTL_VERSION;
        fwPacket.ulOperation = MT7922_FW_IOCTL_OP_RX_BEACON_SCAN;
        fwPacket.ulFwCommand = 6UL;
        fwPacket.ulTimeoutMs = 1000UL;
        CallFirmwareIoctl(&fwPacket, &requestStatus);
        req.ulCount = 1UL;
        g_mt7922_test_uni_dev_seen = 0UL;
        memset(&fwPacket, 0, sizeof(fwPacket));
        fwPacket.ulMagic = MT7922_FW_IOCTL_MAGIC;
        fwPacket.ulVersion = MT7922_FW_IOCTL_VERSION;
        fwPacket.ulOperation = MT7922_FW_IOCTL_OP_TX_PROBE;
        fwPacket.ulPayloadLength = sizeof(req);
        memcpy(fwPacket.payload, &req, sizeof(req));
        CallFirmwareIoctl(&fwPacket, &requestStatus);
        memcpy(&res, fwPacket.payload, sizeof(res));
        failures += Check("INJECT variant keeps the sniffer: no DEV_INFO/BSS_INFO/ROC, one frame on TX ring 0",
            fwPacket.ulStatus == MT7922_FW_IOCTL_STATUS_OK &&
            res.ulStage == MT7922_TX_PROBE_STAGE_DONE &&
            g_mt7922_test_uni_dev_seen == 0UL && res.ulRocGrantSeen == 0UL &&
            res.ulFramesSubmitted == 1UL && g_mt7922_test_tx0_frames == 3UL &&
            res.ulProbeRespToUs == 1UL);
        /* R0.9.2.1: station variant with Linux uni_add_bss (BSSID + RLM). */
        memset(&fwPacket, 0, sizeof(fwPacket));
        fwPacket.ulMagic = MT7922_FW_IOCTL_MAGIC;
        fwPacket.ulVersion = MT7922_FW_IOCTL_VERSION;
        fwPacket.ulOperation = MT7922_FW_IOCTL_OP_RX_BEACON_SCAN;
        fwPacket.ulFwCommand = 6UL;
        fwPacket.ulTimeoutMs = 1000UL;
        CallFirmwareIoctl(&fwPacket, &requestStatus);
        req.ulFlags = MT7922_TX_PROBE_FLAG_SET_BSSID;
        g_mt7922_test_uni_bss_seen = g_mt7922_test_uni_rlm_seen = 0UL;
        memset(&fwPacket, 0, sizeof(fwPacket));
        fwPacket.ulMagic = MT7922_FW_IOCTL_MAGIC;
        fwPacket.ulVersion = MT7922_FW_IOCTL_VERSION;
        fwPacket.ulOperation = MT7922_FW_IOCTL_OP_TX_PROBE;
        fwPacket.ulPayloadLength = sizeof(req);
        memcpy(fwPacket.payload, &req, sizeof(req));
        CallFirmwareIoctl(&fwPacket, &requestStatus);
        memcpy(&res, fwPacket.payload, sizeof(res));
        failures += Check("R0.9.2.1 /TXBSSID: BSS_INFO basic(BSSID) + RLM before ROC, frame acked via TX-free token (bits 30:16)",
            fwPacket.ulStatus == MT7922_FW_IOCTL_STATUS_OK &&
            res.ulStage == MT7922_TX_PROBE_STAGE_DONE && res.ulBssidSent == 1UL &&
            g_mt7922_test_uni_bss_seen == 3UL && g_mt7922_test_uni_rlm_seen == 1UL &&
            res.ulTxFreeTokenMatches == 1UL && ((res.ulTxFreeLastInfo >> 16) & 0x7FFFUL) == 0x100UL &&
            g_mt7922_test_tx0_frames == 4UL);
        failures += Check("RLM TLV: tag 2 len 16, ch 6 center 6, 20 MHz, 2 TX / chainmask 3 RX, short_st, HT op 4, band 1",
            g_mt7922_test_last_rlm[4] == 2U && g_mt7922_test_last_rlm[6] == 16U &&
            g_mt7922_test_last_rlm[8] == 6U && g_mt7922_test_last_rlm[9] == 6U &&
            g_mt7922_test_last_rlm[11] == 0U && g_mt7922_test_last_rlm[12] == 2U &&
            g_mt7922_test_last_rlm[13] == 3U && g_mt7922_test_last_rlm[14] == 1U &&
            g_mt7922_test_last_rlm[15] == 4U && g_mt7922_test_last_rlm[17] == 1U);

        /* R0.9.2.1 operation 13: connect session (auth, assoc, EAPOL, keys, stop). */
        {
            static MT7922_STA_REQUEST sreq;
            MT7922_STA_RESULT sres;
            static UCHAR eapol[99];
            static const UCHAR rsn[22] = {0x30,0x14,0x01,0x00,0x00,0x0F,0xAC,0x04,0x01,0x00,
                0x00,0x0F,0xAC,0x04,0x01,0x00,0x00,0x0F,0xAC,0x02,0x00,0x00};
            ULONG hdr = sizeof(MT7922_TX_PROBE_RESULT);
            ULONG w0s;
            memset(&fwPacket, 0, sizeof(fwPacket));
            fwPacket.ulMagic = MT7922_FW_IOCTL_MAGIC;
            fwPacket.ulVersion = MT7922_FW_IOCTL_VERSION;
            fwPacket.ulOperation = MT7922_FW_IOCTL_OP_RX_BEACON_SCAN;
            fwPacket.ulFwCommand = 6UL;
            fwPacket.ulTimeoutMs = 1000UL;
            CallFirmwareIoctl(&fwPacket, &requestStatus);
            memset(&sreq, 0, sizeof(sreq));
            sreq.ulMagic = MT7922_STA_MAGIC;
            sreq.ulChannel = 6UL;
            sreq.ulApWcid = 1UL;
            sreq.ulBssWcid = 19UL;
            sreq.ulTimeoutMs = 300UL;
            sreq.ulRocMs = 20000UL;
            sreq.ulSsidLength = 13UL;
            sreq.ulDataLength = 22UL;
            sreq.ulRcpi = 158UL;
            memcpy(sreq.ownMac, ownMac, 6U);
            memcpy(sreq.bssid, apMac, 6U);
            memcpy(sreq.ssid, "AndroidAPD947", 13U);
            memcpy(sreq.data, rsn, 22U);
            g_mt7922_test_sta_rec_seen = 0UL;
#define STA_CALL(op) do { memset(&fwPacket, 0, sizeof(fwPacket)); \
            fwPacket.ulMagic = MT7922_FW_IOCTL_MAGIC; fwPacket.ulVersion = MT7922_FW_IOCTL_VERSION; \
            fwPacket.ulOperation = MT7922_FW_IOCTL_OP_STA; fwPacket.ulFwCommand = (op); \
            fwPacket.ulPayloadLength = sizeof(sreq); memcpy(fwPacket.payload, &sreq, sizeof(sreq)); \
            CallFirmwareIoctl(&fwPacket, &requestStatus); \
            memcpy(&sres, fwPacket.payload + hdr, sizeof(sres)); } while (0)
            STA_CALL(MT7922_STA_OP_START);
            failures += Check("op13 START: SNIFFER off, DEV/BSS(BSSID,RLM), STA_REC, ROC, Auth seq2 ok, Assoc ok AID 1, connected",
                fwPacket.ulStatus == MT7922_FW_IOCTL_STATUS_OK && sres.ulMagic == MT7922_STA_RESULT_MAGIC &&
                sres.ulStage == MT7922_STA_STAGE_CONNECTED && sres.ulRocGrant == 1UL &&
                sres.ulAuthSeen == 1UL && sres.ulAuthStatus == 0UL &&
                sres.ulAssocSeen == 1UL && sres.ulAssocStatus == 0UL && sres.ulAid == 1UL &&
                sres.ulSessionActive == 1UL && g_mt7922_test_sta_rec_seen == 3UL);
            failures += Check("Assoc Request carries SSID, legacy rates and the RSN IE (WPA2-PSK CCMP)",
                g_mt7922_test_last_tx_frame[0] == 0x00U && g_mt7922_test_last_tx_frame[24] == 0x31U &&
                g_mt7922_test_last_tx_frame[29] == 13U &&
                memcmp(g_mt7922_test_last_tx_frame + g_mt7922_test_last_tx_frame_len - 22UL, rsn, 22U) == 0);
            failures += Check("bmc STA_REC (wcid 19): only WTBL{GENERIC peer=BSSID muar 0xe, RX, HDR_TRANS}",
                g_mt7922_test_last_sta_rec[1] == 19U && g_mt7922_test_last_sta_rec[2] == 1U &&
                g_mt7922_test_last_sta_rec[8] == 0x0DU && g_mt7922_test_last_sta_rec[14] == 3U && g_mt7922_test_last_sta_rec[13] == 1U &&
                memcmp(g_mt7922_test_last_sta_rec + 24, apMac, 6U) == 0 &&
                g_mt7922_test_last_sta_rec[30] == 0x0EU && g_mt7922_test_last_sta_rec_len == 60UL);
            memset(eapol, 0, sizeof(eapol));
            eapol[0] = 2U; eapol[1] = 3U; eapol[2] = 0U; eapol[3] = 95U; eapol[4] = 2U;
            eapol[5] = 0x00U; eapol[6] = 0x8AU; eapol[16] = 1U; eapol[17] = 0x5AU;
            (void)Mt7922HostTestInjectEapol(apMac, ownMac, eapol, sizeof(eapol));
            sreq.ulTimeoutMs = 500UL;
            STA_CALL(MT7922_STA_OP_EAPOL_RX);
            failures += Check("op13 EAPOL_RX returns the AP's EAPOL-Key frame unchanged (LLC/SNAP stripped)",
                fwPacket.ulStatus == MT7922_FW_IOCTL_STATUS_OK && sres.ulEapolLength == 99UL &&
                memcmp(fwPacket.payload + hdr + sizeof(sres), eapol, 99U) == 0);
            sreq.ulDataLength = 99UL;
            memcpy(sreq.data, eapol, 99U);
            STA_CALL(MT7922_STA_OP_EAPOL_TX);
            memcpy(&w0s, g_mt7922_test_last_txwi, 4U);
            failures += Check("op13 EAPOL_TX: data ToDS A1=BSSID, LLC/SNAP 888E, AC_BE queue, wcid 1, TXS acked",
                fwPacket.ulStatus == MT7922_FW_IOCTL_STATUS_OK &&
                g_mt7922_test_last_tx_frame[0] == 0x08U && g_mt7922_test_last_tx_frame[1] == 0x01U &&
                memcmp(g_mt7922_test_last_tx_frame + 4, apMac, 6U) == 0 &&
                g_mt7922_test_last_tx_frame[30] == 0x88U && g_mt7922_test_last_tx_frame[31] == 0x8EU &&
                (w0s >> 25) == 1UL && g_mt7922_test_last_txwi[4] == 1U && sres.ulTxAckOk >= 3UL);
            sreq.ulKeyPairwise = 1UL; sreq.ulKeyIndex = 0UL; sreq.ulKeyLength = 16UL;
            { ULONG q; for (q = 0; q < 16UL; ++q) sreq.key[q] = (UCHAR)(0x40U + q); }
            STA_CALL(MT7922_STA_OP_SET_KEY);
            failures += Check("op13 SET_KEY: STA_REC KEY_V2 for wcid 1, CCMP, key id 0, 16-byte TK",
                fwPacket.ulStatus == MT7922_FW_IOCTL_STATUS_OK &&
                g_mt7922_test_last_sta_key[1] == 1U && g_mt7922_test_last_sta_key[2] == 1U &&
                g_mt7922_test_last_sta_key[8] == 0x11U && g_mt7922_test_last_sta_key[10] == 44U &&
                g_mt7922_test_last_sta_key[12] == 0U && g_mt7922_test_last_sta_key[13] == 1U &&
                g_mt7922_test_last_sta_key[16] == 5U && g_mt7922_test_last_sta_key[17] == 36U &&
                g_mt7922_test_last_sta_key[19] == 16U && g_mt7922_test_last_sta_key[20] == 0x40U);
            sreq.ulKeyPairwise = 0UL; sreq.ulKeyIndex = 1UL;
            STA_CALL(MT7922_STA_OP_SET_KEY);
            failures += Check("op13 SET_KEY group: KEY_V2 on the bmc wcid 19 with GTK key index 1",
                fwPacket.ulStatus == MT7922_FW_IOCTL_STATUS_OK &&
                g_mt7922_test_last_sta_key[1] == 19U && g_mt7922_test_last_sta_key[18] == 1U &&
                g_mt7922_test_sta_key_seen == 2UL);
            /* R0.9.3.0 encrypted data path */
            {
                static const UCHAR bcast[6] = {0xFF,0xFF,0xFF,0xFF,0xFF,0xFF};
                static const UCHAR gwMac[6] = {0x02,0x11,0x22,0x33,0x44,0x55};
                static UCHAR ip[64], eth[80];
                ULONG w3, k, got;
                for (k = 0; k < sizeof(ip); ++k) ip[k] = (UCHAR)(0x45U + k);
                sreq.ulTimeoutMs = 0UL;
                STA_CALL(MT7922_STA_OP_STATUS);
                failures += Check("R0.9.3.0: PTK+GTK installed -> link UP, keys 3, ROC still active, NDIS model open",
                    fwPacket.ulStatus == MT7922_FW_IOCTL_STATUS_OK && sres.ulLinkState == MT7922_STA_LINK_UP &&
                    sres.ulKeysInstalled == 3UL && sres.ulRocActive == 1UL);
                memcpy(eth, bcast, 6U); memcpy(eth + 6, ownMac, 6U); eth[12] = 0x08U; eth[13] = 0x06U;
                for (k = 14; k < 60UL; ++k) eth[k] = (UCHAR)k;
                sreq.ulDataLength = 60UL; memcpy(sreq.data, eth, 60U); sreq.ulTimeoutMs = 64UL;
                STA_CALL(MT7922_STA_OP_DATA_TX);
                memcpy(&w0s, g_mt7922_test_last_txwi, 4U);
                memcpy(&w3, g_mt7922_test_last_txwi + 12, 4U);
                failures += Check("DATA_TX: Ethernet -> 802.11 Data ToDS+Protected, A1=BSSID A2=STA A3=DA, SNAP 0806, 78 bytes",
                    fwPacket.ulStatus == MT7922_FW_IOCTL_STATUS_OK && sres.ulDataTxFrames == 1UL &&
                    g_mt7922_test_last_tx_frame_len == 78UL &&
                    g_mt7922_test_last_tx_frame[0] == 0x08U && g_mt7922_test_last_tx_frame[1] == 0x41U &&
                    memcmp(g_mt7922_test_last_tx_frame + 4, apMac, 6U) == 0 &&
                    memcmp(g_mt7922_test_last_tx_frame + 10, ownMac, 6U) == 0 &&
                    memcmp(g_mt7922_test_last_tx_frame + 16, bcast, 6U) == 0 &&
                    g_mt7922_test_last_tx_frame[24] == 0xAAU && g_mt7922_test_last_tx_frame[30] == 0x08U &&
                    g_mt7922_test_last_tx_frame[31] == 0x06U &&
                    memcmp(g_mt7922_test_last_tx_frame + 32, eth + 14, 46U) == 0);
                failures += Check("DATA_TX TXWI: TXD3 PROTECT_FRAME (hw CCMP), LMAC AC_BE, wcid 1, data type, ACK via TXS",
                    (w3 & 0x2UL) != 0UL && (w3 & 0x10000000UL) != 0UL && (w0s >> 25) == 1UL &&
                    g_mt7922_test_last_txwi[4] == 1U && ((g_mt7922_test_last_txwi[8] >> 4) & 3U) == 2U &&
                    sres.ulTxAckFail == 0UL);
                (void)Mt7922HostTestInjectData(apMac, ownMac, gwMac, 0x0800UL, ip, 64UL, 1UL);
                sreq.ulTimeoutMs = 300UL; sreq.ulDataLength = 0UL;
                STA_CALL(MT7922_STA_OP_DATA_RX);
                got = sres.ulEthLength;
                failures += Check("DATA_RX: decrypted unicast (CCMP header stripped by MAC) -> Ethernet DA=STA SA=A3 type 0800",
                    fwPacket.ulStatus == MT7922_FW_IOCTL_STATUS_OK && got == 78UL &&
                    memcmp(fwPacket.payload + hdr + sizeof(sres), ownMac, 6U) == 0 &&
                    memcmp(fwPacket.payload + hdr + sizeof(sres) + 6, gwMac, 6U) == 0 &&
                    fwPacket.payload[hdr + sizeof(sres) + 12] == 0x08U &&
                    memcmp(fwPacket.payload + hdr + sizeof(sres) + 14, ip, 64U) == 0 &&
                    sres.ulRxProtectedOk == 1UL && sres.ulRxEthDelivered == 1UL && sres.ulRxEthPending == 0UL);
                (void)Mt7922HostTestInjectData(apMac, bcast, gwMac, 0x0806UL, ip, 28UL, 1UL | 2UL | 16UL);
                STA_CALL(MT7922_STA_OP_DATA_RX);
                failures += Check("DATA_RX: group QoS frame with CCMP header kept -> Ethernet broadcast ARP",
                    sres.ulEthLength == 42UL && fwPacket.payload[hdr + sizeof(sres)] == 0xFFU &&
                    fwPacket.payload[hdr + sizeof(sres) + 13] == 0x06U &&
                    sres.ulRxGroupFrames == 1UL && sres.ulRxCcmpHdrSeen == 1UL);
                (void)Mt7922HostTestInjectData(apMac, bcast, ownMac, 0x0800UL, ip, 28UL, 1UL);
                (void)Mt7922HostTestInjectData(apMac, ownMac, gwMac, 0x0800UL, ip, 28UL, 1UL | 4UL);
                (void)Mt7922HostTestInjectData(apMac, ownMac, gwMac, 0x0800UL, ip, 28UL, 8UL);
                sreq.ulTimeoutMs = 100UL;
                STA_CALL(MT7922_STA_OP_DATA_RX);
                failures += Check("DATA_RX drops own broadcast echo, FCS-error and undecrypted frames (counted), returns nothing",
                    fwPacket.ulStatus == MT7922_FW_IOCTL_STATUS_OK && sres.ulEthLength == 0UL &&
                    sres.ulRxOwnEcho == 1UL && sres.ulRxSecError == 1UL && sres.ulRxUndecrypted == 1UL);
                for (k = 0; k < 96UL; ++k)          /* 1.0 Test 2: FIFO 94 (was 62) */
                    (void)Mt7922HostTestInjectData(apMac, ownMac, gwMac, 0x0800UL, ip, 20UL + (k % 40UL), 1UL);
                sreq.ulTimeoutMs = 0UL;
                STA_CALL(MT7922_STA_OP_STATUS);
                failures += Check("1.0 Test 2 RX queue holds 94 frames, 2 counted as dropped",
                    sres.ulRxEthPending == 94UL && sres.ulRxDropFull == 2UL);
                for (k = 0, got = 0; k < 94UL; ++k) {
                    STA_CALL(MT7922_STA_OP_DATA_RX);
                    if (sres.ulEthLength == 14UL + 20UL + (k % 40UL)) ++got;
                }
                failures += Check("94 queued frames delivered in order via ReceiveChain/ReceiveRelease",
                    got == 94UL && sres.ulRxEthPending == 0UL);
                for (k = 0, got = 0; k < 20UL; ++k) {
                    sreq.ulDataLength = 60UL; memcpy(sreq.data, eth, 60U); sreq.ulTimeoutMs = 0UL;
                    STA_CALL(MT7922_STA_OP_DATA_TX);
                    if (fwPacket.ulStatus == MT7922_FW_IOCTL_STATUS_OK) ++got;
                }
                sreq.ulTimeoutMs = 0UL;
                STA_CALL(MT7922_STA_OP_STATUS);
                failures += Check("20 more DATA_TX frames: TX0 slots recycled via TX-free (after one poll), no NDIS slot leak",
                    got == 20UL && sres.ulDataTxFrames == 21UL && sres.ulDataTxErrors == 0UL &&
                    sres.ulTx0FreeSlots == MT7922_DMA_TX_TX0_SLOT_COUNT);
                sreq.ulDataLength = 12UL;
                STA_CALL(MT7922_STA_OP_DATA_TX);
                failures += Check("DATA_TX refuses a frame shorter than an Ethernet header",
                    fwPacket.ulStatus != MT7922_FW_IOCTL_STATUS_OK);
                STA_CALL(MT7922_STA_OP_ROC_RELEASE);
                failures += Check("ROC_RELEASE: ROC aborted (UNI ROC abort), session and link stay up",
                    fwPacket.ulStatus == MT7922_FW_IOCTL_STATUS_OK && sres.ulRocActive == 0UL &&
                    sres.ulSessionActive == 1UL && sres.ulLinkState == MT7922_STA_LINK_UP);
                (void)Mt7922HostTestInjectData(apMac, ownMac, gwMac, 0x0800UL, ip, 64UL, 1UL);
                sreq.ulTimeoutMs = 300UL; sreq.ulDataLength = 0UL;
                STA_CALL(MT7922_STA_OP_DATA_RX);
                failures += Check("data still received after ROC release",
                    sres.ulEthLength == 78UL);
                /* R0.9.4.0 persistent link: hand-over and timer service */
                {
                    ULONG ticksBefore = g_timer_tick_call_count, resetsBefore;
                    sreq.ulTimeoutMs = 0UL; sreq.ulFlags = 0UL;
                    STA_CALL(MT7922_STA_OP_LINK_KEEP);
                    failures += Check("R0.9.4.0 LINK_KEEP: link persistent, OS/2 tick timer armed (1 tick), ROC already free",
                        fwPacket.ulStatus == MT7922_FW_IOCTL_STATUS_OK && sres.ulPersistent == 1UL &&
                        sres.ulRocActive == 0UL && g_timer_tick_call_count == ticksBefore + 1UL &&
                        g_timer_count == 1UL && memcmp(sres.ownMac, ownMac, 6U) == 0 &&
                        memcmp(sres.bssid, apMac, 6U) == 0 && sres.ulChannel == 6UL);
                    (void)Mt7922HostTestInjectData(apMac, ownMac, gwMac, 0x0800UL, ip, 64UL, 1UL);
                    Mt7922HostTestLinkTick();
                    (void)Mt7922HostTestLinkLockHeld(1);
                    (void)Mt7922HostTestInjectData(apMac, ownMac, gwMac, 0x0800UL, ip, 30UL, 1UL);
                    Mt7922HostTestLinkTick();                  /* lock held: must skip */
                    (void)Mt7922HostTestLinkLockHeld(0);
                    Mt7922HostTestLinkTick();
                    sreq.ulTimeoutMs = 0UL;
                    STA_CALL(MT7922_STA_OP_STATUS);
                    failures += Check("timer service drains the rings without an IOCTL; a tick while the lock is held is skipped",
                        sres.ulServiceTicks == 2UL && sres.ulServiceSkipped == 1UL &&
                        sres.ulServiceErrors == 0UL && sres.ulRxEthPending == 2UL);
                    sreq.ulFlags = MT7922_STA_FLAG_FLUSH_RX;
                    STA_CALL(MT7922_STA_OP_STATUS);
                    sreq.ulFlags = 0UL;
                    failures += Check("STATUS with FLUSH_RX empties the queue and keeps the link",
                        sres.ulRxEthPending == 0UL && sres.ulLinkState == MT7922_STA_LINK_UP &&
                        sres.ulPersistent == 1UL);
                    sreq.ulDataLength = 60UL; memcpy(sreq.data, eth, 60U); sreq.ulTimeoutMs = 0UL;
                    STA_CALL(MT7922_STA_OP_DATA_TX);
                    failures += Check("persistent link still transmits through the IOCTL path",
                        fwPacket.ulStatus == MT7922_FW_IOCTL_STATUS_OK);
                    resetsBefore = g_timer_reset_count;
                    STA_CALL(MT7922_STA_OP_LINK_KEEP);
                    failures += Check("second LINK_KEEP is idempotent (no second timer)",
                        fwPacket.ulStatus == MT7922_FW_IOCTL_STATUS_OK && sres.ulPersistent == 1UL &&
                        g_timer_reset_count == resetsBefore);
                    /* R0.9.4.0 NDIS frontend */
                    {
                        ULONG txBefore;
                        Mt7922HostTestNdisEnable(1, 1);
                        {
                            /* G14 R0.9.4.1: the lib hands over the head of the list ([PROT_MAN]). */
                            static struct ModCfg pm, tcp, own, miss1, miss2;
                            strcpy(pm.ModName, "PROT_MAN"); strcpy(tcp.ModName, "TCPIP_NIF"); strcpy(own.ModName, "MT7922_NIF");
                            pm.NextModCfg = &tcp; tcp.NextModCfg = &own; own.NextModCfg = 0;
                            strcpy(miss1.ModName, "PROT_MAN"); strcpy(miss2.ModName, "TCPIP_NIF"); miss1.NextModCfg = &miss2; miss2.NextModCfg = 0;
                            g_ndis_mods[0].m = &miss1; g_ndis_mods[0].drv = "PROTMAN$"; g_ndis_mods[0].addr = 0;
                            g_ndis_mods[1].m = &miss2; g_ndis_mods[1].drv = "TCPIP$"; g_ndis_mods[1].addr = 0;
                            g_ndis_mod_count = 2;
                            memset(AdapterCC.CcName, 0, sizeof(AdapterCC.CcName));
                            (void)NdisDriverProcessParms(&miss1);
                            STA_CALL(MT7922_STA_OP_STATUS);
                            failures += Check("R0.9.4.2 NDIS: no [section] with DriverName = MT7922$ -> flagged, CcName stays empty, no station",
                                (sres.ulNdisCfgFlags & 0x10UL) != 0UL && AdapterCC.CcName[0] == 0 && (sres.ulNdisCfgFlags & 2UL) == 0UL);
                            g_ndis_mods[0].m = &pm; g_ndis_mods[0].drv = "PROTMAN$"; g_ndis_mods[0].addr = 0;
                            g_ndis_mods[1].m = &tcp; g_ndis_mods[1].drv = "TCPIP$"; g_ndis_mods[1].addr = 0;
                            {
                                /* R0.9.5.0: [TCPIP_NIF] BINDINGS = OTHER_NIF,MT7922_NIF -> lan1 */
                                static union { struct KeywordEntry ke; unsigned char raw[128]; } kb;
                                unsigned char *q = (unsigned char *)&kb.ke.Params[0];
                                struct Param pr;
                                kb.ke.NumParams = 2U;
                                pr.ParamType = 1U; pr.ParamLen = 10U; memcpy(q, &pr, sizeof(pr)); memcpy(q + sizeof(pr), "OTHER_NIF", 10); q += sizeof(pr) + 10;
                                pr.ParamLen = 11U; memcpy(q, &pr, sizeof(pr)); memcpy(q + sizeof(pr), "MT7922_NIF", 11);
                                g_ndis_mods[1].bind = &kb.ke;
                            }
                            g_ndis_mods[2].m = &own; g_ndis_mods[2].drv = "mt7922$"; g_ndis_mods[2].addr = "\"E86538707A6F\"";
                            g_ndis_mod_count = 3;
                            AdapterCC.CcModuleID = 7;
                            (void)NdisDriverProcessParms(&pm);
                            failures += Check("R0.9.4.2 NDIS: list walk from [PROT_MAN] finds [MT7922_NIF] by DriverName (case-insensitive), CcName = section name",
                                strcmp(AdapterCC.CcName, "MT7922_NIF") == 0);
                            {
                                int was = Mt7922HostTestDmaRunning(0);
                                STA_CALL(MT7922_STA_OP_STATUS);
                                failures += Check("R0.9.4.2 STATUS without running WFDMA (right after boot) still returns the NDIS state",
                                    fwPacket.ulStatus == MT7922_FW_IOCTL_STATUS_OK && (sres.ulNdisState & 1UL) != 0UL &&
                                    strcmp(sres.ndisCcName, "MT7922_NIF") == 0 && sres.ulSessionActive == 0UL);
                                (void)Mt7922HostTestDmaRunning(was);
                            }
                        }
                        failures += Check("NDIS ProcessParms: NETADDRESS from PROTOCOL.INI sets permanent/current station address",
                            AdapterSC.MscCurrStnAdr[0] == 0xE8U && AdapterSC.MscCurrStnAdr[5] == 0x6FU &&
                            AdapterSC.MscPermStnAdr[3] == 0x70U && AdapterSC.MscStnAdrSz == 6U);
                        STA_CALL(MT7922_STA_OP_STATUS);
                        failures += Check("R0.9.4.1 NDIS binding diagnostics: section [MT7922_NIF] (list walk), CcName, module ID, NETADDRESS flags in STATUS",
                            strcmp(sres.ndisModName, "MT7922_NIF") == 0 && strcmp(sres.ndisCcName, "MT7922_NIF") == 0 &&
                            sres.ulNdisModuleId == 7UL && sres.ulNdisParmsCalls == 2UL &&
                            (sres.ulNdisCfgFlags & 3UL) == 3UL && (sres.ulNdisCfgFlags & 4UL) == 0UL);
                        g_ndis_xmit_in_indication = 1;
                        g_ndis_ind_enabled = 1;
                        txBefore = g_mt7922_test_tx0_frames;
                        (void)Mt7922HostTestInjectData(apMac, ownMac, gwMac, 0x0800UL, ip, 64UL, 1UL);
                        Mt7922HostTestLinkTick();
                        g_ndis_xmit_in_indication = 0;
                        failures += Check("timer indicates the frame (ReceiveLookahead), protocol copies it with TransferData",
                            g_ndis_lk_calls == 1UL && g_ndis_lk_len == 78UL && g_ndis_lk_look == 78UL &&
                            g_ndis_rx_copied == 78U && memcmp(g_ndis_rx_copy, ownMac, 6U) == 0 &&
                            memcmp(g_ndis_rx_copy + 14, ip, 64U) == 0 && g_ndis_complete_calls == 1UL &&
                            g_ndis_ind_enabled == 1);
                        failures += Check("TransmitChain from inside the indication: gathered, 802.11 protected ToDS, sent",
                            g_ndis_xmit_rc == SUCCESS && g_mt7922_test_tx0_frames == txBefore + 1UL &&
                            g_mt7922_test_last_tx_frame[1] == 0x41U && g_mt7922_test_last_tx_frame[30] == 0x08U &&
                            g_mt7922_test_last_tx_frame[31] == 0x06U && g_mt7922_test_last_tx_frame_len == 78UL);
                        g_ndis_ind_enabled = 0;
                        (void)Mt7922HostTestInjectData(apMac, ownMac, gwMac, 0x0800UL, ip, 30UL, 1UL);
                        Mt7922HostTestLinkTick();
                        STA_CALL(MT7922_STA_OP_STATUS);
                        failures += Check("indications disabled by the protocol: frame stays queued, counted",
                            g_ndis_lk_calls == 1UL && sres.ulNdisRxNotOn >= 1UL && sres.ulRxEthPending >= 1UL &&
                            sres.ulNdisRx == 1UL && sres.ulNdisTx == 1UL && (sres.ulNdisState & 7UL) == 7UL &&
                            sres.ndisStation[0] == 0xE8U);
                        g_ndis_ind_enabled = 1;
                        Mt7922HostTestLinkTick();
                        failures += Check("re-enabled indications deliver the waiting frame",
                            g_ndis_lk_calls == 2UL && g_ndis_lk_len == 44UL);
                        {   /* R0.9.6.0: opt-in rate adaptation for unicast data from TCP/IP */
                            static UCHAR uf[98];
                            struct TxBufDesc utx;
                            int xr;
                            memset(uf, 0x11, sizeof(uf));
                            memcpy(uf, gwMac, 6); memcpy(uf + 6, ownMac, 6); uf[12] = 0x08; uf[13] = 0x00;
                            memset(&utx, 0, sizeof(utx));
                            utx.TxImmedLen = 14; utx.TxImmedPtr = uf;
                            utx.TxDataCount = 1;
                            utx.TxDataBlk[0].TxPtrType = 1; utx.TxDataBlk[0].TxDataLen = 84; utx.TxDataBlk[0].TxDataPtr = uf + 14;
                            xr = NdisDriverStartXmit(&utx, 0x00010002UL);
                            failures += Check("R0.9.6.0 default: unicast data keeps the fixed rate (FIX_RATE set)",
                                xr == SUCCESS && (g_mt7922_test_last_txwi[11] & 0x80U) != 0U);
                            sreq.ulFlags = MT7922_STA_TUNE_AUTORATE;
                            STA_CALL(MT7922_STA_OP_TUNE);
                            sreq.ulFlags = 0UL;
                            xr = NdisDriverStartXmit(&utx, 0x00010002UL);
                            STA_CALL(MT7922_STA_OP_STATUS);
                            failures += Check("R0.9.6.0 /AUTORATE: TUNE op, unicast data without FIX_RATE and fixed rate, counted",
                                xr == SUCCESS && (g_mt7922_test_last_txwi[11] & 0x80U) == 0U &&
                                g_mt7922_test_last_txwi[24] == 0U && g_mt7922_test_last_txwi[26] == 0U &&
                                sres.ulTuneFlags == MT7922_STA_TUNE_AUTORATE && sres.ulTxAutoRateFrames == 1UL &&
                                sres.ulNdisIndMaxTick >= 1UL);
                            sreq.ulFlags = 0UL;
                            STA_CALL(MT7922_STA_OP_TUNE);
                            xr = NdisDriverStartXmit(&utx, 0x00010002UL);
                            STA_CALL(MT7922_STA_OP_STATUS);
                            {   /* R0.9.6.1: RX filter and unicast priority (opt-in) */
                                static UCHAR arp[28];
                                ULONG q0;
                                sreq.ulFlags = MT7922_STA_TUNE_RXFILTER | MT7922_STA_TUNE_UCPRIO;
                                STA_CALL(MT7922_STA_OP_TUNE);
                                sreq.ulFlags = 0UL;
                                STA_CALL(MT7922_STA_OP_STATUS);
                                q0 = sres.ulRxEthQueued;
                                (void)Mt7922HostTestInjectData(apMac, ownMac, gwMac, 0x86DDUL, ip, 40UL, 1UL);   /* IPv6 */
                                memset(arp, 0, sizeof(arp));
                                arp[1] = 1; arp[2] = 8; arp[4] = 6; arp[5] = 4; arp[7] = 1;            /* request */
                                arp[24] = 192; arp[25] = 168; arp[26] = 2; arp[27] = 77;                /* other host */
                                (void)Mt7922HostTestInjectData(apMac, bcast, gwMac, 0x0806UL, arp, 28UL, 1UL | 2UL);
                                arp[24] = 17; arp[25] = 17; arp[26] = 17; arp[27] = 17;                 /* us (learned) */
                                (void)Mt7922HostTestInjectData(apMac, bcast, gwMac, 0x0806UL, arp, 28UL, 1UL | 2UL);
                                Mt7922HostTestLinkTick();
                                STA_CALL(MT7922_STA_OP_STATUS);
                                failures += Check("R0.9.6.1 RXFILTER: IPv6 and an ARP request for another host dropped, ARP for us kept; own IP learned from TX",
                                    sres.ulRxFiltered == 2UL && sres.ulRxEthQueued == q0 + 1UL &&
                                    sres.ulOwnIp == 0x11111111UL &&
                                    (sres.ulTuneFlags & (MT7922_STA_TUNE_RXFILTER | MT7922_STA_TUNE_UCPRIO)) ==
                                        (MT7922_STA_TUNE_RXFILTER | MT7922_STA_TUNE_UCPRIO) &&
                                    sres.ulNdisTxBytes >= 3UL * 98UL);
                                sreq.ulFlags = 0UL;
                                STA_CALL(MT7922_STA_OP_TUNE);
                            }
                            failures += Check("R0.9.6.0 /AUTORATE:0 restores the fixed rate",
                                xr == SUCCESS && (g_mt7922_test_last_txwi[11] & 0x80U) != 0U &&
                                sres.ulTuneFlags == 0UL && sres.ulTxAutoRateFrames == 1UL);
                        }
                        {
                            static UCHAR dh[328];
                            memset(dh, 0, sizeof(dh));
                            dh[0] = 0x45; dh[9] = 17;                 /* IPv4, UDP */
                            dh[20] = 0; dh[21] = 67; dh[22] = 0; dh[23] = 68;   /* 67 -> 68 */
                            dh[28] = 2;                               /* BOOTREPLY */
                            (void)Mt7922HostTestInjectData(apMac, ownMac, gwMac, 0x0800UL, dh, 328UL, 1UL);
                            Mt7922HostTestLinkTick();
                            STA_CALL(MT7922_STA_OP_STATUS);
                            failures += Check("R0.9.4.3 traffic diagnostics: IPv4/ARP classified, DHCP reply and >256-byte frame counted and captured",
                                sres.ulNdisRxIp4 == 3UL && sres.ulNdisRxDhcp == 1UL && sres.ulNdisRxBig == 1UL &&
                                sres.ulNdisTxArp == 1UL && sres.ulNdisRxAccepted == 4UL /* R0.9.6.1: +1 ARP for us */ &&
                                (sres.ulNdisSnapFlags & 6UL) == 6UL && sres.ulSnapRxLen == 342UL &&
                                memcmp(sres.snapRx, ownMac, 6U) == 0 && sres.snapRx[14 + 20 + 3] == 68U &&
                                memcmp(sres.snapBig, ownMac, 6U) == 0);
                            failures += Check("R0.9.4.4 default ReceiveLookahead order (BytesAvail, FrameSize): 342-byte frame, 256-byte lookahead",
                                (sres.ulNdisCfgFlags & 0x1000UL) != 0UL && g_ndis_lk_len == 342UL && g_ndis_lk_look == 256UL);
                            sreq.ulFlags = MT7922_STA_FLAG_NDIS_LK_ALT;
                            STA_CALL(MT7922_STA_OP_STATUS);
                            sreq.ulFlags = 0UL;
                            (void)Mt7922HostTestInjectData(apMac, ownMac, gwMac, 0x0800UL, dh, 328UL, 1UL);
                            Mt7922HostTestLinkTick();
                            failures += Check("R0.9.4.4 /NDISLK:ALT swaps the lengths (diagnosis only) and is reported",
                                (sres.ulNdisCfgFlags & 0x1000UL) == 0UL && g_ndis_lk_len == 256UL && g_ndis_lk_look == 342UL);
                            sreq.ulFlags = MT7922_STA_FLAG_NDIS_LK_STANDARD;
                            STA_CALL(MT7922_STA_OP_STATUS);
                            sreq.ulFlags = 0UL;
                            {
                                ULONG callsBefore = g_ndis_lk_calls;
                                g_ndis_tcpip_mode = 1;
                                g_ndis_ind_enabled = 1;
                                (void)Mt7922HostTestInjectData(apMac, ownMac, gwMac, 0x0800UL, ip, 64UL, 1UL);
                                (void)Mt7922HostTestInjectData(apMac, ownMac, gwMac, 0x0800UL, ip, 64UL, 1UL);
                                (void)Mt7922HostTestInjectData(apMac, ownMac, gwMac, 0x0800UL, ip, 64UL, 1UL);
                                Mt7922HostTestLinkTick();
                                g_ndis_tcpip_mode = 0;
                                STA_CALL(MT7922_STA_OP_STATUS);
                                failures += Check("R0.9.4.4 TCP/IP leaves indications off per frame: IndicationComplete re-enables, 3 frames in one tick",
                                    g_ndis_lk_calls == callsBefore + 3UL && sres.ulNdisCompleteEarly == 2UL &&
                                    sres.ulRxEthPending == 0UL && (sres.ulNdisCfgFlags & 0x1000UL) != 0UL);
                            }
                            {   /* R0.9.11.0 link snapshot; R0.9.12.0: indication helper refused (G14 system halt) */
                                static MT7922_SPEED_INFO sp;
                                static MT7922_HELPER_PACKET hp;
                                static MT7922_LINK_INFO li;
                                static UCHAR uf2[98];
                                struct TxBufDesc utx2;
                                ULONG calls0 = g_ndis_lk_calls, k, posts0, open0;
                                USHORT hst;
                                int xr2;
                                memset(uf2, 0x22, sizeof(uf2));
                                memcpy(uf2, gwMac, 6); memcpy(uf2 + 6, ownMac, 6); uf2[12] = 0x08; uf2[13] = 0x00;
                                memset(&utx2, 0, sizeof(utx2));
                                utx2.TxImmedLen = 14; utx2.TxImmedPtr = uf2;
                                utx2.TxDataCount = 1;
                                utx2.TxDataBlk[0].TxPtrType = 1; utx2.TxDataBlk[0].TxDataLen = 84; utx2.TxDataBlk[0].TxDataPtr = uf2 + 14;
                                g_ndis_tcpip_mode = 1; g_ndis_tcpip_late = 1; g_ndis_ind_enabled = 1;
                                posts0 = g_sem_posts; open0 = g_sem_open;
                                (void)Mt7922HostTestInjectData(apMac, ownMac, gwMac, 0x0800UL, ip, 64UL, 1UL);
                                (void)Mt7922HostTestInjectData(apMac, ownMac, gwMac, 0x0800UL, ip, 64UL, 1UL);
                                Mt7922HostTestLinkTick();
                                failures += Check("R0.9.11.0 TCP/IP that re-enables late: one frame per pass, the second waits",
                                    g_ndis_lk_calls == calls0 + 1UL);
                                g_ndis_ind_enabled = 1;                       /* TCP/IP switches on in its own context */
                                xr2 = NdisDriverStartXmit(&utx2, 0x00010002UL);
                                failures += Check("R0.9.11.0 /NACHMELDEN removed: TCP/IP's send does not deliver the waiting frame (without /NDISEIGEN), TUNE bit 0x20 ignored",
                                    xr2 == SUCCESS && g_ndis_lk_calls == calls0 + 1UL);
                                sreq.ulFlags = 0x20UL;
                                STA_CALL(MT7922_STA_OP_TUNE);
                                sreq.ulFlags = 0UL;
                                failures += Check("1.2 Test 1 TUNE 0x20 = Linux interrupt mask, accepted", (sres.ulTuneFlags & 0x20UL) == 0x20UL);
                                sreq.ulFlags = 0UL;
                                STA_CALL(MT7922_STA_OP_TUNE);
                                failures += Check("1.2 Test 1 TUNE 0x20 switched off again", (sres.ulTuneFlags & 0x20UL) == 0UL);
                                memset(&hp, 0, sizeof(hp));
                                hp.ulMagic = MT7922_HELPER_MAGIC; hp.ulOp = MT7922_HELPER_OP_REGISTER; hp.ulSem = 0x1234UL;
                                hst = CallSmallIoctl(MT7922_IOCTL_FUNCTION_HELPER, &hp, sizeof(hp));
                                failures += Check("R0.9.12.0 helper REGISTER is refused (rc 4) and opens no semaphore",
                                    (hst & RPERR) == 0 && hp.ulRc == 4UL && hp.ulState == 0UL && g_sem_open == open0);
                                for (k = 0UL; k < 3UL; ++k)
                                    (void)Mt7922HostTestInjectData(apMac, ownMac, gwMac, 0x0800UL, ip, 64UL, 1UL);
                                Mt7922HostTestLinkTick();
                                Mt7922HostTestLinkTick();
                                failures += Check("R0.9.12.0 frames left waiting ('gesperrt') never post a semaphore from timer/interrupt context",
                                    g_sem_posts == posts0);
                                calls0 = g_ndis_lk_calls;
                                g_ndis_ind_enabled = 1;
                                memset(&hp, 0, sizeof(hp));
                                hp.ulMagic = MT7922_HELPER_MAGIC; hp.ulOp = MT7922_HELPER_OP_KICK;
                                hst = CallSmallIoctl(MT7922_IOCTL_FUNCTION_HELPER, &hp, sizeof(hp));
                                failures += Check("R0.9.12.0 KICK no longer services rings or indicates to TCP/IP at task time",
                                    (hst & RPERR) == 0 && hp.ulRc == 0UL && g_ndis_lk_calls == calls0 && hp.ulFrames == 0UL);
                                g_ndis_tcpip_mode = 0; g_ndis_tcpip_late = 0; g_ndis_ind_enabled = 1;
                                Mt7922HostTestLinkTick();                     /* the timer delivers what waited */
                                memset(&li, 0, sizeof(li));
                                hst = CallSmallIoctl(MT7922_IOCTL_FUNCTION_LINKINFO, &li, sizeof(li));
                                failures += Check("R0.9.11.0 LINKINFO: held link, SSID, channel, byte counters, helper off, no lock needed",
                                    (hst & RPERR) == 0 && li.ulMagic == MT7922_LINK_INFO_MAGIC &&
                                    li.ulState == MT7922_LINK_STATE_CONNECTED && li.ulChannel != 0UL &&
                                    li.ulSsidLength != 0UL && li.ulRxBytes != 0UL && li.ulRxFrames != 0UL &&
                                    li.ulHelperState == 0UL && li.ulHelperFrames == 0UL && g_ndis_lk_calls > calls0);
                                hst = CallSmallIoctl(MT7922_IOCTL_FUNCTION_LINKINFO, &li, 100U);
                                failures += Check("R0.9.11.0 LINKINFO with the wrong size is refused", (hst & RPERR) != 0);
                                hp.ulOp = MT7922_HELPER_OP_UNREGISTER;
                                (void)CallSmallIoctl(MT7922_IOCTL_FUNCTION_HELPER, &hp, sizeof(hp));
                                failures += Check("R0.9.12.0 helper UNREGISTER stays harmless", hp.ulRc == 0UL && hp.ulState == 0UL);
                                for (k = 0UL; k < 70UL; ++k) Mt7922HostTestLinkTick();
                                (void)Mt7922HostTestInjectData(apMac, ownMac, gwMac, 0x0800UL, ip, 64UL, 1UL);
                                Mt7922HostTestLinkTick();
                                Mt7922HostTestSpeed(&sp);
                                failures += Check("R0.9.10.0 latency counters: clock calibrated on the timer tick, RX samples taken, 128 TX0 slots (1.0)",
                                    sp.ulTscPerTick != 0UL && sp.ulRxLatCount >= 1UL && sp.ulTx0Slots == 128UL &&
                                    sp.ulRxLatMax >= sp.ulRxLatSum / sp.ulRxLatCount && sp.ulHelperFrames == 0UL);
                            }
                            {   /* R0.9.12.0: /NDISEIGEN - own NDIS receive path (A1 query + delivery, A2 ReceiveChain) */
                                static MT7922_SPEED_INFO sp;
                                static MT7922_LINK_INFO li;
                                static UCHAR uf3[98];
                                struct TxBufDesc utx3;
                                ULONG lk0, ch0, k, p0, p1, tao0, pollOff0, hits0, rel0, stale0, fb0;
                                int xr3;
                                USHORT hst;
                                memset(uf3, 0x33, sizeof(uf3));
                                memcpy(uf3, gwMac, 6); memcpy(uf3 + 6, ownMac, 6); uf3[12] = 0x08; uf3[13] = 0x00;
                                memset(&utx3, 0, sizeof(utx3));
                                utx3.TxImmedLen = 14; utx3.TxImmedPtr = uf3;
                                utx3.TxDataCount = 1;
                                utx3.TxDataBlk[0].TxPtrType = 1; utx3.TxDataBlk[0].TxDataLen = 84; utx3.TxDataBlk[0].TxDataPtr = uf3 + 14;
                                failures += Check("R0.9.12.0 switches: /NDISEIGEN = A1+A2, /NDISEIGEN:1 = A1, exact tokens (no /NDISEIGENX, :2 not built)",
                                    Mt7922HostTestEigenParse("C:\\OS2\\BOOT\\MT7922.SYS /NDIS /NDISEIGEN") == 2UL &&
                                    Mt7922HostTestEigenParse("/VERBOSE /NDISEIGEN:1") == 1UL &&
                                    Mt7922HostTestEigenParse("/NDIS /VERBOSE") == 0UL &&
                                    Mt7922HostTestEigenParse("/NDISEIGENX /NDISEIGEN:2") == 0UL &&
                                    Mt7922HostTestEigenParse(0) == 0UL);
                                Mt7922HostTestSpeed(&sp);
                                failures += Check("R0.9.12.0 without the switch: level 0, no ReceiveChain, no GetInfo, no GDT selectors",
                                    (sp.ulEigenMode & MT7922_EIGEN_LEVEL_MASK) == 0UL && g_chain_calls == 0UL &&
                                    g_info_calls == 0UL && g_gdt_alloc_calls == 0UL && sp.ulChainFrames == 0UL &&
                                    NdisDriverReleaseRx(3U) == SUCCESS && ((sp.ulEigenMode >> MT7922_EIGEN_STALE_SHIFT) & 0xFFUL) == 0UL);
                                /* ---- A2: ReceiveChain ---- */
                                g_ndis_tcpip_mode = 0; g_ndis_tcpip_late = 0; g_ndis_ind_enabled = 1;
                                Mt7922HostTestEigenSet(2UL);
                                Mt7922HostTestSpeed(&sp);
                                failures += Check("R0.9.12.0 /NDISEIGEN: 5 GDT selectors allocated once, mapped over the 128 slots (4 x 28 + 16, each below 64 KiB)",
                                    g_gdt_alloc_calls == 1UL && g_gdt_alloc_count == 5UL && g_gdt_map_calls == 5UL &&
                                    g_gdt_map_size[0] == 28UL * 2316UL && g_gdt_map_size[3] == 28UL * 2316UL &&
                                    g_gdt_map_size[4] == 16UL * 2316UL && g_gdt_map_sel[4] == 0x1020UL &&
                                    (sp.ulEigenMode & 0xFUL) == (2UL | MT7922_EIGEN_SEL_READY | MT7922_EIGEN_SEL_ALLOC));
                                lk0 = g_ndis_lk_calls; ch0 = g_chain_calls;
                                g_chain_rc = WAIT_FOR_RELEASE;
                                (void)Mt7922HostTestInjectData(apMac, ownMac, gwMac, 0x0800UL, ip, 64UL, 1UL);
                                (void)Mt7922HostTestInjectData(apMac, ownMac, gwMac, 0x0800UL, ip, 64UL, 1UL);
                                Mt7922HostTestLinkTick();
                                Mt7922HostTestSpeed(&sp);
                                failures += Check("R0.9.12.0 A2: two frames by ReceiveChain without copy (one block = whole frame from the slot), TCP/IP holds both",
                                    g_chain_calls == ch0 + 2UL && g_ndis_lk_calls == lk0 && g_chain_desc_ok == 2UL &&
                                    g_chain_data_ok == 2UL && g_chain_last_len == 78UL && sp.ulChainFrames == 2UL &&
                                    sp.ulChainWait == 2UL && ((sp.ulEigenMode >> MT7922_EIGEN_HELD_SHIFT) & 0xFFUL) == 2UL);
                                failures += Check("R0.9.12.0 A1: GetInfo calibrated once (off 0, on 1 -> mode 1)",
                                    ((sp.ulEigenMode >> MT7922_EIGEN_INFO_SHIFT) & 3UL) == 1UL && Mt7922HostTestEigenInfoRaw() == 0x100UL);
                                p0 = g_chain_pos[ch0]; p1 = g_chain_pos[ch0 + 1UL];
                                Mt7922HostTestLinkTick();
                                Mt7922HostTestSpeed(&sp);
                                failures += Check("R0.9.12.0 held frames stay held across timer ticks (slot not reused, not freed)",
                                    p0 != p1 && p0 < 96UL && p1 < 96UL && ((sp.ulEigenMode >> MT7922_EIGEN_HELD_SHIFT) & 0xFFUL) == 2UL);
                                (void)NdisDriverReleaseRx((USHORT)p0);
                                Mt7922HostTestSpeed(&sp);
                                rel0 = sp.ulChainReleased;
                                (void)NdisDriverReleaseRx((USHORT)p0);
                                (void)NdisDriverReleaseRx(200U);
                                Mt7922HostTestSpeed(&sp);
                                failures += Check("R0.9.12.0 ReceiveRelease frees exactly that slot at once; a second release and a foreign handle are only counted",
                                    rel0 == 1UL && sp.ulChainReleased == 1UL && ((sp.ulEigenMode >> MT7922_EIGEN_HELD_SHIFT) & 0xFFUL) == 1UL &&
                                    ((sp.ulEigenMode >> MT7922_EIGEN_STALE_SHIFT) & 0xFFUL) == 2UL);
                                (void)NdisDriverReleaseRx((USHORT)p1);
                                ch0 = g_chain_calls;
                                g_chain_rc = SUCCESS;
                                (void)Mt7922HostTestInjectData(apMac, ownMac, gwMac, 0x0800UL, ip, 64UL, 1UL);
                                Mt7922HostTestLinkTick();
                                g_chain_rc = FRAME_NOT_RECOGNIZED;
                                (void)Mt7922HostTestInjectData(apMac, ownMac, gwMac, 0x0800UL, ip, 64UL, 1UL);
                                Mt7922HostTestLinkTick();
                                Mt7922HostTestSpeed(&sp);
                                failures += Check("R0.9.12.0 ReceiveChain answered SUCCESS (copied) or refused: slot freed at once, nothing held",
                                    g_chain_calls == ch0 + 2UL && sp.ulChainWait == 2UL && sp.ulChainReleased == 2UL &&
                                    ((sp.ulEigenMode >> MT7922_EIGEN_HELD_SHIFT) & 0xFFUL) == 0UL);
                                /* hold limit: at most 24 slots lent, the rest goes the ReceiveLookahead way */
                                g_chain_rc = WAIT_FOR_RELEASE;
                                lk0 = g_ndis_lk_calls; ch0 = g_chain_calls; fb0 = sp.ulEigenMisc >> 16;
                                for (k = 0UL; k < 30UL; ++k)
                                    (void)Mt7922HostTestInjectData(apMac, ownMac, gwMac, 0x0800UL, ip, 64UL, 1UL);
                                Mt7922HostTestLinkTick();
                                Mt7922HostTestLinkTick();
                                Mt7922HostTestSpeed(&sp);
                                failures += Check("R0.9.12.0 hold limit: 24 frames lent to TCP/IP, 6 by ReceiveLookahead (counted as fallback), none lost",
                                    g_chain_calls == ch0 + 24UL && g_ndis_lk_calls == lk0 + 6UL &&
                                    ((sp.ulEigenMode >> MT7922_EIGEN_HELD_SHIFT) & 0xFFUL) == 24UL &&
                                    ((sp.ulEigenMode >> MT7922_EIGEN_HELDMAX_SHIFT) & 0xFFUL) == 24UL &&
                                    (sp.ulEigenMisc >> 16) == fb0 + 6UL);
                                for (k = 0UL; k < 24UL; ++k) (void)NdisDriverReleaseRx((USHORT)g_chain_pos[ch0 + k]);
                                ch0 = g_chain_calls;
                                (void)Mt7922HostTestInjectData(apMac, ownMac, gwMac, 0x0800UL, ip, 64UL, 1UL);
                                Mt7922HostTestLinkTick();
                                Mt7922HostTestSpeed(&sp);
                                failures += Check("R0.9.12.0 after all releases the pool is whole again: next frame by ReceiveChain",
                                    sp.ulChainReleased == 26UL && g_chain_calls == ch0 + 1UL &&
                                    ((sp.ulEigenMode >> MT7922_EIGEN_HELD_SHIFT) & 0xFFUL) == 1UL);
                                (void)NdisDriverReleaseRx((USHORT)g_chain_pos[ch0]);
                                /* ---- A1: query + delivery at more occasions ---- */
                                g_chain_rc = SUCCESS;
                                g_ndis_tcpip_mode = 1; g_ndis_tcpip_late = 1; g_ndis_ind_enabled = 1;
                                ch0 = g_chain_calls;
                                Mt7922HostTestSpeed(&sp);
                                hits0 = sp.ulPollHits; pollOff0 = sp.ulEigenMisc & 0xFFFFUL;
                                (void)Mt7922HostTestInjectData(apMac, ownMac, gwMac, 0x0800UL, ip, 64UL, 1UL);
                                (void)Mt7922HostTestInjectData(apMac, ownMac, gwMac, 0x0800UL, ip, 64UL, 1UL);
                                Mt7922HostTestLinkTick();
                                g_ndis_ind_enabled = 0;
                                tao0 = g_tao_calls;
                                xr3 = NdisDriverStartXmit(&utx3, 0x00010002UL);
                                Mt7922HostTestSpeed(&sp);
                                failures += Check("R0.9.12.0 A1: TCP/IP still off - the send only asks GetInfo (no TestAndOff), the frame keeps waiting",
                                    xr3 == SUCCESS && g_chain_calls == ch0 + 1UL && g_tao_calls == tao0 &&
                                    (sp.ulEigenMisc & 0xFFFFUL) == pollOff0 + 1UL);
                                g_ndis_ind_enabled = 1;                       /* TCP/IP switches on in its own context */
                                xr3 = NdisDriverStartXmit(&utx3, 0x00010002UL);
                                Mt7922HostTestSpeed(&sp);
                                failures += Check("R0.9.12.0 A1: TCP/IP switched on - its next send delivers the waiting frame at once (R0.9.11.0 waited for the timer)",
                                    xr3 == SUCCESS && g_chain_calls == ch0 + 2UL && sp.ulPollHits == hits0 + 1UL);
                                g_chain_rc = WAIT_FOR_RELEASE;
                                ch0 = g_chain_calls;
                                g_ndis_ind_enabled = 1;                       /* TCP/IP on: one frame, then off again */
                                (void)Mt7922HostTestInjectData(apMac, ownMac, gwMac, 0x0800UL, ip, 64UL, 1UL);
                                (void)Mt7922HostTestInjectData(apMac, ownMac, gwMac, 0x0800UL, ip, 64UL, 1UL);
                                Mt7922HostTestLinkTick();
                                g_ndis_ind_enabled = 1;
                                (void)NdisDriverReleaseRx((USHORT)g_chain_pos[ch0]);
                                Mt7922HostTestSpeed(&sp);
                                failures += Check("R0.9.12.0 A1: a ReceiveRelease also delivers the next waiting frame",
                                    g_chain_calls == ch0 + 2UL && sp.ulPollHits == hits0 + 2UL &&
                                    ((sp.ulEigenMode >> MT7922_EIGEN_HELD_SHIFT) & 0xFFUL) == 1UL);
                                (void)NdisDriverReleaseRx((USHORT)g_chain_pos[ch0 + 1UL]);
                                g_ndis_tcpip_mode = 0; g_ndis_tcpip_late = 0; g_ndis_ind_enabled = 1;
                                g_chain_rc = SUCCESS;
                                /* GetInfo polarity: inverted is learned, a constant value is not trusted */
                                Mt7922HostTestEigenInfoReset(); g_info_mode = 1;
                                (void)Mt7922HostTestInjectData(apMac, ownMac, gwMac, 0x0800UL, ip, 64UL, 1UL);
                                Mt7922HostTestLinkTick();
                                Mt7922HostTestSpeed(&sp);
                                failures += Check("R0.9.12.0 A1: inverted GetInfo answer recognised (mode 2)",
                                    ((sp.ulEigenMode >> MT7922_EIGEN_INFO_SHIFT) & 3UL) == 2UL);
                                Mt7922HostTestEigenInfoReset(); g_info_mode = 2;
                                (void)Mt7922HostTestInjectData(apMac, ownMac, gwMac, 0x0800UL, ip, 64UL, 1UL);
                                Mt7922HostTestLinkTick();
                                g_ndis_tcpip_mode = 1; g_ndis_tcpip_late = 1; g_ndis_ind_enabled = 1;
                                (void)Mt7922HostTestInjectData(apMac, ownMac, gwMac, 0x0800UL, ip, 64UL, 1UL);
                                (void)Mt7922HostTestInjectData(apMac, ownMac, gwMac, 0x0800UL, ip, 64UL, 1UL);
                                Mt7922HostTestLinkTick();
                                ch0 = g_chain_calls; tao0 = g_tao_calls;
                                Mt7922HostTestSpeed(&sp); pollOff0 = sp.ulEigenMisc & 0xFFFFUL;
                                g_ndis_ind_enabled = 1;                       /* TCP/IP switched on again */
                                xr3 = NdisDriverStartXmit(&utx3, 0x00010002UL);
                                Mt7922HostTestSpeed(&sp);
                                failures += Check("R0.9.12.0 A1: constant GetInfo is not trusted (mode 3) - the send falls back to TestAndOff and delivers",
                                    ((sp.ulEigenMode >> MT7922_EIGEN_INFO_SHIFT) & 3UL) == 3UL && g_tao_calls > tao0 &&
                                    g_chain_calls == ch0 + 1UL && (sp.ulEigenMisc & 0xFFFFUL) == pollOff0);
                                g_ndis_tcpip_mode = 0; g_ndis_tcpip_late = 0; g_ndis_ind_enabled = 1;
                                g_info_mode = 0; Mt7922HostTestEigenInfoReset();
                                /* /NDISEIGEN:1 = A1 only */
                                Mt7922HostTestEigenSet(1UL);
                                lk0 = g_ndis_lk_calls; ch0 = g_chain_calls;
                                (void)Mt7922HostTestInjectData(apMac, ownMac, gwMac, 0x0800UL, ip, 64UL, 1UL);
                                Mt7922HostTestLinkTick();
                                Mt7922HostTestSpeed(&sp);
                                failures += Check("R0.9.12.0 /NDISEIGEN:1: ReceiveLookahead as before, no ReceiveChain, GetInfo calibrated",
                                    g_ndis_lk_calls == lk0 + 1UL && g_chain_calls == ch0 &&
                                    (sp.ulEigenMode & (MT7922_EIGEN_LEVEL_MASK | MT7922_EIGEN_SEL_READY)) == 1UL &&
                                    ((sp.ulEigenMode >> MT7922_EIGEN_INFO_SHIFT) & 3UL) == 1UL);
                                /* no GDT selectors: ReceiveLookahead stays */
                                Mt7922HostTestEigenDropSel(); g_gdt_alloc_fail = 1UL;
                                Mt7922HostTestEigenSet(2UL);
                                lk0 = g_ndis_lk_calls; ch0 = g_chain_calls; fb0 = sp.ulEigenMisc >> 16;
                                (void)Mt7922HostTestInjectData(apMac, ownMac, gwMac, 0x0800UL, ip, 64UL, 1UL);
                                Mt7922HostTestLinkTick();
                                Mt7922HostTestSpeed(&sp);
                                failures += Check("R0.9.12.0 /NDISEIGEN without GDT selectors: frame by ReceiveLookahead, counted as fallback",
                                    g_ndis_lk_calls == lk0 + 1UL && g_chain_calls == ch0 && (sp.ulEigenMisc >> 16) == fb0 + 1UL &&
                                    (sp.ulEigenMode & (MT7922_EIGEN_SEL_READY | MT7922_EIGEN_SEL_ALLOC)) == 0UL);
                                g_gdt_alloc_fail = 0UL;
                                Mt7922HostTestEigenSet(2UL);
                                /* link down while TCP/IP holds frames */
                                g_chain_rc = WAIT_FOR_RELEASE;
                                ch0 = g_chain_calls;
                                (void)Mt7922HostTestInjectData(apMac, ownMac, gwMac, 0x0800UL, ip, 64UL, 1UL);
                                (void)Mt7922HostTestInjectData(apMac, ownMac, gwMac, 0x0800UL, ip, 64UL, 1UL);
                                Mt7922HostTestLinkTick();
                                Mt7922HostTestSpeed(&sp); stale0 = (sp.ulEigenMode >> MT7922_EIGEN_STALE_SHIFT) & 0xFFUL;
                                Mt7922HostTestEigenFlush();
                                (void)NdisDriverReleaseRx((USHORT)g_chain_pos[ch0]);
                                memset(&li, 0, sizeof(li));
                                hst = CallSmallIoctl(MT7922_IOCTL_FUNCTION_LINKINFO, &li, sizeof(li));
                                Mt7922HostTestSpeed(&sp);
                                failures += Check("R0.9.12.0 link down with 2 frames held: counted, nothing held afterwards, the late release is only counted",
                                    g_chain_calls == ch0 + 2UL && (hst & RPERR) == 0 && li.ulChainHeldAtFlush == 2UL &&
                                    ((sp.ulEigenMode >> MT7922_EIGEN_HELD_SHIFT) & 0xFFUL) == 0UL &&
                                    ((sp.ulEigenMode >> MT7922_EIGEN_STALE_SHIFT) & 0xFFUL) == stale0 + 1UL &&
                                    (sp.ulEigenMode & MT7922_EIGEN_SEL_READY) == 0UL);
                                failures += Check("R0.9.12.0 LINKINFO carries the counters for the status window (mode, ReceiveChain, delivered at once, fallback)",
                                    (li.ulEigenMode & MT7922_EIGEN_LEVEL_MASK) == 2UL && li.ulChainFrames == sp.ulChainFrames &&
                                    li.ulPollHits == sp.ulPollHits && li.ulPollHits >= 3UL && li.ulChainFallback >= 7UL &&
                                    li.ulPollOff >= 1UL && li.ulHelperFrames == 0UL);
                                Mt7922HostTestEigenSet(2UL);
                                Mt7922HostTestSpeed(&sp);
                                failures += Check("R0.9.12.0 the next link maps the selectors again (no new allocation)",
                                    (sp.ulEigenMode & MT7922_EIGEN_SEL_READY) != 0UL && g_gdt_alloc_calls == 3UL);
                                /* back to R0.9.11.0 behaviour */
                                Mt7922HostTestEigenSet(0UL);
                                g_chain_rc = SUCCESS;
                                lk0 = g_ndis_lk_calls; ch0 = g_chain_calls;
                                (void)Mt7922HostTestInjectData(apMac, ownMac, gwMac, 0x0800UL, ip, 64UL, 1UL);
                                Mt7922HostTestLinkTick();
                                failures += Check("R0.9.12.0 switch off again: ReceiveLookahead only, no ReceiveChain",
                                    g_ndis_lk_calls == lk0 + 1UL && g_chain_calls == ch0);
                            }
                            {   /* R0.9.9.7: /KOHAERENT and /GANZRAHMEN (opt-in, held link) */
                                static MT7922_SPEED_INFO sp;
                                static UCHAR big[600];
                                ULONG skip0, ff0;
                                Put16(0x78, 0x0801);         /* No Snoop enabled by firmware/BIOS */
                                sreq.ulFlags = MT7922_STA_TUNE_COHERENT | MT7922_STA_TUNE_FULLLOOK;
                                STA_CALL(MT7922_STA_OP_TUNE);
                                sreq.ulFlags = 0UL;
                                Mt7922HostTestSpeed(&sp);
                                skip0 = sp.ulSyncSkipped; ff0 = sp.ulFullLookFrames;
                                sreq.ulDataLength = 60UL; memcpy(sreq.data, eth, 60U); sreq.ulTimeoutMs = 0UL;
                                STA_CALL(MT7922_STA_OP_DATA_TX); sreq.ulDataLength = 0UL;
                                memset(big, 0x5A, sizeof(big));
                                (void)Mt7922HostTestInjectData(apMac, ownMac, gwMac, 0x0800UL, big, 500UL, 1UL);
                                Mt7922HostTestLinkTick();
                                Mt7922HostTestSpeed(&sp);
                                failures += Check("R0.9.9.7 /KOHAERENT: PCIe No-Snoop cleared (DevCtl 0x0801 -> 0x0001), DMA sync without WBINVD",
                                    fwPacket.ulStatus == MT7922_FW_IOCTL_STATUS_OK &&
                                    (sp.ulCoherent & 7UL) == 7UL && Get16(0x78) == 0x0001U &&
                                    sp.ulPcieDevCtl == (0x0801UL | (0x0001UL << 16)) && sp.ulSyncSkipped > skip0);
                                failures += Check("R0.9.9.7 /GANZRAHMEN: a 514-byte frame goes to TCP/IP as one lookahead",
                                    sp.ulFullLookFrames == ff0 + 1UL);
                                sreq.ulFlags = 0UL;
                                STA_CALL(MT7922_STA_OP_TUNE);
                                Mt7922HostTestSpeed(&sp);
                                skip0 = sp.ulSyncSkipped;
                                sreq.ulDataLength = 60UL; memcpy(sreq.data, eth, 60U); sreq.ulTimeoutMs = 0UL;
                                STA_CALL(MT7922_STA_OP_DATA_TX); sreq.ulDataLength = 0UL;
                                Mt7922HostTestSpeed(&sp);
                                failures += Check("R0.9.9.7 TUNE 0: WBINVD again (default unchanged)",
                                    (sp.ulCoherent & 1UL) == 0UL && sp.ulSyncSkipped == skip0);
                            }
                            {   /* 1.2 Test 2: refused ICMP echo reply is retried for a short time inside the interrupt */
                                static MT7922_SPEED_INFO sp2;
                                static UCHAR echoRep[64], echoReq[64], other[64];
                                ULONG lk2, try2, ok2, fail2;
                                memset(echoRep, 0, sizeof(echoRep)); memset(echoReq, 0, sizeof(echoReq)); memset(other, 0x5A, sizeof(other));
                                echoRep[0] = 0x45U; echoRep[9] = 1U; echoRep[20] = 0U; echoRep[24] = 0x12U; echoRep[25] = 0x34U; echoRep[26] = 0U; echoRep[27] = 7U;
                                memcpy(echoReq, echoRep, sizeof(echoReq)); echoReq[20] = 8U;
                                sreq.ulFlags = MT7922_STA_TUNE_PINGSPIN;
                                STA_CALL(MT7922_STA_OP_TUNE);
                                failures += Check("1.2 Test 2: TUNE accepts PINGSPIN (0x40)", (sres.ulTuneFlags & MT7922_STA_TUNE_PINGSPIN) != 0UL);
                                Mt7922HostTestSetTscPer(2000UL);
                                g_ndis_tcpip_mode = 0; g_tao_on_after = 0UL; g_ndis_ind_enabled = 1;
                                Mt7922HostTestLinkTick();                      /* empty the queue */
                                Mt7922HostTestSpeed(&sp2);
                                try2 = sp2.ulPingSpinTry; ok2 = sp2.ulPingSpinOk; fail2 = sp2.ulPingSpinFail;
                                lk2 = g_ndis_lk_calls;
                                g_ndis_ind_enabled = 0; g_tao_on_after = g_tao_calls + 4UL;
                                (void)Mt7922HostTestInjectData(apMac, ownMac, gwMac, 0x0800UL, echoRep, 64UL, 1UL);
                                Mt7922HostTestIrqService();
                                Mt7922HostTestSpeed(&sp2);
                                failures += Check("1.2 Test 2: echo reply refused, TCP/IP switches on within the limit - delivered inside the interrupt, counted",
                                    g_ndis_lk_calls == lk2 + 1UL && sp2.ulPingSpinTry == try2 + 1UL && sp2.ulPingSpinOk == ok2 + 1UL &&
                                    sp2.ulPingSpinFail == fail2);
                                Mt7922HostTestSetTscPer(2000UL);                /* clears the rate limit */
                                g_tao_on_after = 0UL; g_ndis_ind_enabled = 0;
                                lk2 = g_ndis_lk_calls; try2 = sp2.ulPingSpinTry; ok2 = sp2.ulPingSpinOk; fail2 = sp2.ulPingSpinFail;
                                (void)Mt7922HostTestInjectData(apMac, ownMac, gwMac, 0x0800UL, echoRep, 64UL, 1UL);
                                Mt7922HostTestIrqService();
                                Mt7922HostTestSpeed(&sp2);
                                failures += Check("1.2 Test 2: TCP/IP stays off - limit reached, nothing delivered, frame waits for the timer as before",
                                    g_ndis_lk_calls == lk2 && sp2.ulPingSpinTry == try2 + 1UL && sp2.ulPingSpinFail == fail2 + 1UL &&
                                    sp2.ulPingSpinOk == ok2);
                                try2 = sp2.ulPingSpinTry;
                                Mt7922HostTestIrqService();                     /* second try at once: rate limit (once per 50 ms) */
                                Mt7922HostTestSpeed(&sp2);
                                failures += Check("1.2 Test 2: second retry within 50 ms is not made (rate limit, no flooding of the interrupt)",
                                    sp2.ulPingSpinTry == try2);
                                g_ndis_ind_enabled = 1;
                                Mt7922HostTestLinkTick();                       /* timer delivers the waiting reply */
                                failures += Check("1.2 Test 2: the waiting reply is delivered by the timer once TCP/IP is on",
                                    g_ndis_lk_calls == lk2 + 1UL);
                                Mt7922HostTestSetTscPer(2000UL);
                                try2 = sp2.ulPingSpinTry; lk2 = g_ndis_lk_calls;
                                g_ndis_ind_enabled = 0;
                                (void)Mt7922HostTestInjectData(apMac, ownMac, gwMac, 0x0800UL, echoReq, 64UL, 1UL);
                                (void)Mt7922HostTestInjectData(apMac, ownMac, gwMac, 0x0800UL, other, 64UL, 1UL);
                                Mt7922HostTestIrqService();
                                Mt7922HostTestSpeed(&sp2);
                                failures += Check("1.2 Test 2: only echo REPLIES are retried (echo request and other traffic are not)",
                                    sp2.ulPingSpinTry == try2 && g_ndis_lk_calls == lk2);
                                g_ndis_ind_enabled = 1;
                                Mt7922HostTestLinkTick();
                                Mt7922HostTestLinkTick();
                                Mt7922HostTestSetTscPer(2000UL);
                                try2 = sp2.ulPingSpinTry;
                                g_ndis_ind_enabled = 0;
                                (void)Mt7922HostTestInjectData(apMac, ownMac, gwMac, 0x0800UL, echoRep, 64UL, 1UL);
                                Mt7922HostTestLinkTick();                       /* timer context: never retried */
                                Mt7922HostTestSpeed(&sp2);
                                failures += Check("1.2 Test 2: the 32-ms timer never retries (only the interrupt service does)",
                                    sp2.ulPingSpinTry == try2);
                                g_ndis_ind_enabled = 1;
                                Mt7922HostTestLinkTick();
                                sreq.ulFlags = 0UL;
                                STA_CALL(MT7922_STA_OP_TUNE);
                                Mt7922HostTestSetTscPer(2000UL);
                                try2 = sp2.ulPingSpinTry;
                                g_ndis_ind_enabled = 0;
                                (void)Mt7922HostTestInjectData(apMac, ownMac, gwMac, 0x0800UL, echoRep, 64UL, 1UL);
                                Mt7922HostTestIrqService();
                                Mt7922HostTestSpeed(&sp2);
                                failures += Check("1.2 Test 2: TUNE without PINGSPIN - no retry (switch works)",
                                    sp2.ulPingSpinTry == try2 && (sres.ulTuneFlags & MT7922_STA_TUNE_PINGSPIN) == 0UL);
                                g_ndis_ind_enabled = 1;
                                Mt7922HostTestLinkTick();
                                Mt7922HostTestLinkTick();
                            }
                            {   /* R0.9.6.2: back-pressure instead of drops while TCP/IP is not taking frames */
                                ULONG k2, full0, calls0;
                                STA_CALL(MT7922_STA_OP_STATUS);
                                full0 = sres.ulRxDropFull;
                                g_ndis_ind_enabled = 0;
                                for (k2 = 0; k2 < 110UL; ++k2)
                                    (void)Mt7922HostTestInjectData(apMac, ownMac, gwMac, 0x0800UL, ip, 64UL, 1UL);
                                Mt7922HostTestLinkTick();
                                STA_CALL(MT7922_STA_OP_STATUS);
                                failures += Check("R0.9.6.2 FIFO full: frames stay in the data ring (back-pressure), nothing dropped",
                                    sres.ulRxEthPending == 94UL && sres.ulRxDropFull == full0 && sres.ulRxBackpressure >= 1UL);
                                calls0 = g_ndis_lk_calls;
                                g_ndis_ind_enabled = 1;
                                Mt7922HostTestLinkTick();
                                Mt7922HostTestLinkTick();
                                STA_CALL(MT7922_STA_OP_STATUS);
                                failures += Check("R0.9.6.2 after TCP/IP takes frames again: all 110 delivered (extra rounds within the tick)",
                                    g_ndis_lk_calls == calls0 + 110UL && sres.ulRxEthPending == 0UL &&
                                    sres.ulRxDropFull == full0 && sres.ulLinkRounds >= 1UL);
                            }
                            {   /* R0.9.9.8: shared packet pool low while the FIFO still has room
                                       (G14 TEMPO3: 2774 drops "full", back-pressure 0) */
                                static MT7922_SPEED_INFO sp;
                                ULONG k3, full1, bp1, calls2, freeNow, hold0, dp0, df0;
                                STA_CALL(MT7922_STA_OP_STATUS);
                                full1 = sres.ulRxDropFull; bp1 = sres.ulRxBackpressure;
                                Mt7922HostTestSpeed(&sp); hold0 = sp.ulRxPoolHold; dp0 = sp.ulRxDropPool; df0 = sp.ulRxDropFifo;
                                freeNow = Mt7922HostTestPoolGrab(122UL);     /* 6 free (128-slot pool) */
                                g_ndis_ind_enabled = 0;
                                for (k3 = 0; k3 < 20UL; ++k3)
                                    (void)Mt7922HostTestInjectData(apMac, ownMac, gwMac, 0x0800UL, ip, 64UL, 1UL);
                                Mt7922HostTestLinkTick();
                                STA_CALL(MT7922_STA_OP_STATUS);
                                Mt7922HostTestSpeed(&sp);
                                failures += Check("R0.9.9.8 pool low, FIFO not full: the drain stops at the headroom, frames stay in the ring, nothing dropped",
                                    freeNow == 6UL && sres.ulRxEthPending == 2UL && sres.ulRxDropFull == full1 &&
                                    sres.ulRxBackpressure > bp1 && sp.ulRxPoolHold > hold0 && sp.ulRxDropPool == dp0 &&
                                    sp.ulRxPoolMinFree <= 5UL);
                                Mt7922HostTestPoolRelease();
                                calls2 = g_ndis_lk_calls;
                                g_ndis_ind_enabled = 1;
                                Mt7922HostTestLinkTick();
                                Mt7922HostTestLinkTick();
                                STA_CALL(MT7922_STA_OP_STATUS);
                                Mt7922HostTestSpeed(&sp);
                                failures += Check("R0.9.9.8 slots free again: all 20 frames delivered, no pool or FIFO drop",
                                    g_ndis_lk_calls == calls2 + 20UL && sres.ulRxEthPending == 0UL &&
                                    sres.ulRxDropFull == full1 && sp.ulRxDropPool == dp0 && sp.ulRxDropFifo == df0);
                            }
                            {   /* R0.9.7.0: interrupt path (opt-in) */
                                ULONG calls1, eoi0;
                                int hr;
                                g_msi_fail = 0UL;
                                sreq.ulFlags = MT7922_STA_IRQ_ON;
                                STA_CALL(MT7922_STA_OP_IRQ);
                                sreq.ulFlags = 0UL;
                                STA_CALL(MT7922_STA_OP_STATUS);
                                failures += Check("R0.9.7.0 /IRQ: MSI allocated (IRQ 42), handler registered exclusive, PCIe MAC and WFDMA RX-done interrupts enabled",
                                    fwPacket.ulStatus == MT7922_FW_IOCTL_STATUS_OK && g_irq_set_calls == 1UL && g_irq_num == 42UL &&
                                    g_irq_shared == 0UL && g_irq_handler != 0 && (sres.ulIrqInfo & 0x7FFUL) == (42UL | 0x100UL | 0x200UL | 0x400UL) &&
                                    GetMmio32(0x10188UL) == 0xFFUL && GetMmio32(0xD4204UL) == 0x20000007UL &&
                                    (GetMmio32(0xD41F4UL) & 1UL) == 1UL);   /* 1.0 Test 5: + MCU_CMD, WAKE_RX_PCIE */
                                calls1 = g_ndis_lk_calls; eoi0 = g_irq_eoi;
                                g_ndis_ind_enabled = 1;
                                (void)Mt7922HostTestInjectData(apMac, ownMac, gwMac, 0x0800UL, ip, 64UL, 1UL);
                                (void)Mt7922HostTestInjectData(apMac, ownMac, gwMac, 0x0800UL, ip, 64UL, 1UL);
                                PutMmio32(0xD4200UL, 0x4UL);              /* RX ring 2 (data) done */
                                hr = g_irq_handler(0UL);
                                STA_CALL(MT7922_STA_OP_STATUS);
                                failures += Check("R0.9.7.0 interrupt: claimed (return 0), EOI, frames delivered without a timer tick, mask restored",
                                    hr == 0 && g_irq_eoi == eoi0 + 1UL && g_ndis_lk_calls == calls1 + 2UL &&
                                    sres.ulIrqOurs == 1UL && sres.ulIrqLastSta == 4UL && GetMmio32(0xD4204UL) == 0x20000007UL);
                                PutMmio32(0xD4200UL, 0UL);
                                hr = g_irq_handler(0UL);
                                STA_CALL(MT7922_STA_OP_STATUS);
                                failures += Check("R0.9.7.0 interrupt without our status bits: not claimed (return 1), counted as foreign",
                                    hr == 1 && sres.ulIrqForeign == 1UL && sres.ulIrqOurs == 1UL && g_irq_eoi == eoi0 + 1UL);
                                {   /* 1.0 Test 5: Linux mt792x_irq_tasklet - MCU_CMD with WAKE_RX_PCIE */
                                    MT7922_SPEED_INFO sp;
                                    PutMmio32(0xD41F0UL, 1UL);            /* MT_MCU_CMD: WAKE_RX_PCIE */
                                    PutMmio32(0xD4200UL, 0x20000000UL);   /* MT_INT_MCU_CMD only */
                                    hr = g_irq_handler(0UL);
                                    Mt7922HostTestSpeed(&sp);
                                    failures += Check("1.0 Test 5 interrupt: MCU_CMD claimed, MT_MCU_CMD read and written back, WAKE_RX_PCIE counted, mask restored",
                                        hr == 0 && sp.ulMcuCmdIrq == 1UL && sp.ulWakeRx == 1UL && sp.ulMcuCmdLast == 1UL &&
                                        GetMmio32(0xD41F0UL) == 1UL && GetMmio32(0xD4204UL) == 0x20000007UL);
                                    PutMmio32(0xD41F0UL, 0UL);
                                }
                                {   /* R0.9.8.0: re-arm watchdog */
                                    ULONG r0;
                                    STA_CALL(MT7922_STA_OP_STATUS);
                                    r0 = sres.ulIrqRearm;
                                    Mt7922HostTestLinkTick();         /* interrupt seen since last tick */
                                    PutMmio32(0xD4200UL, 0x4UL);      /* RX done pending, no interrupt */
                                    Mt7922HostTestLinkTick();
                                    Mt7922HostTestLinkTick();
                                    STA_CALL(MT7922_STA_OP_STATUS);
                                    failures += Check("R0.9.8.0 watchdog: RX done pending for 2 ticks without interrupt -> line re-armed (PCIe MAC 0xFF, RX-done mask 7)",
                                        sres.ulIrqRearm == r0 + 1UL && GetMmio32(0x10188UL) == 0xFFUL && GetMmio32(0xD4204UL) == 0x20000007UL);
                                    PutMmio32(0xD4200UL, 0UL);
                                    Mt7922HostTestLinkTick();
                                    Mt7922HostTestLinkTick();
                                    Mt7922HostTestLinkTick();
                                    STA_CALL(MT7922_STA_OP_STATUS);
                                    failures += Check("R0.9.8.0 watchdog: idle link (nothing pending) is not re-armed",
                                        sres.ulIrqRearm == r0 + 1UL);
                                }
                                sreq.ulFlags = MT7922_STA_IRQ_ON | MT7922_STA_IRQ_INVERT;
                                STA_CALL(MT7922_STA_OP_IRQ);
                                PutMmio32(0xD4200UL, 0x4UL);
                                hr = g_irq_handler(0UL);
                                failures += Check("R0.9.7.0 /IRQ:B swaps the return convention (claimed = 1), no second registration",
                                    hr == 1 && g_irq_set_calls == 1UL);
                                sreq.ulFlags = 0UL;
                                STA_CALL(MT7922_STA_OP_IRQ);
                                PutMmio32(0xD4200UL, 0x4UL);
                                hr = g_irq_handler(0UL);
                                STA_CALL(MT7922_STA_OP_STATUS);
                                failures += Check("R0.9.7.0 /IRQ:AUS: interrupts masked, a late interrupt is not claimed (convention B kept: 0), timer path unchanged",
                                    hr == 0 && GetMmio32(0xD4204UL) == 0UL && (sres.ulIrqInfo & 0x400UL) == 0UL);
                                PutMmio32(0xD4200UL, 0UL);
                                sreq.ulFlags = MT7922_STA_POWER_AWAKE;      /* R0.9.8.0 */
                                STA_CALL(MT7922_STA_OP_POWER);
                                sreq.ulFlags = 0UL;
                                STA_CALL(MT7922_STA_OP_STATUS);
                                failures += Check("R0.9.8.0 /WACH: KeepFullPwr 1 + PS profile 0 sent on the held link, reported as done",
                                    (sres.ulPowerInfo & 3UL) == 3UL && (sres.ulPowerInfo >> 16) == 0UL && sres.ulPersistent == 1UL);
                            }
                        }
                    }
                }
            }
            sreq.ulTimeoutMs = 200UL;
            STA_CALL(MT7922_STA_OP_HOLD);
            failures += Check("op13 HOLD keeps the session without deauth", fwPacket.ulStatus == MT7922_FW_IOCTL_STATUS_OK &&
                sres.ulSessionActive == 1UL && sres.ulDeauthSeen == 0UL);
            STA_CALL(MT7922_STA_OP_STOP);
            failures += Check("op13 STOP: Deauth (reason 3) sent, AP STA_REC removed, session closed",
                fwPacket.ulStatus == MT7922_FW_IOCTL_STATUS_OK && sres.ulSessionActive == 0UL &&
                sres.ulPersistent == 0UL &&
                sres.ulStage == MT7922_STA_STAGE_STOPPED &&
                g_mt7922_test_last_tx_frame[0] == 0xC0U && g_mt7922_test_last_tx_frame[24] == 3U &&
                g_mt7922_test_last_sta_rec[1] == 1U && g_mt7922_test_last_sta_rec[16] == 0U);
            STA_CALL(MT7922_STA_OP_EAPOL_RX);
            failures += Check("op13 sub-operations refuse without a session", fwPacket.ulStatus != MT7922_FW_IOCTL_STATUS_OK);
            {
                /* R0.9.9.3: WPA3 session - START with EXT_AUTH|PMF, SAE Commit and
                   Confirm through OP_AUTH, OP_ASSOC, IGTK, protected deauth. */
                static UCHAR commit[104], confirm[40];
                static const UCHAR rsn3[22] = {0x30,0x14,0x01,0x00,0x00,0x0F,0xAC,0x04,0x01,0x00,
                    0x00,0x0F,0xAC,0x04,0x01,0x00,0x00,0x0F,0xAC,0x08,0xC0,0x00};
                ULONG q, w3;
                memset(&fwPacket, 0, sizeof(fwPacket));
                fwPacket.ulMagic = MT7922_FW_IOCTL_MAGIC;
                fwPacket.ulVersion = MT7922_FW_IOCTL_VERSION;
                fwPacket.ulOperation = MT7922_FW_IOCTL_OP_RX_BEACON_SCAN;
                fwPacket.ulFwCommand = 6UL;
                fwPacket.ulTimeoutMs = 1000UL;
                CallFirmwareIoctl(&fwPacket, &requestStatus);
                sreq.ulDataLength = 22UL;
                memcpy(sreq.data, rsn3, 22U);
                sreq.ulFlags = MT7922_STA_FLAG_EXT_AUTH | MT7922_STA_FLAG_PMF;
                sreq.ulReserved[0] = 8UL;
                sreq.ulTimeoutMs = 300UL;
                sreq.ulKeyIndex = 0UL; sreq.ulKeyPairwise = 0UL;
                STA_CALL(MT7922_STA_OP_START);
                failures += Check("R0.9.9.3 START with EXT_AUTH: ROC granted, no Open System auth, stage SAE, session active",
                    fwPacket.ulStatus == MT7922_FW_IOCTL_STATUS_OK && sres.ulStage == MT7922_STA_STAGE_EXT_AUTH &&
                    sres.ulSessionActive == 1UL && sres.ulAuthTries == 0UL && sres.ulAssocSeen == 0UL &&
                    (sres.ulPowerInfo & 8UL) != 0UL && ((sres.ulPowerInfo >> 4) & 0xFUL) == 8UL);
                memset(commit, 0, sizeof(commit));
                commit[0] = 3U; commit[2] = 1U; commit[6] = 19U;
                for (q = 8UL; q < 104UL; ++q) commit[q] = (UCHAR)q;
                sreq.ulFlags = 0UL;
                sreq.ulDataLength = 104UL;
                memcpy(sreq.data, commit, 104U);
                sreq.ulKeyIndex = 1UL;
                STA_CALL(MT7922_STA_OP_AUTH);
                failures += Check("R0.9.9.3 OP_AUTH Commit: Auth frame alg 3 seq 1 to the BSSID, AP Commit (104 bytes) returned",
                    fwPacket.ulStatus == MT7922_FW_IOCTL_STATUS_OK &&
                    g_mt7922_test_last_tx_frame[0] == 0xB0U && memcmp(g_mt7922_test_last_tx_frame + 4, apMac, 6U) == 0 &&
                    memcmp(g_mt7922_test_last_tx_frame + 10, ownMac, 6U) == 0 &&
                    g_mt7922_test_last_tx_frame[24] == 3U && g_mt7922_test_last_tx_frame[26] == 1U &&
                    g_mt7922_test_last_tx_frame_len == 128UL && sres.ulEapolLength == 104UL &&
                    fwPacket.payload[hdr + sizeof(sres)] == 3U && fwPacket.payload[hdr + sizeof(sres) + 2] == 1U &&
                    fwPacket.payload[hdr + sizeof(sres) + 8] == (UCHAR)(8U ^ 1U) && sres.ulAuthStatus == 0UL);
                memset(confirm, 0, sizeof(confirm));
                confirm[0] = 3U; confirm[2] = 2U; confirm[6] = 1U;
                sreq.ulDataLength = 40UL;
                memcpy(sreq.data, confirm, 40U);
                sreq.ulKeyIndex = 2UL;
                STA_CALL(MT7922_STA_OP_AUTH);
                failures += Check("R0.9.9.3 OP_AUTH Confirm: AP Confirm kept from the Commit exchange (seq 2, send-confirm 1, 40 bytes)",
                    fwPacket.ulStatus == MT7922_FW_IOCTL_STATUS_OK && sres.ulEapolLength == 40UL &&
                    fwPacket.payload[hdr + sizeof(sres) + 2] == 2U && fwPacket.payload[hdr + sizeof(sres) + 6] == 1U &&
                    fwPacket.payload[hdr + sizeof(sres) + 8] == 0x5AU);
                sreq.ulDataLength = 22UL;
                memcpy(sreq.data, rsn3, 22U);
                sreq.ulKeyIndex = 0UL;
                sreq.ulFlags = MT7922_STA_FLAG_SAE_H2E;                  /* R0.9.9.4 */
                STA_CALL(MT7922_STA_OP_ASSOC);
                sreq.ulFlags = 0UL;
                failures += Check("R0.9.9.3 OP_ASSOC: Assoc Request with RSN AKM 8 + MFPC/MFPR, AID 1, connected (R0.9.9.4: H2E reported in bit 8)",
                    fwPacket.ulStatus == MT7922_FW_IOCTL_STATUS_OK && sres.ulStage == MT7922_STA_STAGE_CONNECTED &&
                    (sres.ulPowerInfo & 0x100UL) != 0UL &&
                    sres.ulAid == 1UL && g_mt7922_test_last_tx_frame[0] == 0x00U &&
                    memcmp(g_mt7922_test_last_tx_frame + g_mt7922_test_last_tx_frame_len - 22UL, rsn3, 22U) == 0);
                sreq.ulKeyPairwise = 1UL; sreq.ulKeyIndex = 0UL; sreq.ulKeyLength = 16UL;
                for (q = 0; q < 32UL; ++q) sreq.key[q] = (UCHAR)(0x40U + q);
                STA_CALL(MT7922_STA_OP_SET_KEY);
                sreq.ulKeyPairwise = 2UL; sreq.ulKeyIndex = 1UL | (4UL << 8); sreq.ulKeyLength = 32UL;
                STA_CALL(MT7922_STA_OP_SET_KEY);
                failures += Check("R0.9.9.3 SET_KEY IGTK: KEY_V2 (80) on wcid 19, CCMP GTK id 1 + BIP-CMAC-128 IGTK",
                    fwPacket.ulStatus == MT7922_FW_IOCTL_STATUS_OK &&
                    g_mt7922_test_last_sta_key[1] == 19U && g_mt7922_test_last_sta_key[8] == 0x11U &&
                    g_mt7922_test_last_sta_key[10] == 80U && g_mt7922_test_last_sta_key[13] == 2U &&
                    g_mt7922_test_last_sta_key[16] == 5U && g_mt7922_test_last_sta_key[18] == 1U &&
                    g_mt7922_test_last_sta_key[20] == 0x40U &&
                    g_mt7922_test_last_sta_key[52] == 10U && g_mt7922_test_last_sta_key[55] == 16U &&
                    g_mt7922_test_last_sta_key[56] == 0x50U && (sres.ulKeysInstalled & MT7922_STA_KEY_IGTK) != 0UL);
                sreq.ulKeyPairwise = 0UL; sreq.ulKeyIndex = 0UL; sreq.ulKeyLength = 0UL;
                memset(sreq.key, 0, sizeof(sreq.key));
                STA_CALL(MT7922_STA_OP_STOP);
                memcpy(&w3, g_mt7922_test_last_txwi + 12, 4U);
                failures += Check("R0.9.9.3 STOP with PMF: deauth sent protected (FC Protected, TXD3 PROTECT_FRAME)",
                    fwPacket.ulStatus == MT7922_FW_IOCTL_STATUS_OK && sres.ulSessionActive == 0UL &&
                    g_mt7922_test_last_tx_frame[0] == 0xC0U && (g_mt7922_test_last_tx_frame[1] & 0x40U) != 0U &&
                    (w3 & MT7922_CONNAC_TXD3_PROTECT_FRAME) != 0UL);
                sreq.ulFlags = 0UL; sreq.ulReserved[0] = 0UL;
                memcpy(sreq.data, rsn, 22U);
            }
            {
                /* R0.9.9.7: speed session on 5 GHz - WMM/HT/VHT elements of the
                   driver, 80 MHz from the AP's VHT Operation, QoS data, own
                   Block-Ack session (TID 0) and the AP's (reorder, BAR, DELBA). */
                static MT7922_SPEED_INFO sp;
                static const UCHAR gw7[6] = {0x02,0x11,0x22,0x33,0x44,0x66};
                static UCHAR fr[64], ipx[200], eth7[60];
                static const UCHAR apIes[] = {
                    45,26, 0xEF,0x01, 0x17, 0xFF,0xFF,0,0,0,0,0,0,0,0,0,0,0,0,0,0, 0,0, 0,0,0,0, 0,
                    61,22, 36,0x05,0,0,0,0, 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
                    191,12, 0xB0,0x01,0x80,0x03, 0xFA,0xFF,0,0, 0xFA,0xFF,0,0,
                    192,5, 1,42,0,0,0,
                    0xDD,24, 0x00,0x50,0xF2,0x02,0x01,0x01, 0,0, 3,0xA4,0,0, 0x27,0xA4,0,0, 0x42,0x43,0x5E,0, 0x62,0x32,0x2F,0 };
                ULONG k, n, t, pos, w3, w1, foundVht = 0UL, foundWtblHt = 0UL, phy = 0UL, got;
                const UCHAR *f;
                memset(&fwPacket, 0, sizeof(fwPacket));
                fwPacket.ulMagic = MT7922_FW_IOCTL_MAGIC;
                fwPacket.ulVersion = MT7922_FW_IOCTL_VERSION;
                fwPacket.ulOperation = MT7922_FW_IOCTL_OP_RX_BEACON_SCAN;
                fwPacket.ulFwCommand = 6UL;
                fwPacket.ulTimeoutMs = 1000UL;
                CallFirmwareIoctl(&fwPacket, &requestStatus);
                memcpy(g_mt7922_test_assoc_ies, apIes, sizeof(apIes));
                g_mt7922_test_assoc_ies_len = sizeof(apIes);
                sreq.ulChannel = 36UL;
                sreq.ulDataLength = 22UL;
                memcpy(sreq.data, rsn, 22U);
                sreq.ulFlags = MT7922_STA_FLAG_VHT | MT7922_STA_FLAG_BA | MT7922_STA_FLAG_BATX;
                sreq.ulTimeoutMs = 300UL;
                STA_CALL(MT7922_STA_OP_START);
                sreq.ulFlags = 0UL;
                f = g_mt7922_test_last_tx_frame;
                n = g_mt7922_test_last_tx_frame_len;
                /* find the elements behind the fixed Assoc Request fields */
                for (pos = 28UL, k = 0UL; pos + 2UL <= n; pos += 2UL + f[pos + 1]) {
                    if (f[pos] == 48U) k |= 1UL;
                    if (f[pos] == 45U && (k & 1UL) && f[pos + 2] == 0x6FU && f[pos + 3] == 0x01U) k |= 2UL;
                    if (f[pos] == 191U && (k & 2UL)) k |= 4UL;
                    if (f[pos] == 0xDDU && (k & 4UL) && f[pos + 5] == 0x02U && f[pos + 6] == 0x00U) k |= 8UL;
                }
                failures += Check("R0.9.9.7 Assoc Request: RSN, HT (LDPC, 40 MHz, SGI20/40), VHT, WMM last - built by the driver",
                    fwPacket.ulStatus == MT7922_FW_IOCTL_STATUS_OK && sres.ulStage == MT7922_STA_STAGE_CONNECTED &&
                    f[0] == 0x00U && k == 15UL);
                for (pos = 8UL; pos + 4UL <= g_mt7922_test_last_sta_rec_ap_len; pos += t) {
                    t = (ULONG)g_mt7922_test_last_sta_rec_ap[pos + 2] | ((ULONG)g_mt7922_test_last_sta_rec_ap[pos + 3] << 8);
                    if (t < 4UL) break;
                    if (g_mt7922_test_last_sta_rec_ap[pos] == 0x0AU && t == 16UL &&
                        g_mt7922_test_last_sta_rec_ap[pos + 8] == 0xFAU) foundVht = 1UL;
                    if (g_mt7922_test_last_sta_rec_ap[pos] == 0x15U) phy = g_mt7922_test_last_sta_rec_ap[pos + 6];
                    if (g_mt7922_test_last_sta_rec_ap[pos] == 0x0DU) {
                        ULONG w, wl;
                        for (w = pos + 12UL; w + 4UL <= pos + t; w += wl) {
                            wl = (ULONG)g_mt7922_test_last_sta_rec_ap[w + 2] | ((ULONG)g_mt7922_test_last_sta_rec_ap[w + 3] << 8);
                            if (wl < 4UL) break;
                            if (g_mt7922_test_last_sta_rec_ap[w] == 0x02U && g_mt7922_test_last_sta_rec_ap[w + 4] == 1U &&
                                g_mt7922_test_last_sta_rec_ap[w + 5] == 1U && g_mt7922_test_last_sta_rec_ap[w + 6] == 3U &&
                                g_mt7922_test_last_sta_rec_ap[w + 7] == 5U) foundWtblHt |= 1UL;
                            if (g_mt7922_test_last_sta_rec_ap[w] == 0x03U && g_mt7922_test_last_sta_rec_ap[w + 6] == 1U)
                                foundWtblHt |= 2UL;
                        }
                    }
                }
                failures += Check("R0.9.9.7 STA_REC after Assoc: QoS, HT+VHT (PHY 0x38), STA_REC_VHT with the AP's map, WTBL_HT (LDPC, 64K, 4 us) + WTBL_VHT",
                    g_mt7922_test_last_sta_rec_ap[8 + 12 + 1] != 0U && foundVht && phy == 0x38UL && foundWtblHt == 3UL);
                failures += Check("R0.9.9.7 BSS RLM: 80 MHz (CMD_CBW_80MHZ), center 42, SCA",
                    g_mt7922_test_last_rlm[4 + 4] == 36U && g_mt7922_test_last_rlm[4 + 5] == 42U &&
                    g_mt7922_test_last_rlm[4 + 7] == 2U && g_mt7922_test_last_rlm[4 + 12] == 1U);
                Mt7922HostTestSpeed(&sp);
                failures += Check("R0.9.9.7 SPEED: QoS+HT+VHT+BA+BATX negotiated, AP WMM/HT/VHT/ops seen, 80 MHz, 2 streams",
                    sp.ulMagic == MT7922_SPEED_MAGIC && sp.ulSessFlags == 0x3FUL && (sp.ulApCaps & 0xFFFFUL) == 0x1FUL &&
                    sp.ulBandwidth == 2UL && sp.ulCenter == 42UL && sp.ulApNss == 2UL && (sres.ulPowerInfo & 4UL) != 0UL);
                failures += Check("R0.9.13.0 Linux parity: BSS_INFO with phymode A|AN|AC (0x31) + UNI_BSS_INFO_QBSS qos=1, SET_EDCA_PARMS sent",
                    (sp.ulApCaps & (MT7922_SPEED_BSS_FIX | MT7922_SPEED_EDCA_SENT)) ==
                        (MT7922_SPEED_BSS_FIX | MT7922_SPEED_EDCA_SENT) &&
                    (sp.ulApCaps & (MT7922_SPEED_EDCA_FAIL | MT7922_SPEED_BSS_OLD)) == 0UL &&
                    g_mt7922_test_last_bss_qbss[4 + 25] == 0x31U && g_mt7922_test_last_bss_qbss[36] == 15U &&
                    g_mt7922_test_last_bss_qbss[38] == 8U && g_mt7922_test_last_bss_qbss[40] == 1U);
                sreq.ulKeyPairwise = 1UL; sreq.ulKeyIndex = 0UL; sreq.ulKeyLength = 16UL;
                for (k = 0; k < 32UL; ++k) sreq.key[k] = (UCHAR)(0x40U + k);
                STA_CALL(MT7922_STA_OP_SET_KEY);
                sreq.ulKeyPairwise = 0UL; sreq.ulKeyIndex = 1UL; sreq.ulKeyLength = 16UL;
                STA_CALL(MT7922_STA_OP_SET_KEY);
                sreq.ulKeyPairwise = 0UL; sreq.ulKeyIndex = 0UL; sreq.ulKeyLength = 0UL;
                memset(eth7, 0, sizeof(eth7));
                memcpy(eth7, gw7, 6U); memcpy(eth7 + 6, ownMac, 6U); eth7[12] = 0x08U; eth7[13] = 0x00U;
                sreq.ulDataLength = 60UL; memcpy(sreq.data, eth7, 60U); sreq.ulTimeoutMs = 0UL;
                STA_CALL(MT7922_STA_OP_DATA_TX);
                memcpy(&w3, g_mt7922_test_last_data_txwi + 12, 4U);
                memcpy(&w1, g_mt7922_test_last_data_txwi + 4, 4U);
                failures += Check("R0.9.9.7 DATA_TX: QoS Data (26-byte header, TID 0), own SN 0 (SN_VALID), still BA_DISABLE before the session",
                    fwPacket.ulStatus == MT7922_FW_IOCTL_STATUS_OK && sres.ulLinkState == MT7922_STA_LINK_UP &&
                    g_mt7922_test_last_data_frame[0] == 0x88U && g_mt7922_test_last_data_frame[24] == 0U &&
                    g_mt7922_test_last_data_frame[26] == 0xAAU && g_mt7922_test_last_data_len == 80UL &&
                    ((w1 >> 11) & 0x1FUL) == 13UL && (w3 & 0x80000000UL) != 0UL && ((w3 >> 16) & 0xFFFUL) == 0UL &&
                    (w3 & 0x10000000UL) != 0UL);
                /* the DATA_TX op ends with DmaBaService: our ADDBA Request */
                Mt7922HostTestSpeed(&sp);
                f = g_mt7922_test_last_tx_frame;
                failures += Check("R0.9.9.7 own ADDBA Request after the first data frame: TID 0, immediate, 64 frames, SSN 1",
                    f[0] == 0xD0U && f[24] == 3U && f[25] == 0U && f[26] == 1U &&
                    (f[27] | (f[28] << 8)) == (0x0002U | (64U << 6)) && (f[31] | (f[32] << 8)) == (1U << 4) &&
                    sp.ulBaTxState == 1UL && sp.ulBaTxReqSent == 1UL);
                /* AP accepts with 32 frames */
                memset(fr, 0, sizeof(fr));
                fr[0] = 0xD0U;
                memcpy(fr + 4, ownMac, 6U); memcpy(fr + 10, apMac, 6U); memcpy(fr + 16, apMac, 6U);
                fr[24] = 3U; fr[25] = 1U; fr[26] = 1U; fr[27] = 0U; fr[28] = 0U;
                fr[29] = (UCHAR)(0x0002U | (32U << 6)); fr[30] = (UCHAR)((0x0002U | (32U << 6)) >> 8);
                (void)Mt7922HostTestInjectFrame(fr, 33UL, 0UL);
                k = g_mt7922_test_sta_ba_seen;
                sreq.ulDataLength = 0UL;
                STA_CALL(MT7922_STA_OP_STATUS);
                Mt7922HostTestSpeed(&sp);
                failures += Check("R0.9.9.7 AP's ADDBA Response: STA_REC_BA originator TID 0, SSN 1, window 32 sent without waiting",
                    g_mt7922_test_sta_ba_seen == k + 1UL && g_mt7922_test_last_sta_ba[8] == 0x06U &&
                    g_mt7922_test_last_sta_ba[12] == 0U && g_mt7922_test_last_sta_ba[13] == MT7922_CONNAC_BA_ORIGINATOR &&
                    g_mt7922_test_last_sta_ba[15] == 1U && g_mt7922_test_last_sta_ba[16] == 1U &&
                    g_mt7922_test_last_sta_ba[18] == 32U && sp.ulBaTxState == 2UL && sp.ulBaTxWin == 32UL &&
                    sp.ulQ17NoWait >= 1UL);
                sreq.ulDataLength = 60UL; memcpy(sreq.data, eth7, 60U);
                STA_CALL(MT7922_STA_OP_DATA_TX);
                memcpy(&w3, g_mt7922_test_last_data_txwi + 12, 4U);
                Mt7922HostTestSpeed(&sp);
                failures += Check("R0.9.9.7 QoS data in the session: BA_DISABLE cleared (A-MPDU allowed), SN 1, counted",
                    (w3 & 0x10000000UL) == 0UL && ((w3 >> 16) & 0xFFFUL) == 1UL &&
                    g_mt7922_test_last_data_frame[22] == 0x10U && sp.ulTxAgg == 1UL && sp.ulTxQos == 2UL);
                /* AP's ADDBA Request: TID 0, 64 frames, SSN 4 -> we take 64 (1.0) (the test injector writes SN 0..15) */
                memset(fr, 0, sizeof(fr));
                fr[0] = 0xD0U;
                memcpy(fr + 4, ownMac, 6U); memcpy(fr + 10, apMac, 6U); memcpy(fr + 16, apMac, 6U);
                fr[24] = 3U; fr[25] = 0U; fr[26] = 7U;
                fr[27] = (UCHAR)(0x0002U | (64U << 6)); fr[28] = (UCHAR)((0x0002U | (64U << 6)) >> 8);
                fr[29] = 0U; fr[30] = 0U; fr[31] = (UCHAR)(4U << 4); fr[32] = 0U;
                (void)Mt7922HostTestInjectFrame(fr, 33UL, 0UL);
                sreq.ulDataLength = 0UL;
                STA_CALL(MT7922_STA_OP_STATUS);
                Mt7922HostTestSpeed(&sp);
                f = g_mt7922_test_last_tx_frame;
                failures += Check("R0.9.9.7 AP's ADDBA Request: STA_REC_BA recipient (SSN 4, window 64 since 1.0), ADDBA Response status 0, dialog 7, 64 frames",
                    g_mt7922_test_last_sta_ba[13] == MT7922_CONNAC_BA_RECIPIENT && g_mt7922_test_last_sta_ba[15] == 1U &&
                    g_mt7922_test_last_sta_ba[16] == 4U && g_mt7922_test_last_sta_ba[18] == 64U &&
                    f[0] == 0xD0U && f[25] == 1U && f[26] == 7U && f[27] == 0U && f[28] == 0U &&
                    (f[29] | (f[30] << 8)) == (0x0002U | (64U << 6)) &&
                    sp.ulBaRxReq == 1UL && sp.ulBaRxAccepted == 1UL && sp.ulBaRxActiveMask == 1UL);
                /* A-MPDU subframes out of order: 5, 6 wait for 4 */
                for (k = 0; k < sizeof(ipx); ++k) ipx[k] = (UCHAR)k;
                STA_CALL(MT7922_STA_OP_STATUS);
                got = sres.ulRxEthQueued;
                g_mt7922_test_data_seq = 4UL; (void)Mt7922HostTestInjectData(apMac, ownMac, gw7, 0x0800UL, ipx, 41UL, 1UL | 16UL);
                g_mt7922_test_data_seq = 5UL; (void)Mt7922HostTestInjectData(apMac, ownMac, gw7, 0x0800UL, ipx, 42UL, 1UL | 16UL);
                STA_CALL(MT7922_STA_OP_STATUS);
                failures += Check("R0.9.9.7 reorder: SN 5 and 6 held while SN 4 is missing",
                    sres.ulRxEthQueued == got && sres.ulRxEthPending == 0UL);
                g_mt7922_test_data_seq = 3UL; (void)Mt7922HostTestInjectData(apMac, ownMac, gw7, 0x0800UL, ipx, 40UL, 1UL | 16UL);
                g_mt7922_test_data_seq = 4UL; (void)Mt7922HostTestInjectData(apMac, ownMac, gw7, 0x0800UL, ipx, 41UL, 1UL | 16UL);
                STA_CALL(MT7922_STA_OP_STATUS);
                Mt7922HostTestSpeed(&sp);
                n = sres.ulRxEthPending;
                for (k = 0, t = 0; k < 3UL; ++k) {
                    STA_CALL(MT7922_STA_OP_DATA_RX);
                    if (sres.ulEthLength == 14UL + 40UL + k) ++t;
                }
                failures += Check("R0.9.9.7 reorder: SN 4 arrives -> 4, 5, 6 delivered in order; repeated 5 dropped as duplicate",
                    n == 3UL && t == 3UL && sp.ulReoStale == 1UL && sp.ulReoFrames == 4UL);
                /* missing 7/8: 9 is released after the reorder timeout */
                g_mt7922_test_data_seq = 8UL; (void)Mt7922HostTestInjectData(apMac, ownMac, gw7, 0x0800UL, ipx, 45UL, 1UL | 16UL);
                STA_CALL(MT7922_STA_OP_STATUS);
                n = sres.ulRxEthPending;
                Mt7922HostTestTicks(5UL);
                Mt7922HostTestLinkService();
                STA_CALL(MT7922_STA_OP_STATUS);
                Mt7922HostTestSpeed(&sp);
                failures += Check("R0.9.9.7 reorder timeout (~100 ms): SN 9 released without 7/8",
                    n == 0UL && sres.ulRxEthPending == 1UL && sp.ulReoTimeout == 1UL);
                STA_CALL(MT7922_STA_OP_DATA_RX);
                /* BlockAckReq SSN 12 releases the held SN 11 */
                g_mt7922_test_data_seq = 10UL; (void)Mt7922HostTestInjectData(apMac, ownMac, gw7, 0x0800UL, ipx, 47UL, 1UL | 16UL);
                memset(fr, 0, sizeof(fr));
                fr[0] = 0x84U;
                memcpy(fr + 4, ownMac, 6U); memcpy(fr + 10, apMac, 6U);
                fr[16] = 0x04U; fr[17] = 0x00U; fr[18] = (UCHAR)(12U << 4); fr[19] = 0U;
                (void)Mt7922HostTestInjectFrame(fr, 20UL, 0UL);
                STA_CALL(MT7922_STA_OP_STATUS);
                Mt7922HostTestSpeed(&sp);
                failures += Check("R0.9.9.7 BlockAckReq (SSN 12): held SN 11 goes up, window moves on",
                    sres.ulRxEthPending == 1UL && sp.ulBaRxBar == 1UL && sp.ulReoHeldNow == 0UL);
                STA_CALL(MT7922_STA_OP_DATA_RX);
                /* DELBA from the AP (initiator) ends the receive session */
                memset(fr, 0, sizeof(fr));
                fr[0] = 0xD0U;
                memcpy(fr + 4, ownMac, 6U); memcpy(fr + 10, apMac, 6U); memcpy(fr + 16, apMac, 6U);
                fr[24] = 3U; fr[25] = 2U; fr[26] = 0x00U; fr[27] = 0x08U; fr[28] = 37U; fr[29] = 0U;
                (void)Mt7922HostTestInjectFrame(fr, 30UL, 0UL);
                STA_CALL(MT7922_STA_OP_STATUS);
                Mt7922HostTestSpeed(&sp);
                failures += Check("R0.9.9.7 DELBA (AP initiator, TID 0): receive session off, STA_REC_BA recipient disabled",
                    sp.ulBaRxDelba == 1UL && sp.ulBaRxActiveMask == 0UL &&
                    g_mt7922_test_last_sta_ba[13] == MT7922_CONNAC_BA_RECIPIENT && g_mt7922_test_last_sta_ba[15] == 0U);
                STA_CALL(MT7922_STA_OP_STOP);
                g_mt7922_test_assoc_ies_len = 0UL;
                sreq.ulChannel = 6UL;
                sreq.ulFlags = 0UL;
                memcpy(sreq.data, rsn, 22U);
                failures += Check("R0.9.9.7 STOP ends the speed session", sres.ulSessionActive == 0UL);
            }
            {
                /* R0.9.13.0: WLAN 6 - /HE with an HE router: HE Capabilities in the
                   Assoc Request, STA_REC_HE/HE_V2, PHY |HE, phymode +AX_5G, BSS HE */
                static MT7922_SPEED_INFO sph;
                static const UCHAR apHe[] = {
                    45,26, 0xEF,0x01, 0x17, 0xFF,0xFF,0,0,0,0,0,0,0,0,0,0,0,0,0,0, 0,0, 0,0,0,0, 0,
                    61,22, 36,0x05,0,0,0,0, 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
                    191,12, 0xB0,0x01,0x80,0x03, 0xFA,0xFF,0,0, 0xFA,0xFF,0,0,
                    192,5, 1,42,0,0,0,
                    255,22, 35, 0x09,0x00,0x08,0x02,0x00,0x00, 0x04,0x60,0x0E,0,0,0,0,0,0,0,0, 0xAA,0xFF,0xAA,0xFF,
                    255,7, 36, 0x24,0xF4,0x01, 0x05, 0xFC,0xFF,
                    0xDD,24, 0x00,0x50,0xF2,0x02,0x01,0x01, 0,0, 3,0xA4,0,0, 0x27,0xA4,0,0, 0x42,0x43,0x5E,0, 0x62,0x32,0x2F,0 };
                ULONG ph, hp, heIe = 0UL, heTlv = 0UL, phyT = 0UL, tl;
                const UCHAR *fh;
                memset(&fwPacket, 0, sizeof(fwPacket));
                fwPacket.ulMagic = MT7922_FW_IOCTL_MAGIC;
                fwPacket.ulVersion = MT7922_FW_IOCTL_VERSION;
                fwPacket.ulOperation = MT7922_FW_IOCTL_OP_RX_BEACON_SCAN;
                fwPacket.ulFwCommand = 6UL;
                fwPacket.ulTimeoutMs = 1000UL;
                CallFirmwareIoctl(&fwPacket, &requestStatus);
                memcpy(g_mt7922_test_assoc_ies, apHe, sizeof(apHe));
                g_mt7922_test_assoc_ies_len = sizeof(apHe);
                sreq.ulChannel = 36UL;
                sreq.ulDataLength = 22UL;
                memcpy(sreq.data, rsn, 22U);
                sreq.ulFlags = MT7922_STA_FLAG_VHT | MT7922_STA_FLAG_BA | MT7922_STA_FLAG_BATX | MT7922_STA_FLAG_HE;
                sreq.ulTimeoutMs = 300UL;
                STA_CALL(MT7922_STA_OP_START);
                sreq.ulFlags = 0UL;
                fh = g_mt7922_test_last_tx_frame;
                for (ph = 28UL; ph + 2UL <= g_mt7922_test_last_tx_frame_len; ph += 2UL + fh[ph + 1])
                    if (fh[ph] == 255U && fh[ph + 1] == 22U && fh[ph + 2] == 35U && fh[ph + 3 + 6] == 0x04U) heIe = 1UL;
                for (hp = 8UL; hp + 4UL <= g_mt7922_test_last_sta_rec_ap_len; hp += tl) {
                    tl = (ULONG)g_mt7922_test_last_sta_rec_ap[hp + 2] | ((ULONG)g_mt7922_test_last_sta_rec_ap[hp + 3] << 8);
                    if (g_mt7922_test_last_sta_rec_ap[hp] == 0x0DU || tl == 0UL) break;
                    if (g_mt7922_test_last_sta_rec_ap[hp] == 0x0EU && tl == 28UL) heTlv |= 1UL;
                    if (g_mt7922_test_last_sta_rec_ap[hp] == 0x19U && tl == 28UL) heTlv |= 2UL;
                    if (g_mt7922_test_last_sta_rec_ap[hp] == 0x15U) phyT = g_mt7922_test_last_sta_rec_ap[hp + 6];
                }
                Mt7922HostTestSpeed(&sph);
                failures += Check("R0.9.13.0 WLAN 6: /HE + HE router -> HE Capabilities in Assoc, STA_REC_HE + HE_V2, PHY 0x78, phymode 0xB1, HE BSS sent, 802.11ax negotiated",
                    sres.ulStage == MT7922_STA_STAGE_CONNECTED && heIe && heTlv == 3UL && phyT == 0x78UL &&
                    g_mt7922_test_last_bss_qbss[4 + 25] == 0xB1U &&
                    (sph.ulApCaps & (MT7922_SPEED_AP_HE | MT7922_SPEED_AP_HEOP | MT7922_SPEED_SESS_HE |
                                     MT7922_SPEED_HE_NEG | MT7922_SPEED_HE_BSS)) ==
                        (MT7922_SPEED_AP_HE | MT7922_SPEED_AP_HEOP | MT7922_SPEED_SESS_HE |
                         MT7922_SPEED_HE_NEG | MT7922_SPEED_HE_BSS) && sph.ulApNss == 2UL);
                STA_CALL(MT7922_STA_OP_STOP);
                g_mt7922_test_assoc_ies_len = 0UL;
                sreq.ulChannel = 6UL;
                sreq.ulFlags = 0UL;
                memcpy(sreq.data, rsn, 22U);
            }
            {
                /* R0.9.9.7: without the switches nothing changes (no WMM/HT elements,
                   ADDBA of the AP ignored as before R0.9.9.7) */
                static UCHAR fr2[40];
                static MT7922_SPEED_INFO sp2;
                ULONG pos2, has = 0UL, b0;
                memset(&fwPacket, 0, sizeof(fwPacket));
                fwPacket.ulMagic = MT7922_FW_IOCTL_MAGIC;
                fwPacket.ulVersion = MT7922_FW_IOCTL_VERSION;
                fwPacket.ulOperation = MT7922_FW_IOCTL_OP_RX_BEACON_SCAN;
                fwPacket.ulFwCommand = 6UL;
                fwPacket.ulTimeoutMs = 1000UL;
                CallFirmwareIoctl(&fwPacket, &requestStatus);
                sreq.ulDataLength = 22UL; memcpy(sreq.data, rsn, 22U);
                sreq.ulFlags = 0UL; sreq.ulTimeoutMs = 300UL;
                STA_CALL(MT7922_STA_OP_START);
                for (pos2 = 28UL; pos2 + 2UL <= g_mt7922_test_last_tx_frame_len;
                     pos2 += 2UL + g_mt7922_test_last_tx_frame[pos2 + 1])
                    if (g_mt7922_test_last_tx_frame[pos2] == 45U || g_mt7922_test_last_tx_frame[pos2] == 0xDDU) has = 1UL;
                memset(fr2, 0, sizeof(fr2));
                fr2[0] = 0xD0U;
                memcpy(fr2 + 4, ownMac, 6U); memcpy(fr2 + 10, apMac, 6U); memcpy(fr2 + 16, apMac, 6U);
                fr2[24] = 3U; fr2[25] = 0U; fr2[26] = 9U; fr2[27] = 0x02U; fr2[28] = 0x10U;
                b0 = g_mt7922_test_sta_ba_seen;
                (void)Mt7922HostTestInjectFrame(fr2, 33UL, 0UL);
                sreq.ulDataLength = 0UL;
                STA_CALL(MT7922_STA_OP_STATUS);
                Mt7922HostTestSpeed(&sp2);
                failures += Check("R0.9.9.7 default: no HT/WMM element, AP's ADDBA only counted (no answer, no STA_REC_BA)",
                    sres.ulStage == MT7922_STA_STAGE_CONNECTED && has == 0UL && sp2.ulSessFlags == 0UL &&
                    sp2.ulBaRxReq == 1UL && g_mt7922_test_sta_ba_seen == b0 && g_mt7922_test_last_tx_frame[0] == 0x00U);
                STA_CALL(MT7922_STA_OP_STOP);
                memcpy(sreq.data, rsn, 22U);
            }
            {
                /* 1.2 GA: session as MT7922FWLOAD sets it up (START, pairwise and group key),
                   then group key renewal by the driver and receive path checks */
                ULONG kq;
                memset(&fwPacket, 0, sizeof(fwPacket));
                fwPacket.ulMagic = MT7922_FW_IOCTL_MAGIC;
                fwPacket.ulVersion = MT7922_FW_IOCTL_VERSION;
                fwPacket.ulOperation = MT7922_FW_IOCTL_OP_RX_BEACON_SCAN;
                fwPacket.ulFwCommand = 6UL;
                fwPacket.ulTimeoutMs = 1000UL;
                CallFirmwareIoctl(&fwPacket, &requestStatus);
                sreq.ulFlags = 0UL; sreq.ulReserved[0] = 0UL;
                sreq.ulTimeoutMs = 500UL; sreq.ulDataLength = 22UL; memcpy(sreq.data, rsn, 22U);
                STA_CALL(MT7922_STA_OP_START);
                failures += Check("1.2 GA START: connected, session active",
                    fwPacket.ulStatus == MT7922_FW_IOCTL_STATUS_OK && sres.ulStage == MT7922_STA_STAGE_CONNECTED &&
                    sres.ulSessionActive == 1UL);
                sreq.ulKeyPairwise = 1UL; sreq.ulKeyIndex = 0UL; sreq.ulKeyLength = 16UL;
                for (kq = 0UL; kq < 16UL; ++kq) sreq.key[kq] = (UCHAR)(0x40U + kq);
                STA_CALL(MT7922_STA_OP_SET_KEY);
                sreq.ulKeyPairwise = 0UL; sreq.ulKeyIndex = 1UL;
                STA_CALL(MT7922_STA_OP_SET_KEY);
                memset(sreq.key, 0, sizeof(sreq.key)); sreq.ulKeyLength = 0UL; sreq.ulKeyIndex = 0UL;
                STA_CALL(MT7922_STA_OP_ROC_RELEASE);
                STA_CALL(MT7922_STA_OP_LINK_KEEP);
                STA_CALL(MT7922_STA_OP_STATUS);
                failures += Check("1.2 GA group key installed: link UP, timer service on, ROC released",
                    sres.ulLinkState == MT7922_STA_LINK_UP && sres.ulPersistent == 1UL && sres.ulRocActive == 0UL);
                failures += Check("1.2 GA worker (operation 15) idle: no work",
                    RekeyWork(0) == 0UL);
                {
                    /* R0.9.5.2: group key renewal by the driver (MT7922FWLOAD session) */
                    static UCHAR kptk[48], gm[200], g2[16];
                    ULONG keyBefore = g_mt7922_test_sta_key_seen, gl, kk2;
                    for (kk2 = 0; kk2 < 48; ++kk2) kptk[kk2] = (UCHAR)(kk2 * 5 + 1);
                    for (kk2 = 0; kk2 < 16; ++kk2) g2[kk2] = (UCHAR)(0x70 + kk2);
                    memcpy(sreq.key, kptk, 32); memset(sreq.data, 0, 8); sreq.data[7] = 1; sreq.ulDataLength = 8UL;
                    STA_CALL(MT7922_STA_OP_REKEY_KEYS);
                    memset(sreq.key, 0, 32); sreq.ulDataLength = 22UL;
                    failures += Check("R0.9.5.2 rekey keys (KCK|KEK) accepted for the running session",
                        fwPacket.ulStatus == MT7922_FW_IOCTL_STATUS_OK && sres.ulRekeyArmed == 1UL);
                    gl = BuildGroupMsg1(gm, kptk, 2, g2, 2);
                    (void)Mt7922HostTestInjectData(apMac, ownMac, apMac, 0x888EUL, gm, gl, 1UL);
                    Mt7922HostTestLinkTick();
                    STA_CALL(MT7922_STA_OP_STATUS);
                    failures += Check("R0.9.5.2 encrypted EAPOL after the handshake goes to the EAPOL queue, not to TCP/IP",
                        sres.ulRekeyEapolRx == 1UL);
                    (void)RekeyWork(0);
                    STA_CALL(MT7922_STA_OP_STATUS);
                    failures += Check("R0.9.5.2 worker answers group 1/2 (2/2 sent encrypted) and installs the new GTK",
                        sres.ulRekeyOk == 1UL && sres.ulRekeyErrors == 0UL &&
                        g_mt7922_test_sta_key_seen == keyBefore + 1UL &&
                        (g_mt7922_test_last_tx_frame[1] & 0x40U) != 0U);
                    (void)Mt7922HostTestInjectData(apMac, ownMac, apMac, 0x888EUL, gm, gl, 1UL);
                    Mt7922HostTestLinkTick();
                    (void)RekeyWork(0);
                    STA_CALL(MT7922_STA_OP_STATUS);
                    failures += Check("R0.9.5.2 replayed group message refused, link stays up",
                        sres.ulRekeyOk == 1UL && sres.ulRekeyErrors == 1UL && sres.ulLinkState == MT7922_STA_LINK_UP);
                }
                {
                    /* R0.9.5.2: an empty done descriptor no longer stops the receive path */
                    ULONG before;
                    static UCHAR ipf[64];
                    STA_CALL(MT7922_STA_OP_STATUS);
                    before = sres.ulRxEthQueued;
                    memset(ipf, 0, sizeof(ipf)); ipf[0] = 0x45U;
                    (void)Mt7922HostTestInjectEmpty(5UL);
                    (void)Mt7922HostTestInjectData(apMac, ownMac, apMac, 0x0800UL, ipf, 40UL, 1UL);
                    Mt7922HostTestLinkTick();
                    STA_CALL(MT7922_STA_OP_STATUS);
                    failures += Check("R0.9.5.2 empty RX descriptor skipped and counted, next frame still received",
                        sres.ulRxBadLength >= 1UL && sres.ulRxEthQueued == before + 1UL &&
                        (sres.ulRxBadFirst[0] & 0xFFUL) == 2UL);
                    STA_CALL(MT7922_STA_OP_STATUS | 0UL);
                    sreq.ulFlags = MT7922_STA_FLAG_FLUSH_RX;
                    STA_CALL(MT7922_STA_OP_STATUS);
                    sreq.ulFlags = 0UL;
                }
                {
                    ULONG shortN = 0UL, badN = 0UL, shortBefore = 0UL, badBefore = 0UL;
                    (void)Mt7922HostTestShortTxFree(1UL, &shortBefore, &badBefore);
                    (void)Mt7922HostTestShortTxFree(2UL, &shortN, &badN);
                    failures += Check("R0.9.5.3 16-byte TX-free record on ring 4 goes to the TX status path, not counted as unusable",
                        shortN == shortBefore + 1UL && badN == badBefore);
                }
                STA_CALL(MT7922_STA_OP_STOP);
                STA_CALL(MT7922_STA_OP_STATUS);
                failures += Check("1.2 GA STOP: deauth sent, session closed",
                    sres.ulSessionActive == 0UL && g_mt7922_test_last_tx_frame[0] == 0xC0U);
                Mt7922HostTestClearJournal();   /* the later coredump test expects free journal slots */
            }
            sreq.ulDataLength = 60UL;
            STA_CALL(MT7922_STA_OP_DATA_TX);
            {
                static UCHAR fr[60];
                static struct TxBufDesc tx;
                ULONG droppedBefore = 0UL;
                memset(fr, 0, sizeof(fr)); fr[12] = 0x08U;
                memset(&tx, 0, sizeof(tx));
                tx.TxImmedLen = 0; tx.TxDataCount = 1;
                tx.TxDataBlk[0].TxPtrType = 1; tx.TxDataBlk[0].TxDataLen = 60; tx.TxDataBlk[0].TxDataPtr = fr;
                STA_CALL(MT7922_STA_OP_STATUS);
                droppedBefore = sres.ulNdisTxDropped;
                {
                    int xr = NdisDriverStartXmit(&tx, 1UL);
                    STA_CALL(MT7922_STA_OP_STATUS);
                    failures += Check("R0.9.4.0 NDIS TransmitChain without link: accepted and dropped (no trap, counted)",
                        xr == SUCCESS && sres.ulNdisTxDropped == droppedBefore + 1UL);
                }
            }
            failures += Check("R0.9.3.0: DATA_TX refused after STOP (link down, RX queue flushed)",
                fwPacket.ulStatus != MT7922_FW_IOCTL_STATUS_OK && sres.ulLinkState == MT7922_STA_LINK_DOWN);
            /* A silent AP: START fails at AUTH and cleans up completely. */
            memset(&fwPacket, 0, sizeof(fwPacket));
            fwPacket.ulMagic = MT7922_FW_IOCTL_MAGIC;
            fwPacket.ulVersion = MT7922_FW_IOCTL_VERSION;
            fwPacket.ulOperation = MT7922_FW_IOCTL_OP_RX_BEACON_SCAN;
            fwPacket.ulFwCommand = 6UL;
            fwPacket.ulTimeoutMs = 1000UL;
            CallFirmwareIoctl(&fwPacket, &requestStatus);
            g_mt7922_test_ap_silent = 1;
            sreq.ulTimeoutMs = 150UL; sreq.ulDataLength = 22UL; memcpy(sreq.data, rsn, 22U);
            STA_CALL(MT7922_STA_OP_START);
            g_mt7922_test_ap_silent = 0;
            failures += Check("op13 START against a silent AP: 3 auth tries, stage AUTH timeout, cleanup ok",
                fwPacket.ulStatus != MT7922_FW_IOCTL_STATUS_OK && sres.ulStage == MT7922_STA_STAGE_AUTH &&
                sres.ulAuthTries == 3UL && sres.ulSessionActive == 0UL && sres.ulCleanupRc == 0UL);
#undef STA_CALL
        }
    }
    /* R0.9.1.3: a firmware coredump during a dwell aborts the sweep at once,
       is journalled with channel/q17 context and its payload is captured. */
    {
        static MT7922_FW_IOCTL_PACKET fwPacket;
        MT7922_SCAN_SUMMARY summary;
        MT7922_SCAN_CHANNEL_STATS st[MT7922_SCAN_STATS_MAX_CHANNELS];
        MT7922_EVENT_CAPTURE_HEADER hdr;
        MT7922_EVENT_JOURNAL_ENTRY je;
        ULONG count, rawLength, off, nStats, q17Before;
        g_mt7922_test_coredump_channel = 3UL;
        memset(&fwPacket, 0, sizeof(fwPacket));
        fwPacket.ulMagic = MT7922_FW_IOCTL_MAGIC;
        fwPacket.ulVersion = MT7922_FW_IOCTL_VERSION;
        fwPacket.ulOperation = MT7922_FW_IOCTL_OP_RX_DUAL_BAND_SCAN;
        fwPacket.ulFwCommand = 0UL;
        fwPacket.ulTimeoutMs = 60000UL;
        CallFirmwareIoctl(&fwPacket, &requestStatus);
        memset(&summary, 0, sizeof(summary));
        memset(st, 0, sizeof(st));
        count = rawLength = nStats = 0UL;
        memcpy(&count, fwPacket.payload, 4U);
        off = 4UL + count * (ULONG)sizeof(MT7922_RX_BEACON_INFO);
        memcpy(&rawLength, fwPacket.payload + off, 4U); off += 4UL + rawLength + 8UL;
        memcpy(&summary, fwPacket.payload + off, sizeof(summary)); off += sizeof(summary);
        memcpy(&nStats, fwPacket.payload + off, 4U); off += 4UL;
        if (nStats <= MT7922_SCAN_STATS_MAX_CHANNELS)
            memcpy(st, fwPacket.payload + off, nStats * sizeof(st[0]));
        failures += Check("R0.9.1.3 coredump during channel-3 dwell aborts the sweep with -50",
            fwPacket.ulStatus != MT7922_FW_IOCTL_STATUS_OK &&
            fwPacket.ulResult == (MT7922_U32)(-50L) &&
            summary.ulFailedChannel == 3UL && summary.ulChannelsCompleted == 2UL &&
            nStats == 3UL && st[2].ulCoredumpEvents == 1UL &&
            st[2].ulUnsolicitedEvents >= 1UL &&
            (st[2].ulFirstUnsolicited & 0x0000FF00UL) == 0x0000F000UL);
        memset(&fwPacket, 0, sizeof(fwPacket));
        fwPacket.ulMagic = MT7922_FW_IOCTL_MAGIC;
        fwPacket.ulVersion = MT7922_FW_IOCTL_VERSION;
        fwPacket.ulOperation = MT7922_FW_IOCTL_OP_EVENT_CAPTURE;
        fwPacket.ulFwCommand = MT7922_EVENT_CAPTURE_JOURNAL;
        CallFirmwareIoctl(&fwPacket, &requestStatus);
        memcpy(&hdr, fwPacket.payload, sizeof(hdr));
        memset(&je, 0, sizeof(je));
        if (hdr.ulJournalCount != 0UL)
            memcpy(&je, fwPacket.payload + sizeof(hdr) +
                   (hdr.ulJournalCount - 1UL) * sizeof(je), sizeof(je));
        failures += Check("operation 11 journal records the coredump event with ring 4, EID 0xF0 and channel 3",
            fwPacket.ulStatus == MT7922_FW_IOCTL_STATUS_OK &&
            hdr.ulFirmwareAsserted == 1UL && hdr.ulCoredumpEvents == 1UL &&
            hdr.ulCoredumpFirstChannel == 3UL && hdr.ulCoredumpBytes == 64UL &&
            je.ulRing == 4UL && je.ulEid == 0xF0UL && je.ulChannel == 3UL &&
            je.ulPktTypeId == 0xA000UL);
        fwPacket.ulFwCommand = 0UL;
        fwPacket.ulPayloadLength = 0UL;
        CallFirmwareIoctl(&fwPacket, &requestStatus);
        memcpy(&hdr, fwPacket.payload, sizeof(hdr));
        failures += Check("operation 11 returns the captured coredump text without the RXD",
            fwPacket.ulStatus == MT7922_FW_IOCTL_STATUS_OK && hdr.ulChunkBytes == 64UL &&
            memcmp(fwPacket.payload + sizeof(hdr), "<ASSERT> wf_chan.c line 4242", 28U) == 0);
        q17Before = summary.ulQ17Submitted;
        memset(&fwPacket, 0, sizeof(fwPacket));
        fwPacket.ulMagic = MT7922_FW_IOCTL_MAGIC;
        fwPacket.ulVersion = MT7922_FW_IOCTL_VERSION;
        fwPacket.ulOperation = MT7922_FW_IOCTL_OP_SEND_MCU;
        fwPacket.ulFwCommand = MT7922_FW_CMD_RTS_THRESHOLD;
        fwPacket.ulPayloadLength = 12UL;
        CallFirmwareIoctl(&fwPacket, &requestStatus);
        failures += Check("after a firmware assert no further MCU command is submitted to q17",
            fwPacket.ulStatus != MT7922_FW_IOCTL_STATUS_OK &&
            fwPacket.ulResult == (MT7922_U32)(-50L) && q17Before != 0UL);
    }
    InitPacket(&packet, MT7922_IOCTL_COMMAND_DMA_STOP);
    CallIoctl(&packet, &requestStatus);
    failures += Check("R0.9.1.2 sweep test stops WFDMA cleanly",
        packet.ulStatus == MT7922_IOCTL_STATUS_OK &&
        packet.ulDmaState == MT7922_DMA_STATE_STOPPED);

    /* R0.9.1 intentionally keeps the complete R0.8.9.12 successful
       MAC timing sequence unchanged; no unproven MMIO failure-path rewrite
       is allowed to regress the known-good q5 receive baseline. */
    SetupDevice();
    PutMmio32(MT7922_WFDMA0_GLO_CFG, 0UL);
    PutMmio32(MT7922_TOP_LPCR_WIN_OFFSET, 0UL);
    InitPacket(&packet, MT7922_IOCTL_COMMAND_DMA_INITIALIZE);
    CallIoctl(&packet, &requestStatus);
    failures += Check("R0.9.1 keeps the protected DMA initialization path",
        packet.ulStatus == MT7922_IOCTL_STATUS_OK &&
        packet.ulDmaState == MT7922_DMA_STATE_RUNNING);
    InitPacket(&packet, MT7922_IOCTL_COMMAND_DMA_STOP);
    CallIoctl(&packet, &requestStatus);
    failures += Check("protected DMA path stops cleanly after baseline check",
        packet.ulStatus == MT7922_IOCTL_STATUS_OK &&
        packet.ulDmaState == MT7922_DMA_STATE_STOPPED &&
        Get16(PCI_COMMAND) == 0);

    /* Verify TOP ownership failure is caught before the first q17 doorbell. */
    SetupDevice();
    PutMmio32(MT7922_WFDMA0_GLO_CFG, 0UL);
    PutMmio32(MT7922_TOP_LPCR_WIN_OFFSET, 0UL);
    InitPacket(&packet, MT7922_IOCTL_COMMAND_DMA_INITIALIZE);
    CallIoctl(&packet, &requestStatus);
    failures += Check("DMA rings initialize without taking TOP ownership early",
        packet.ulStatus == MT7922_IOCTL_STATUS_OK &&
        GetMmio32(MT7922_TOP_LPCR_WIN_OFFSET) == 0UL);
    g_mt7922_test_fail_top_ownership = 1;
    {
        MT7922_FW_IOCTL_PACKET fwPacket;
        memset(&fwPacket, 0, sizeof(fwPacket));
        fwPacket.ulMagic = MT7922_FW_IOCTL_MAGIC;
        fwPacket.ulVersion = MT7922_FW_IOCTL_VERSION;
        fwPacket.ulOperation = MT7922_FW_IOCTL_OP_SEND_MCU;
        fwPacket.ulFwCommand = MT7922_FW_CMD_PATCH_SEMAPHORE;
        fwPacket.ulPayloadLength = 4UL;
        fwPacket.payload[0] = 1U;
        CallFirmwareIoctl(&fwPacket, &requestStatus);
        failures += Check("TOP ownership timeout prevents q17 doorbell and reports the cause",
            requestStatus != RPDONE &&
            fwPacket.ulStatus == MT7922_FW_IOCTL_STATUS_OWNERSHIP_FAIL &&
            fwPacket.ulTxOwnershipRemapRestoreStatus == 1UL &&
            (fwPacket.ulTxOwnershipValidMask & 0x03UL) == 0x03UL &&
            fwPacket.ulTxCpuIndex == 0UL &&
            GetMmio32(MT7922_TX_MCU_WM_RING_BASE + MT7922_RING_REG_CPU_IDX) == 0UL);
    }
    InitPacket(&packet, MT7922_IOCTL_COMMAND_DMA_STOP);
    CallIoctl(&packet, &requestStatus);
    failures += Check("failed TOP ownership attempt permits safe DMA cleanup",
        packet.ulStatus == MT7922_IOCTL_STATUS_OK &&
        packet.ulDmaState == MT7922_DMA_STATE_STOPPED &&
        (Get16(PCI_COMMAND) & PCI_COMMAND_MASTER) == 0U);

    SetupDevice();
    PutMmio32(MT7922_WFDMA0_GLO_CFG, 0xA5A50000UL);
    g_timer_arm_fail = 1;
    InitPacket(&packet, MT7922_IOCTL_COMMAND_DMA_INITIALIZE);
    CallIoctl(&packet, &requestStatus);
    failures += Check("DMA initialize fails closed when the bounded PCIe LPCTL timer cannot be armed",
        packet.ulStatus == MT7922_IOCTL_STATUS_PCIE_LPCTL_OWNERSHIP_FAIL &&
        packet.ulStage == MT7922_DMA_STAGE_PCIE_LPCTL_FW_OWN &&
        Get16(PCI_COMMAND) == 0 && g_unmap_count == 1 && g_rm_destroy_count == 0 &&
        GetMmio32(MT7922_WFDMA0_GLO_CFG) == 0xA5A50000UL);

    SetupDevice();
    Put16(0x80, 0x0000); /* disable ASPM for the independent WFSYS timer-failure test */
    PutMmio32(MT7922_WFDMA0_GLO_CFG, 0x5A5A0000UL); /* must remain untouched before WFDMA setup */
    g_timer_suppress_callback = 1;
    InitPacket(&packet, MT7922_IOCTL_COMMAND_DMA_INITIALIZE);
    CallIoctl(&packet, &requestStatus);
    failures += Check("WFSYS reset fails closed when the OS timer callback never fires",
        packet.ulStatus == MT7922_IOCTL_STATUS_WFSYS_RESET_FAIL &&
        packet.ulStage == MT7922_DMA_STAGE_WFSYS_RESET &&
        Get16(PCI_COMMAND) == 0 && g_unmap_count == 1 && g_rm_destroy_count == 0 &&
        GetMmio32(MT7922_WFDMA0_GLO_CFG) == 0x5A5A0000UL);
    failures += Check("WFSYS timeout restores reset release and the original L1 selector",
        (GetMmio32(MT7922_HIF_REMAP_BASE_L1 + 0x0140UL) & 1UL) != 0UL &&
        GetMmio32(MT7922_HIF_REMAP_L1) == 0x12340056UL &&
        g_timer_reset_count >= 3UL);

    SetupDevice();
    Put16(0x40 + PCI_PM_CTRL, 3);
    InitPacket(&packet, MT7922_IOCTL_COMMAND_TEST_MMIO_READ);
    CallIoctl(&packet, &requestStatus);
    failures += Check("device outside D0 is refused", packet.ulStatus == MT7922_IOCTL_STATUS_PM_NOT_D0);
    failures += Check("D3 refusal makes no RM calls or config writes", g_call_count == 0 && g_write_count == 0);

    SetupDevice();
    Put16(PCI_STATUS, 0);
    InitPacket(&packet, MT7922_IOCTL_COMMAND_TEST_MMIO_READ);
    CallIoctl(&packet, &requestStatus);
    failures += Check("missing PM capability is refused", packet.ulStatus == MT7922_IOCTL_STATUS_NO_PM_CAP);
    failures += Check("missing PM capability makes no RM calls", g_call_count == 0);

    SetupDevice();
    Put16(PCI_COMMAND, PCI_COMMAND_MEMORY);
    InitPacket(&packet, MT7922_IOCTL_COMMAND_TEST_MMIO_READ);
    CallIoctl(&packet, &requestStatus);
    failures += Check("pre-enabled PCI memory decode is refused", packet.ulStatus == MT7922_IOCTL_STATUS_DEVICE_ACTIVE);
    failures += Check("active device refusal makes no writes", g_write_count == 0 && g_call_count == 0);

    SetupDevice();
    g_fail_command_enable = 1;
    InitPacket(&packet, MT7922_IOCTL_COMMAND_TEST_MMIO_READ);
    CallIoctl(&packet, &requestStatus);
    failures += Check("Memory Space enable failure is reported", packet.ulStatus == MT7922_IOCTL_STATUS_COMMAND_ENABLE_FAIL);
    failures += Check("failed enable leaves/restores PCI Command off", Get16(PCI_COMMAND) == 0 && packet.ulPciCommandRestoreStatus == MT7922_COMMAND_RESTORE_VERIFIED);
    failures += Check("failed enable does not read MMIO", packet.ulMmioReadStatus == MT7922_MMIO_NOT_ATTEMPTED);

    SetupDevice();
    g_map_fail = 1;
    InitPacket(&packet, MT7922_IOCTL_COMMAND_TEST_MMIO_READ);
    CallIoctl(&packet, &requestStatus);
    failures += Check("BAR0 map failure prevents PCI Command write", packet.ulStatus == MT7922_IOCTL_STATUS_MAP_FAIL && g_write_count == 0);
    failures += Check("RM resources destroyed after map failure", g_rm_destroy_count == 1);

    SetupDevice();
    g_fail_command_restore = 1;
    InitPacket(&packet, MT7922_IOCTL_COMMAND_TEST_MMIO_READ);
    CallIoctl(&packet, &requestStatus);
    failures += Check("PCI Command restore failure is critical", packet.ulStatus == MT7922_IOCTL_STATUS_COMMAND_RESTORE_FAIL);
    failures += Check("resource claim is retained after restore failure", g_rm_destroy_count == 0 && g_unmap_count == 1);
    failures += Check("critical restore failure is reported in packet", packet.ulPciCommandRestoreStatus == MT7922_COMMAND_RESTORE_FAILED);

    SetupDevice();
    g_desc_free_fail = 1;
    InitPacket(&packet, MT7922_IOCTL_COMMAND_TEST_MMIO_READ);
    CallIoctl(&packet, &requestStatus);
    failures += Check("D32FreeMem failure is reported as a critical IOCTL status", packet.ulStatus == MT7922_IOCTL_STATUS_MEMORY_FREE_FAIL);
    failures += Check("D32FreeMem failure marks DMA plan incomplete", packet.ulDmaPlanStatus == 3UL && packet.ulDescFreeRc == 1UL);
    failures += Check("other temporary pool is still freed after one pool free failure", g_rx_pool_freed && !g_desc_pool_freed);
    failures += Check("Resource Manager and PCI Command cleanup still run after memory free failure", g_unmap_count == 1 && g_rm_destroy_count == 1 && Get16(PCI_COMMAND) == 0);

    /* R0.9.9.4: G14 21.11.2026 - after a session with MSI the INTx line in
       config space is invalid; a new connect after /LINKDOWN must still start
       WFDMA because the MSI vector from that session stays registered. */
    SetupDevice();
    PutMmio32(MT7922_WFDMA0_GLO_CFG, 0UL);
    PutMmio32(MT7922_TOP_LPCR_WIN_OFFSET, 0UL);
    Put8(PCI_INTERRUPT_LINE, 0xFF);
    InitPacket(&packet, MT7922_IOCTL_COMMAND_DMA_INITIALIZE);
    CallIoctl(&packet, &requestStatus);
    failures += Check("R0.9.9.4 DMA restart after an MSI session: invalid INTx line (0xFF) no longer blocks WFDMA",
        g_irq_set_calls != 0UL && g_irq_num == 42UL &&
        packet.ulStatus == MT7922_IOCTL_STATUS_OK && packet.ulDmaState == MT7922_DMA_STATE_RUNNING);
    {   /* 1.0 Test 8: SCAN_ABORT is answered at once and is harmless without a running sweep */
        MT7922_FW_IOCTL_PACKET ap;
        USHORT as;
        memset(&ap, 0, sizeof(ap));
        ap.ulMagic = MT7922_FW_IOCTL_MAGIC; ap.ulVersion = MT7922_FW_IOCTL_VERSION;
        ap.ulOperation = MT7922_FW_IOCTL_OP_SCAN_ABORT;
        CallFirmwareIoctl(&ap, &as);
        failures += Check("1.1 Test 1 SCAN_ABORT without a running sweep: status OK, result 0 (nothing to end)",
            as == RPDONE && ap.ulStatus == MT7922_FW_IOCTL_STATUS_OK && ap.ulResult == 0UL);
    }
    {   /* 1.0 Test 7: recovery of a stopped receive ring (running DMA from the start above) */
        ULONG r[6];
        Mt7922HostTestRxRecover(2UL, r);
        failures += Check("1.1 Test 1 recovery stage 2: RX DMA switched off and on again, counted once",
            r[0] == 1UL && r[2] == 0UL && (r[3] & MT7922_WFDMA0_GLO_CFG_RX_DMA_EN) != 0UL);
        Mt7922HostTestRxRecover(3UL, r);
        failures += Check("1.1 Test 1 recovery stage 3: whole DMA reset in Linux order, rings programmed again, DMA enabled",
            r[1] == 1UL && r[2] == 0UL && (r[3] & MT7922_WFDMA0_PCI_DMA_ENABLE_MASK) == MT7922_WFDMA0_PCI_DMA_ENABLE_MASK &&
            r[4] == r[5] && r[5] != 0UL);
    }
    InitPacket(&packet, MT7922_IOCTL_COMMAND_DMA_STOP);
    CallIoctl(&packet, &requestStatus);
    Put8(PCI_INTERRUPT_LINE, 11);

    {   /* 1.0 Test 5: receive stall watchdog (G14 long run 27.11.2026: RX froze, TX ACKs went on) */
        ULONG o[4];
        Mt7922HostTestRxStall(5UL, 1, 0UL, o);
        failures += Check("1.0 Test 5 stall watchdog: receive moving - no event", o[0] == 0UL && o[2] == 0UL && o[3] == 0UL);
        Mt7922HostTestRxStall(4UL, 0, 0UL, o);
        failures += Check("1.0 Test 5 stall watchdog: 3 s TX ACK without AP frames - one event, not dead yet", o[0] == 1UL && o[2] == 0UL);
        Mt7922HostTestRxStall(7UL, 0, 0UL, o);
        failures += Check("1.0 Test 5 stall watchdog: 10 s still frozen - reported dead", o[0] == 1UL && o[2] == 1UL);
        Mt7922HostTestRxStall(2UL, 1, 0UL, o);
        failures += Check("1.0 Test 5 stall watchdog: receive back - rescued, dead cleared", o[1] == 1UL && o[2] == 0UL && o[3] == 0UL);
        Mt7922HostTestRxStall(12UL, 0, MT7922_STA_IRQ_NORXWD, o);
        failures += Check("1.0 Test 5 stall watchdog: /RXWACHE:0 keeps it quiet", o[0] == 1UL && o[2] == 0UL);
        /* 1.0 Test 7: the watchdog asks for the recovery stages at 4 s, 7 s, 22 s and 37 s */
        Mt7922HostTestRxStall(2UL, 1, 0UL, o);                 /* receive back: counters to 0 */
        (void)Mt7922HostTestRecoverReq();
        Mt7922HostTestRxStall(4UL, 0, 0UL, o);
        failures += Check("1.1 Test 1 stall watchdog: 4 s without receive asks for stage 2 (RX DMA off/on)", Mt7922HostTestRecoverReq() == 2UL);
        Mt7922HostTestRxStall(3UL, 0, 0UL, o);
        failures += Check("1.1 Test 1 stall watchdog: 7 s asks for stage 3 (whole DMA, Linux order)", Mt7922HostTestRecoverReq() == 3UL);
        Mt7922HostTestRxStall(15UL, 0, 0UL, o);
        failures += Check("1.1 Test 1 stall watchdog: 22 s asks for stage 3 again, still dead", Mt7922HostTestRecoverReq() == 3UL && o[2] == 1UL);
    }

    printf("MT7922 driver host regression: %d failure(s)\n", failures);
    return failures ? 1 : 0;
}
